// SPDX-License-Identifier: AGPL-3.0-or-later
//! Prometheus metrics: request counts and durations by method, route pattern and status. Routes are recorded by
//! their pattern (`/modules/echo/{id}`), never by the concrete path, and methods nobody serves as `other`, so that the
//! number of series stays bounded.
//!
//! The values are kept by kernoid's recorder of `kernoid_platform::metrics` ([`install`]) and written in Prometheus's
//! text exposition format (version 0.0.4): counters, gauges, and histograms with fixed buckets.

use std::{
    collections::BTreeMap,
    fmt::Write as _,
    sync::{Arc, Mutex},
    time::Instant,
};

use axum::{
    Router,
    extract::{MatchedPath, Request},
    http::{Method, header},
    middleware::Next,
    response::{IntoResponse, Response},
    routing::get,
};
use kernoid_platform::metrics::{self, Change, Kind};

/// The methods of HTTP (RFC 9110, RFC 5789) and of what kernoid serves of WebDAV, CalDAV and CardDAV (RFC 4918, 3253, 3744,
/// 4791).
const METHODS: [&str; 18] = [
    "GET",
    "HEAD",
    "POST",
    "PUT",
    "PATCH",
    "DELETE",
    "OPTIONS",
    "TRACE",
    "CONNECT",
    "PROPFIND",
    "PROPPATCH",
    "MKCOL",
    "MKCALENDAR",
    "COPY",
    "MOVE",
    "LOCK",
    "UNLOCK",
    "REPORT",
];

/// The label of a method: anyone can send any word as one.
fn method_label(method: &Method) -> &'static str {
    METHODS.into_iter().find(|known| *known == method.as_str()).unwrap_or("other")
}

pub async fn layer(request: Request, next: Next) -> Response {
    let started = Instant::now();
    let method = method_label(request.method());
    let route = request.extensions().get::<MatchedPath>().map_or("unmatched", MatchedPath::as_str).to_owned();
    let response = next.run(request).await;
    let status = response.status().as_u16().to_string();
    let labels = [("method", method), ("route", route.as_str()), ("status", status.as_str())];
    metrics::counter("kernoid_http_requests_total", &labels, 1);
    metrics::histogram("kernoid_http_request_duration_seconds", &labels, started.elapsed().as_secs_f64());
    response
}

/// `/metrics` in the Prometheus text format, for the internal metrics listener.
pub fn router(handle: Handle) -> Router {
    Router::new().route(
        "/metrics",
        get(move || {
            let text = handle.render();
            std::future::ready(
                ([(header::CONTENT_TYPE, "text/plain; version=0.0.4; charset=utf-8")], text).into_response(),
            )
        }),
    )
}

/// The upper bounds of every histogram's buckets – Prometheus's default ones, made for durations in seconds.
const BUCKETS: [f64; 11] = [0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0];

/// Makes kernoid's recorder the process's; what it records is rendered through the returned handle.
pub fn install() -> Result<Handle, InstallError> {
    let handle = Handle::default();
    metrics::install(Arc::new(handle.clone())).map_err(|_| InstallError)?;
    Ok(handle)
}

/// Another recorder was installed before.
#[derive(Debug, thiserror::Error)]
#[error("a metrics recorder is installed already")]
pub struct InstallError;

/// What the recorder keeps, and its rendering.
#[derive(Debug, Clone, Default)]
pub struct Handle(Arc<Mutex<Registry>>);

#[derive(Debug, Default)]
struct Registry {
    /// By metric name: its kind, help text and series by their labels.
    families: BTreeMap<String, Family>,
}

#[derive(Debug, Default)]
struct Family {
    kind: Option<Kind>,
    help: Option<String>,
    series: BTreeMap<Vec<(String, String)>, Series>,
}

#[derive(Debug, Clone)]
enum Series {
    Counter(u64),
    Gauge(f64),
    Histogram(HistogramValue),
}

#[derive(Debug, Clone, Default)]
struct HistogramValue {
    /// Observations per bucket (not cumulative); the last one counts those above every bound.
    buckets: [u64; BUCKETS.len() + 1],
    sum: f64,
}

impl metrics::Recorder for Handle {
    fn describe(&self, name: &str, _kind: Kind, description: &str) {
        let mut registry = self.0.lock().unwrap_or_else(|e| e.into_inner());
        registry.families.entry(name.to_owned()).or_default().help = Some(description.to_owned());
    }

    /// A name is of the kind it was first recorded as; a change of another kind under it records nothing.
    fn record(&self, name: &str, labels: &[(&str, &str)], change: Change) {
        let kind = change.kind();
        let mut registry = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let family = registry.families.entry(name.to_owned()).or_default();
        if *family.kind.get_or_insert(kind) != kind {
            return;
        }
        let mut labels: Vec<(String, String)> =
            labels.iter().map(|(key, value)| ((*key).to_owned(), (*value).to_owned())).collect();
        labels.sort();
        let series = family.series.entry(labels).or_insert_with(|| match kind {
            Kind::Counter => Series::Counter(0),
            Kind::Gauge => Series::Gauge(0.0),
            Kind::Histogram => Series::Histogram(HistogramValue::default()),
        });
        match (series, change) {
            (Series::Counter(count), Change::Count(value)) => *count = count.saturating_add(value),
            (Series::Gauge(gauge), Change::Set(value)) => *gauge = value,
            (Series::Gauge(gauge), Change::Add(value)) => *gauge += value,
            (Series::Histogram(histogram), Change::Observe(value)) if !value.is_nan() => {
                let bucket = BUCKETS.iter().position(|bound| value <= *bound).unwrap_or(BUCKETS.len());
                histogram.buckets[bucket] += 1;
                histogram.sum += value;
            }
            _ => {}
        }
    }
}

impl Handle {
    /// Everything recorded, in the text exposition format.
    pub fn render(&self) -> String {
        let registry = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let mut out = String::new();
        for (name, family) in &registry.families {
            let Some(kind) = family.kind else { continue };
            if let Some(help) = &family.help {
                let _ = writeln!(out, "# HELP {name} {}", help.replace('\\', "\\\\").replace('\n', "\\n"));
            }
            let kind_name = match kind {
                Kind::Counter => "counter",
                Kind::Gauge => "gauge",
                Kind::Histogram => "histogram",
            };
            let _ = writeln!(out, "# TYPE {name} {kind_name}");
            for (labels, series) in &family.series {
                match series {
                    Series::Counter(value) => {
                        let _ = writeln!(out, "{name}{} {value}", labels_text(labels, None));
                    }
                    Series::Gauge(value) => {
                        let _ = writeln!(out, "{name}{} {}", labels_text(labels, None), number(*value));
                    }
                    Series::Histogram(value) => {
                        let mut count = 0u64;
                        for (index, bucket) in value.buckets.iter().enumerate() {
                            count += bucket;
                            let bound = BUCKETS.get(index).map_or_else(|| "+Inf".to_owned(), |bound| number(*bound));
                            let _ = writeln!(out, "{name}_bucket{} {count}", labels_text(labels, Some(&bound)));
                        }
                        let _ = writeln!(out, "{name}_sum{} {}", labels_text(labels, None), number(value.sum));
                        let _ = writeln!(out, "{name}_count{} {count}", labels_text(labels, None));
                    }
                }
            }
        }
        out
    }
}

/// `{a="1",b="2"}` (with `le` last for a bucket), or nothing without labels.
fn labels_text(labels: &[(String, String)], le: Option<&str>) -> String {
    let mut pairs: Vec<String> = labels
        .iter()
        .map(|(key, value)| {
            let value = value.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', "\\n");
            format!("{key}=\"{value}\"")
        })
        .collect();
    if let Some(le) = le {
        pairs.push(format!("le=\"{le}\""));
    }
    if pairs.is_empty() { String::new() } else { format!("{{{}}}", pairs.join(",")) }
}

/// A sample value as Prometheus reads it.
fn number(value: f64) -> String {
    if value.is_nan() {
        "NaN".into()
    } else if value.is_infinite() {
        if value > 0.0 { "+Inf".into() } else { "-Inf".into() }
    } else {
        value.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The output of the `metrics` facade's recorder before kernoid's own interface replaced it, unchanged.
    #[test]
    fn counters_gauges_and_histograms_are_rendered_in_the_text_format() {
        let handle = Handle::default();
        metrics::with_local_recorder(Arc::new(handle.clone()), || {
            metrics::describe("requests_total", Kind::Counter, "Requests.\nAll of them.");
            let labels = [("route", "/a\"b"), ("method", "GET")];
            metrics::counter("requests_total", &labels, 2);
            metrics::counter("requests_total", &labels, 1);
            metrics::gauge("open", &[], 1.5);
            metrics::gauge_add("open", &[], -0.5);
            metrics::histogram("duration_seconds", &[], 0.003);
            metrics::histogram("duration_seconds", &[], 0.2);
            metrics::histogram("duration_seconds", &[], 30.0);
            // Another kind under a name taken records nothing.
            metrics::gauge("requests_total", &[], 9.0);
        });
        let text = handle.render();
        let expected = "\
# TYPE duration_seconds histogram
duration_seconds_bucket{le=\"0.005\"} 1
duration_seconds_bucket{le=\"0.01\"} 1
duration_seconds_bucket{le=\"0.025\"} 1
duration_seconds_bucket{le=\"0.05\"} 1
duration_seconds_bucket{le=\"0.1\"} 1
duration_seconds_bucket{le=\"0.25\"} 2
duration_seconds_bucket{le=\"0.5\"} 2
duration_seconds_bucket{le=\"1\"} 2
duration_seconds_bucket{le=\"2.5\"} 2
duration_seconds_bucket{le=\"5\"} 2
duration_seconds_bucket{le=\"10\"} 2
duration_seconds_bucket{le=\"+Inf\"} 3
duration_seconds_sum 30.203
duration_seconds_count 3
# TYPE open gauge
open 1
# HELP requests_total Requests.\\nAll of them.
# TYPE requests_total counter
requests_total{method=\"GET\",route=\"/a\\\"b\"} 3
";
        assert_eq!(text, expected);
    }

    /// Requests through the layer, read back at `/metrics`: the series and lines the facade gave.
    #[test]
    fn requests_are_counted_by_route_pattern_and_served() {
        use http_body_util::BodyExt as _;
        use tower::ServiceExt as _;
        let handle = Handle::default();
        let text = metrics::with_local_recorder(Arc::new(handle.clone()), || {
            let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
            runtime.block_on(async {
                let app = Router::new()
                    .route("/items/{id}", get(|| async { "item" }))
                    .layer(axum::middleware::from_fn(layer))
                    .merge(router(handle.clone()));
                // Anyone can invent methods: they are one series.
                for method in ["BREW", "WHEN", "BREW1"] {
                    let request = axum::http::Request::builder().method(method).uri("/items/1");
                    app.clone().oneshot(request.body(axum::body::Body::empty()).unwrap()).await.unwrap();
                }
                for path in ["/items/1", "/items/2"] {
                    let request = axum::http::Request::get(path).body(axum::body::Body::empty()).unwrap();
                    app.clone().oneshot(request).await.unwrap();
                }
                let request = axum::http::Request::get("/metrics").body(axum::body::Body::empty()).unwrap();
                let response = app.oneshot(request).await.unwrap();
                assert_eq!(response.headers()[header::CONTENT_TYPE], "text/plain; version=0.0.4; charset=utf-8");
                String::from_utf8(response.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap()
            })
        });
        assert!(text.contains("# TYPE kernoid_http_requests_total counter\n"), "{text}");
        assert!(text.contains("kernoid_http_requests_total{method=\"GET\",route=\"/items/{id}\",status=\"200\"} 2\n"));
        assert!(
            text.contains("kernoid_http_requests_total{method=\"other\",route=\"/items/{id}\",status=\"405\"} 3\n")
        );
        assert!(!text.contains("BREW"), "{text}");
        assert!(text.contains("# TYPE kernoid_http_request_duration_seconds histogram\n"));
        assert!(text.contains(
            "kernoid_http_request_duration_seconds_count{method=\"GET\",route=\"/items/{id}\",status=\"200\"} 2\n"
        ));
    }
}
