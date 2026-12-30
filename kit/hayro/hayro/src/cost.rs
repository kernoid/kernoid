//! kernoid: what drawing costs, against the budget of `hayro_syntax::budget`.
//!
//! vello records everything first and rasterizes it at the end. What it records is estimated here before it does; the
//! end is done in bands when it would take long, so that it can be stopped, too.

use crate::Renderer;
use hayro_interpret::hayro_syntax::budget;
use kurbo::{Affine, BezPath, PathEl, Point, Rect};
use std::time::{Duration, Instant};
use vello_cpu::{PixmapMut, RasterizerSettings, RenderContext, Resources, TargetInit};

/// More whole-page paintings than this, one over the other, are rasterized in bands.
const DIRECT_LAYERS: f64 = 500.0;
/// More dashes than this in a path are drawn as a line without gaps.
const MOST_DASHES: f64 = 200_000.0;
/// A path whose curves would become more straight pieces than this is left out: its size is that of a mistake, a curve
/// of 100,000 pieces is some 1,000,000,000 pixels large.
const MOST_PIECES: f64 = 100_000.0;

impl Renderer<'_> {
    /// Counts a path that is about to be recorded; `false` if it has to be left out.
    pub(crate) fn may_draw(&mut self, path: &BezPath, transform: Affine) -> bool {
        if !budget::go_on() {
            return false;
        }

        let target = Rect::new(0.0, 0.0, self.ctx.width() as f64, self.ctx.height() as f64);
        let across = target.width() + target.height();
        let mut around = 0.0;
        let mut pieces = 0.0;
        walk(path, transform, |length, bend| {
            around += length.min(across);
            pieces += (3.0 * bend).sqrt();
        });
        if !(pieces <= MOST_PIECES) {
            budget::leave_out();
            return false;
        }
        let bounds = transform.transform_rect_bbox(path.control_box()).intersect(target);
        self.painted += if bounds.width() > 0.0 && bounds.height() > 0.0 { bounds.area() } else { 0.0 };
        // A strip and its coverage for every four pixels along the outline, on both sides of a line.
        budget::keep(256 + (around * 16.0) as usize)
    }

    /// Whether to leave out the gaps of a dashed path.
    pub(crate) fn too_many_dashes(&self, path: &BezPath, period: f64) -> bool {
        let mut length = 0.0;
        walk(path, Affine::IDENTITY, |segment, _| length += segment);
        let too_many = !(length / period <= MOST_DASHES);
        if too_many {
            budget::leave_out();
        }
        too_many
    }

    /// Counts a layer that is about to be pushed.
    pub(crate) fn count_layer(&mut self) {
        self.painted += self.ctx.width() as f64 * self.ctx.height() as f64;
        budget::keep(512);
    }
}

/// For each segment its length – that of a curve along its control points – and how far a curve is from straight.
fn walk(path: &BezPath, transform: Affine, mut segment: impl FnMut(f64, f64)) {
    let mut start = Point::ZERO;
    let mut last = Point::ZERO;
    let number = |number: f64| if number.is_finite() { number } else { f64::MAX };
    let length = |from: Point, to: Point| number((to - from).hypot());
    // Twice the middle point's distance from the middle of the others.
    let bend = |a: Point, b: Point, c: Point| number((a.to_vec2() + c.to_vec2() - 2.0 * b.to_vec2()).hypot());

    for element in path.elements() {
        match transform * *element {
            PathEl::MoveTo(p) => {
                start = p;
                last = p;
            }
            PathEl::LineTo(p) => {
                segment(length(last, p), 0.0);
                last = p;
            }
            PathEl::QuadTo(p1, p2) => {
                segment(length(last, p1) + length(p1, p2), bend(last, p1, p2));
                last = p2;
            }
            PathEl::CurveTo(p1, p2, p3) => {
                let along = length(last, p1) + length(p1, p2) + length(p2, p3);
                segment(along, bend(last, p1, p2).max(bend(p1, p2, p3)));
                last = p3;
            }
            PathEl::ClosePath => {
                segment(length(last, start), 0.0);
                last = start;
            }
        }
    }
}

/// Rasterizes what `ctx` recorded into `pixels`, four bytes for each; `painted` is how many pixels that touches. What
/// the budget has no time for keeps the pixels it had.
pub(crate) fn rasterize(ctx: &mut RenderContext, painted: f64, target_init: TargetInit, pixels: &mut [u8]) {
    let (width, height) = (ctx.width(), ctx.height());
    let row = usize::from(width) * 4;
    let mut resources = Resources::default();
    let settings = RasterizerSettings { target_init, ..Default::default() };
    ctx.flush();

    if !budget::look() || row == 0 {
        return;
    }

    if painted <= DIRECT_LAYERS * f64::from(width) * f64::from(height) {
        if let Some(target) = PixmapMut::new(width, height, pixels) {
            ctx.render_with(target, &mut resources, settings);
        }
        return;
    }

    let mut y = 0;
    let mut rows = 4;
    while y < height && budget::look() {
        let started = Instant::now();
        let band = rows.min(height - y);
        let from = usize::from(y) * row;
        if let Some(target) = PixmapMut::new(width, band, &mut pixels[from..from + usize::from(band) * row]) {
            ctx.render_with(target, &mut resources, RasterizerSettings { offset: (0, -i32::from(y)), ..settings });
        }
        y += band;
        if started.elapsed() < Duration::from_millis(50) && rows < 512 {
            rows *= 2;
        }
    }
}
