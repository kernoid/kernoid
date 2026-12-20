// SPDX-License-Identifier: MIT
//! Every example of the CommonMark specification 0.31.2 (`tests/data/commonmark-spec-0.31.2.json`, CC BY-SA 4.0),
//! rendered with raw HTML and every URL allowed – as the specification's HTML shows them.

mod support;

use kernoid_markup::markdown::{Options, to_html};
use support::json;

#[test]
fn every_example_of_the_specification_passes() {
    let text = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/commonmark-spec-0.31.2.json"))
        .unwrap();
    let json::Json::Array(examples) = json::parse(&text) else { panic!("an array of examples") };
    assert_eq!(examples.len(), 652);
    let mut options = Options::default();
    options.raw_html = true;
    options.unsafe_urls = true;
    let mut failed = Vec::new();
    for example in &examples {
        let markdown = example.get("markdown").unwrap().as_str();
        let expected = example.get("html").unwrap().as_str();
        let got = to_html(markdown, options);
        if got != expected {
            failed.push(format!(
                "example {} ({}):\n{markdown:?}\nexpected {expected:?}\n     got {got:?}",
                example.get("example").unwrap().as_f64(),
                example.get("section").unwrap().as_str()
            ));
        }
    }
    assert!(failed.is_empty(), "{} of {} examples failed:\n\n{}", failed.len(), examples.len(), failed.join("\n\n"));
}
