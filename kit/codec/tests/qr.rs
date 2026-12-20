// SPDX-License-Identifier: MIT
//! QR codes against symbols of another, independent encoder.

use kernoid_codec::qr::QrCode;

/// Symbols made by another, independent encoder from the same input, in byte mode at level M (one line each: the
/// version, the input, the modules row by row with `1` for dark).
const VECTORS: &str = include_str!("data/qr-vectors.txt");

#[test]
fn symbols_match_another_encoder_module_for_module() {
    let mut checked = 0;
    for line in VECTORS.lines().filter(|line| !line.is_empty()) {
        let mut fields = line.split('\t');
        let version: usize = fields.next().unwrap().parse().unwrap();
        let input = fields.next().unwrap();
        let modules = fields.next().unwrap();
        let code = QrCode::encode(input.as_bytes()).unwrap();
        assert_eq!(code.version(), version, "{input}");
        assert_eq!(code.size(), version * 4 + 17, "{input}");
        let ours: String = (0..code.size())
            .flat_map(|y| (0..code.size()).map(move |x| (x, y)))
            .map(|(x, y)| if code.dark(x, y) { '1' } else { '0' })
            .collect();
        assert_eq!(ours, modules, "{input}");
        checked += 1;
    }
    assert!(checked >= 5);
}
