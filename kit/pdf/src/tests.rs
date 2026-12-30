// SPDX-License-Identifier: MIT
//! What the changes in `../../hayro` are for, on small files made here. Those that would take gigabytes elsewhere say so
//! in a few hundred bytes, and are refused before they take them.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, PoisonError, RwLock};
use std::time::{Duration, Instant};

use hayro::hayro_interpret::font::FontData;
use hayro::hayro_syntax::object::stream::ImageDecodeParams;
use hayro::hayro_syntax::object::{ObjectIdentifier, Stream};

use super::{WHITE as WHITE_PAGE, *};

/// A file of one page of 100 × 100 points; its objects are numbered from 5 on.
fn file(page: &str, content: &str, catalog: &str, objects: &[&str]) -> Vec<u8> {
    let mut all = vec![
        format!("<< /Type /Catalog /Pages 2 0 R {catalog} >>"),
        "<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_owned(),
        format!("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 100 100] /Contents 4 0 R {page} >>"),
        stream("", content),
    ];
    all.extend(objects.iter().map(|object| (*object).to_owned()));
    let mut out = String::from("%PDF-1.7\n");
    let mut places = Vec::new();
    for (index, object) in all.iter().enumerate() {
        places.push(out.len());
        out += &format!("{} 0 obj\n{object}\nendobj\n", index + 1);
    }
    let table = out.len();
    out += &format!("xref\n0 {}\n0000000000 65535 f \n", all.len() + 1);
    for place in places {
        out += &format!("{place:010} 00000 n \n");
    }
    out += &format!("trailer << /Root 1 0 R /Size {} >>\nstartxref\n{table}\n%%EOF\n", all.len() + 1);
    // Latin-1: what is not ASCII is a byte of its own.
    out.chars().map(|c| u8::try_from(u32::from(c)).expect("Latin-1")).collect()
}

fn stream(entries: &str, data: &str) -> String {
    format!("<< {entries} /Length {} >>\nstream\n{data}\nendstream", data.chars().count())
}

/// How often a thread did not end in its time, so that nobody waited for it any longer.
pub(super) static GIVEN_UP: AtomicUsize = AtomicUsize::new(0);

/// Tests run beside each other, and wait for each other's turn. One that measures has this for itself.
static BESIDE: RwLock<()> = RwLock::new(());

/// Draws the page. Whatever the file: the thread ends by itself and soon, not because it is given up.
fn draw(file: Vec<u8>) -> Result<Picture, Error> {
    let _beside = BESIDE.read().unwrap_or_else(PoisonError::into_inner);
    draw_alone(file)
}

fn draw_alone(file: Vec<u8>) -> Result<Picture, Error> {
    let drawn = Document::new(file)?.draw(0, 100);
    assert_eq!(GIVEN_UP.load(Ordering::Relaxed), 0, "a thread did not end");
    drawn
}

/// The same, and how long it took.
fn timed(file: Vec<u8>) -> (Result<Picture, Error>, Duration) {
    let _alone = BESIDE.write().unwrap_or_else(PoisonError::into_inner);
    let begun = Instant::now();
    (draw_alone(file), begun.elapsed())
}

/// The colour at a point, in points from the bottom left.
fn at(picture: &Picture, x: usize, y: usize) -> [u8; 3] {
    let start = ((99 - y) * picture.width as usize + x) * 4;
    [picture.pixels[start], picture.pixels[start + 1], picture.pixels[start + 2]]
}

/// How many pixels of a stretch are not white.
fn drawn(picture: &Picture, x: std::ops::Range<usize>, y: std::ops::Range<usize>) -> usize {
    y.flat_map(|y| x.clone().map(move |x| (x, y))).filter(|(x, y)| at(picture, *x, *y) != [255; 3]).count()
}

const WHITE: [u8; 3] = [255; 3];

#[test]
fn a_page_is_drawn_upright_on_white() {
    let picture = draw(file("", "1 0 0 rg 10 10 20 20 re f", "", &[])).expect("a page");
    assert_eq!((picture.width, picture.height, picture.pixels.len()), (100, 100, 40_000));
    assert_eq!((at(&picture, 20, 20), at(&picture, 20, 80)), ([255, 0, 0], WHITE));
    assert_eq!(picture.missing, Missing::default());
}

#[test]
fn what_is_no_pdf_or_has_no_pages_is_an_error() {
    assert_eq!(Document::new(Vec::new()).expect_err("empty"), Error::Unreadable);
    assert_eq!(Document::new(b"%PDF-1.7\n".to_vec()).expect_err("only a header"), Error::Unreadable);
    let document = Document::new(file("", "", "", &[])).expect("a page");
    assert_eq!(document.draw(1, 100).expect_err("there is one page"), Error::Unreadable);
}

#[test]
fn a_long_page_gets_a_picture_within_the_limits() {
    let long = file("/CropBox [0 0 10 100]", "", "", &[]);
    let long = String::from_utf8(long).expect("ASCII").replace("/MediaBox [0 0 100 100]", "/MediaBox [0 0 10 14400]");
    let long = long.replace("/CropBox [0 0 10 100]", "");
    let picture = Document::new(long.into_bytes()).expect("a page").draw(0, 60_000).expect("a picture");
    assert!(picture.height <= 16_384 && picture.width >= 1, "{} × {}", picture.width, picture.height);
}

// Marks do not hide text: https://github.com/LaurenzV/hayro/pull/2216.

fn multiplied(group: &str) -> [u8; 3] {
    let form = stream(
        &format!(
            "/Type /XObject /Subtype /Form /BBox [0 0 100 100] /Group << /S /Transparency {group} >> \
             /Resources << /ExtGState << /M << /BM /Multiply >> >> >>"
        ),
        "/M gs 0 1 0 rg 0 0 100 100 re f",
    );
    let page = "/Resources << /XObject << /G 5 0 R >> >>";
    at(&draw(file(page, "1 0 0 rg 0 0 100 100 re f /G Do", "", &[&form])).expect("a page"), 50, 50)
}

#[test]
fn only_an_isolated_group_does_not_see_the_page() {
    assert_eq!(multiplied(""), [0, 0, 0]);
    assert_eq!(multiplied("/I true"), [0, 255, 0]);
}

// Layers.

/// Whether what is marked with `properties` (`/L`) is shown; object 5 is a layer that is on, 6 one that is off.
fn shown(properties: &str, configuration: &str, usage: &str) -> bool {
    let page = format!("/Resources << /Properties << /L {properties} >> >>");
    let catalog = format!("/OCProperties << /OCGs [5 0 R 6 0 R] /D << /OFF [6 0 R] {configuration} >> >>");
    let on = format!("<< /Type /OCG /Name (on) /Usage << {usage} >> >>");
    let objects = [on.as_str(), "<< /Type /OCG /Name (off) >>"];
    let picture = draw(file(&page, "/OC /L BDC 0 0 100 100 re f EMC", &catalog, &objects)).expect("a page");
    at(&picture, 50, 50) != WHITE
}

#[test]
fn layers_follow_expressions() {
    let with = |expression: &str| shown(&format!("<< /Type /OCMD /VE {expression} >>"), "", "");
    assert!(with("[/Or 5 0 R 6 0 R]") && !with("[/And 5 0 R 6 0 R]"));
    assert!(with("[/Not 6 0 R]") && !with("[/Not [/Or 5 0 R 6 0 R]]"));
    // Not an expression: the policy decides, and names nothing.
    assert!(with("[/Xor 5 0 R 6 0 R]"));
}

#[test]
fn a_membership_need_not_be_an_object_of_its_own() {
    assert!(shown("<< /Type /OCMD /OCGs [5 0 R 6 0 R] /P /AnyOn >>", "", ""));
    assert!(!shown("<< /Type /OCMD /OCGs [5 0 R 6 0 R] /P /AllOn >>", "", ""));
}

#[test]
fn a_layer_is_on_only_if_all_its_uses_are() {
    let usage = "/View << /ViewState /ON >> /Print << /PrintState /OFF >>";
    let of = |categories: &str| format!("<< /Event /View /Category [{categories}] /OCGs [5 0 R] >>");
    let with = |applications: &str| shown("5 0 R", &format!("/AS [{applications}]"), usage);
    let (view, print) = (of("/View"), of("/Print"));
    assert!(with(&view) && !with(&print) && !with(&of("/View /View /View /Print")));
    assert!(!with(&format!("{view} {print}")) && !with(&format!("{print} {view}")));
    assert!(with(&print.replace("/Event /View", "/Event /Print")), "not for viewing");
}

#[test]
fn an_annotation_can_be_in_a_layer() {
    let page = |layer: &str| {
        let page = format!("/Annots [<< /Subtype /Square /IC [1 0 0] /Rect [10 10 90 90] /OC {layer} >>]");
        let layers = "/OCProperties << /OCGs [5 0 R 6 0 R] /D << /OFF [6 0 R] >> >>";
        let objects = ["<< /Type /OCG /Name (on) >>", "<< /Type /OCG /Name (off) >>"];
        at(&draw(file(&page, "", layers, &objects)).expect("a page"), 50, 50)
    };
    assert_eq!((page("5 0 R"), page("6 0 R")), ([255, 0, 0], WHITE));
}

// Fields and annotations without an appearance.

fn with_annotation(annotation: &str) -> Picture {
    let page = format!("/Annots [<< /Type /Annot {annotation} >>]");
    let form = "/AcroForm << /DA (/Helv 0 Tf 0 g) /Fields [] >>";
    draw(file(&page, "", form, &["<< /FT /Tx /V (parent) /Kids [] >>"])).expect("a page")
}

#[test]
fn fields_without_an_appearance_show_their_value() {
    for (what, field) in [
        ("text", "/FT /Tx /V (value)"),
        ("lines", "/FT /Tx /Ff 4096 /V (some words\\rin lines)"),
        ("cells", "/FT /Tx /Ff 16777216 /MaxLen 4 /V (1234)"),
        ("a parent's", "/Parent 5 0 R"),
        ("a list", "/FT /Ch /Opt [(one) (two)] /V (two)"),
        ("a choice", "/FT /Ch /Ff 131072 /Opt [[(1) (one)]] /V (1)"),
        ("a check box", "/FT /Btn /AS /Yes"),
        ("a radio button", "/FT /Btn /Ff 32768 /AS /Yes"),
        ("a button", "/FT /Btn /Ff 65536 /MK << /CA (Send) >>"),
        ("turned", "/FT /Tx /V (value) /MK << /R 90 >>"),
    ] {
        let picture = with_annotation(&format!("/Subtype /Widget /Rect [20 40 80 60] {field}"));
        assert!(drawn(&picture, 20..80, 40..60) > 20, "{what}");
        assert_eq!(drawn(&picture, 0..100, 0..38) + drawn(&picture, 0..100, 62..100), 0, "{what} stays in its field");
        assert_eq!(picture.missing, Missing::default(), "{what}");
    }
}

#[test]
fn a_field_that_is_off_or_hidden_shows_nothing() {
    for field in ["/FT /Btn /AS /Off", "/FT /Tx", "/FT /Sig", "/FT /Tx /F 2 /V (hidden)"] {
        let picture = with_annotation(&format!("/Subtype /Widget /Rect [20 40 80 60] {field}"));
        assert_eq!(drawn(&picture, 0..100, 0..100), 0, "{field}");
    }
    // It has an appearance for being on, none for being off.
    let page = "/Annots [<< /Subtype /Widget /FT /Btn /AS /Off /MK << /BG [1 0 0] >> /Rect [20 40 80 60] \
        /AP << /N << /Yes 5 0 R >> >> >>]";
    let on = stream("/Type /XObject /Subtype /Form /BBox [0 0 60 20]", "0 0 60 20 re f");
    assert_eq!(drawn(&draw(file(page, "", "", &[&on])).expect("a page"), 0..100, 0..100), 0);
}

#[test]
fn a_character_without_a_font_is_told() {
    // U+10FFFE.
    let picture = with_annotation("/Subtype /Widget /FT /Tx /Rect [20 40 80 60] /V <feffdbffdffe>");
    assert!(picture.missing.fonts && drawn(&picture, 20..80, 40..60) > 0);
}

#[test]
fn annotations_without_an_appearance_are_drawn() {
    for annotation in [
        "/Subtype /Highlight",
        "/Subtype /Underline",
        "/Subtype /StrikeOut",
        "/Subtype /Squiggly",
        "/Subtype /Highlight /QuadPoints [20 60 80 60 20 40 80 40]",
        "/Subtype /Square",
        "/Subtype /Circle",
        "/Subtype /Line /L [20 50 80 50] /LE [/OpenArrow /Diamond]",
        "/Subtype /PolyLine /Vertices [20 40 50 60 80 40]",
        "/Subtype /Polygon /Vertices [20 40 50 60 80 40]",
        "/Subtype /Ink /InkList [[20 40 50 60 80 40]]",
        "/Subtype /FreeText /DA (/Helv 9 Tf) /Contents (Text)",
        "/Subtype /Text",
        "/Subtype /Stamp /Name /Approved",
        "/Subtype /Caret",
        "/Subtype /FileAttachment",
        "/Subtype /Redact",
        "/Subtype /Link /Border [0 0 1]",
        "/Subtype /Sound",
    ] {
        let picture = with_annotation(&format!("{annotation} /Rect [20 40 80 60]"));
        assert!(drawn(&picture, 18..82, 38..62) > 20, "{annotation}");
    }
    for annotation in ["/Subtype /Popup", "/Subtype /Link", "/Subtype /Square /C []", "/Subtype /Line /L [1]"] {
        let picture = with_annotation(&format!("{annotation} /Rect [20 40 80 60]"));
        assert_eq!(drawn(&picture, 0..100, 0..100), 0, "{annotation}");
    }
}

#[test]
fn a_mark_without_an_appearance_leaves_the_text_readable() {
    let page = "/Annots [<< /Subtype /Highlight /C [1 1 0] /Rect [0 0 100 100] >>]";
    let picture = draw(file(page, "0 0 1 rg 0 0 50 100 re f", "", &[])).expect("a page");
    assert_eq!((at(&picture, 25, 50), at(&picture, 75, 50)), ([0, 0, 0], [255, 255, 0]));
}

// Limits.

#[test]
fn a_picture_that_claims_to_be_huge_takes_neither_time_nor_memory() {
    let with = |entries: &str| {
        let size = "/Type /XObject /Subtype /Image /Width 200000 /Height 200000";
        let huge = stream(&format!("{size} {entries}"), "x");
        let page = "/Resources << /XObject << /I 5 0 R >> >>";
        let (result, took) = timed(file(page, "100 0 0 100 0 0 cm /I Do", "", &[&huge]));
        assert!(took < TIME, "{entries}");
        result
    };
    // 120 GB, of which there is one byte: the line it belongs to is drawn, as other viewers do.
    assert!(with("/BitsPerComponent 8 /ColorSpace /DeviceRGB").is_ok());
    // One bit for each pixel, which would be a byte each.
    let bits = with("/BitsPerComponent 1 /ColorSpace /DeviceGray");
    assert_eq!(bits.expect_err("40 GB"), Error::TooLarge);
    // A fax may well be that large in a few bytes.
    let fax = with(
        "/BitsPerComponent 1 /ColorSpace /DeviceGray /Filter /CCITTFaxDecode /DecodeParms << /K -1 /Columns 200000 /Rows 200000 >>",
    );
    assert!(fax.is_ok() || fax.is_err_and(|error| error == Error::TooLarge));
}

#[test]
fn forms_that_draw_each_other_many_times_end() {
    // Twelve levels that each draw the next eight times.
    let forms: Vec<_> = (0..12)
        .map(|level| {
            let next = format!("/Resources << /XObject << /X {} 0 R >> >>", 6 + level);
            stream(&format!("/Type /XObject /Subtype /Form /BBox [0 0 100 100] {next}"), &"/X Do ".repeat(8))
        })
        .chain([stream("/Type /XObject /Subtype /Form /BBox [0 0 100 100]", "0 0 9 9 re f")])
        .collect();
    let forms: Vec<_> = forms.iter().map(String::as_str).collect();
    let page = "/Resources << /XObject << /X 5 0 R >> >>";
    let error = draw(file(page, "/X Do", "", &forms)).expect_err("68 thousand million squares");
    assert!(matches!(error, Error::TooLarge | Error::TooSlow), "{error}");
}

#[test]
fn a_file_within_itself_ends() {
    let page = "/Resources << /XObject << /X 5 0 R >> >>";
    let own = stream(
        "/Type /XObject /Subtype /Form /BBox [0 0 100 100] /Resources << /XObject << /X 5 0 R >> >>",
        "0 0 9 9 re f /X Do",
    );
    assert!(draw(file(page, "/X Do", "", &[&own])).is_ok());
    let field = "/Annots [5 0 R]";
    let own = "<< /Subtype /Widget /Rect [0 0 50 50] /Parent 5 0 R >>";
    assert!(draw(file(field, "", "", &[own])).is_ok());
}

#[test]
fn closing_stops_the_drawing() {
    // Each square is an instruction; there are enough for a while.
    let document = Document::new(file("", &"0 0 100 100 re f ".repeat(200_000), "", &[])).expect("a page");
    let document = Arc::new(document);
    let drawing = {
        let document = document.clone();
        std::thread::spawn(move || document.draw(0, 4000))
    };
    std::thread::sleep(Duration::from_millis(20));
    document.close();
    assert_eq!(drawing.join().expect("no panic").expect_err("closed"), Error::Closed);
    assert_eq!(document.draw(0, 100).expect_err("closed"), Error::Closed);
}

#[test]
fn a_panic_is_an_error_and_the_next_file_is_drawn() {
    let failed = guarded(&Arc::default(), || -> Result<(), Error> { panic!("on purpose") });
    assert_eq!(failed.err(), Some(Error::Failed));
    assert!(draw(file("", "", "", &[])).is_ok());
}

/// A file of one page that draws a picture, a shading or whatever else its resources name.
fn with_resources(resources: &str, content: &str, objects: &[&str]) -> Result<Picture, Error> {
    draw(file(&format!("/Resources << {resources} >>"), content, "", objects))
}

fn too_much(what: &str, result: Result<Picture, Error>) {
    let error = result.expect_err(what);
    assert!(matches!(error, Error::TooLarge | Error::TooSlow), "{what}: {error}");
}

/// JPEG 2000 without a picture in it: size, components, and the exponents of the precincts and of the code blocks.
fn jpeg_2000(side: u32, components: u16, levels: u8, precinct: u8, block: u8) -> String {
    let mut out = vec![0xff, 0x4f];
    let mut segment = |marker: u8, data: &[u8]| {
        out.extend([0xff, marker]);
        out.extend((data.len() as u16 + 2).to_be_bytes());
        out.extend(data);
    };
    let mut size = vec![0, 0];
    for number in [side, side, 0, 0, side, side, 0, 0] {
        size.extend(number.to_be_bytes());
    }
    size.extend(components.to_be_bytes());
    size.extend([7, 1, 1].repeat(components.into()));
    segment(0x51, &size);
    segment(
        0x52,
        &[&[1, 0, 0, 1, 0, levels, block, block, 0, 1][..], &vec![precinct; usize::from(levels) + 1]].concat(),
    );
    segment(0x5c, &vec![0x40; 2 + 3 * usize::from(levels)]);
    out.extend([0xff, 0x90, 0, 10, 0, 0, 0, 0, 0, 15, 0, 1, 0xff, 0x93, 0, 0xff, 0xd9]);
    out.into_iter().map(char::from).collect()
}

#[test]
fn jpeg_2000_is_refused_before_it_takes_its_memory() {
    // A small one before the large one hides nothing.
    let small = jpeg_2000(9, 1, 0, 0xff, 4);
    for (what, before, side, components, levels, precinct, block) in [
        ("precincts of two pixels", "", 12_000, 1, 1, 0x11, 0),
        ("small code blocks", "", 14_000, 1, 5, 0xff, 0),
        ("many components", "", 300, 16_000, 0, 0xff, 0),
        ("a second one", &small, 12_000, 1, 1, 0x11, 0),
    ] {
        let entries = format!(
            "/Type /XObject /Subtype /Image /Width {side} /Height {side} /BitsPerComponent 8 /ColorSpace /DeviceGray \
             /Filter /JPXDecode"
        );
        let image = stream(&entries, &(before.to_owned() + &jpeg_2000(side, components, levels, precinct, block)));
        let page = "/Resources << /XObject << /I 5 0 R >> >>";
        let (result, took) = timed(file(page, "100 0 0 100 0 0 cm /I Do", "", &[&image]));
        assert_eq!(result.expect_err(what), Error::TooLarge, "{what}");
        assert!(took < Duration::from_secs(1), "{what}");
    }
}

#[test]
fn functions_end_within_the_limits() {
    // Levels that each put sixteen of the next beside each other.
    let wide = |levels: usize| {
        let mut functions: Vec<_> = (0..levels)
            .map(|level| {
                let next = format!("{} 0 R ", 6 + level).repeat(16);
                let bounds: String = (1..16).map(|bound| format!("{} ", f64::from(bound) / 16.0)).collect();
                let encode = "0 1 ".repeat(16);
                format!("<< /FunctionType 3 /Domain [0 1] /Functions [{next}] /Bounds [{bounds}] /Encode [{encode}] >>")
            })
            .collect();
        functions.push("<< /FunctionType 2 /Domain [0 1] /C0 [0 0 0] /C1 [1 1 1] /N 1 >>".to_owned());
        functions
    };
    let shading = "/Shading << /S << /ShadingType 2 /ColorSpace /DeviceRGB /Function 5 0 R /Coords [0 0 100 100] >> >>";
    let seven = wide(7);
    let seven: Vec<_> = seven.iter().map(String::as_str).collect();
    too_much("stitched", with_resources(shading, "/S sh", &seven));
    // What they take counts where they are made: with less memory than that they are refused.
    let stopped = |resources: &str, content: &str, objects: &[&str], memory| {
        let page = format!("/Resources << {resources} >>");
        let pdf = Pdf::new(file(&page, content, "", objects)).expect("a file");
        budget::run(budget(memory), || picture(&pdf, 0, 9, 9).map(drop)).1.stopped
    };
    let three = wide(3);
    let three: Vec<_> = three.iter().map(String::as_str).collect();
    assert_eq!(stopped(shading, "/S sh", &three, 200_000), Some(Stop::Memory));
    assert_eq!(stopped(shading, "/S sh", &three, 20_000_000), None);

    // A long program whose result jumps from pixel to pixel, so that it runs for each of ten thousand.
    let long = stream(
        "/FunctionType 4 /Domain [0 1 0 1] /Range [0 1 0 1 0 1]",
        &format!("{{ 1e6 mul sin exch 1e6 mul sin {} 0 }}", "dup mul sqrt ".repeat(100_000)),
    );
    let shading = "/Shading << /S << /ShadingType 1 /ColorSpace /DeviceRGB /Function 5 0 R \
                   /Matrix [100 0 0 100 0 0] >> >>";
    too_much("a program", with_resources(shading, "/S sh", &[&long]));

    // The same for each colour of a picture.
    let short = stream(
        "/FunctionType 4 /Domain [0 1 0 1] /Range [0 1 0 1 0 1]",
        &format!("{{ {} 0 }}", "dup mul sqrt ".repeat(10_000)),
    );
    let size = "/Width 300 /Height 300 /BitsPerComponent 8 /ColorSpace [/DeviceN [/A /B] /DeviceRGB 6 0 R]";
    // Each of its own: a colour that was there before is not computed again.
    let colours: String = (0..90_000_u32).flat_map(|n| [(n >> 8) as u8, n as u8]).map(char::from).collect();
    let image = stream(&format!("/Type /XObject /Subtype /Image {size}"), &colours);
    let result = with_resources("/XObject << /I 5 0 R >>", "100 0 0 100 0 0 cm /I Do", &[&image, &short]);
    too_much("a picture's colours", result);

    // What a program takes once it is translated counts, too.
    let long = stream(
        "/FunctionType 4 /Domain [0 1] /Range [0 1 0 1 0 1]",
        &format!("{{ {} dup dup }}", "dup pop ".repeat(100_000)),
    );
    let colour = "/ColorSpace << /C [/Separation /X /DeviceRGB 5 0 R] >>";
    assert_eq!(stopped(colour, "/C cs 0.5 scn 0 0 9 9 re f", &[&long], 1_500_000), Some(Stop::Memory));
    assert_eq!(stopped(colour, "/C cs 0.5 scn 0 0 9 9 re f", &[&long], 20_000_000), None);
}

#[test]
fn lists_that_name_one_object_again_and_again_end() {
    let field = "/Type /Annot /Subtype /Widget /Rect [5 5 95 60]";
    let long = format!("(\u{fe}\u{ff}{})", "N-".repeat(19_990));
    // Each reference is followed anew.
    let padded = format!("{}7", " ".repeat(3_000_000));
    let points =
        format!("<< /Type /Annot /Subtype /Highlight /Rect [0 0 90 90] /QuadPoints [{}] >>", "6 0 R ".repeat(40_000));
    too_much("numbers", draw(file("/Annots [5 0 R]", "", "", &[&points, &padded])));
    // A choice whose names are read for each field: it may be drawn, but in time and without holding them all.
    let choice = format!("<< {field} /FT /Ch /Ff 131072 /V (x) /Opt [{}] >>", "6 0 R ".repeat(5_000));
    let (_, took) = timed(file(&format!("/Annots [{}]", "5 0 R ".repeat(200)), "", "", &[&choice, &long]));
    assert!(took < TIME + Duration::from_secs(1));
}

/// Runs the test `name` in a process of its own, as what it does to this one is for good; true within that.
fn alone(name: &str) -> bool {
    if std::env::var_os("PDF_ALONE").is_some() {
        return true;
    }
    let output = std::process::Command::new(std::env::current_exe().expect("this program"))
        .args(["--exact", &format!("tests::{name}"), "--nocapture"])
        .env("PDF_ALONE", "1")
        .output()
        .expect("it starts");
    let said = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success() && said.contains("1 passed"), "{said}{}", String::from_utf8_lossy(&output.stderr));
    false
}

fn no_other_is_begun() {
    let begun = Instant::now();
    assert_eq!(draw_beside(), Err(Error::Busy));
    assert!(begun.elapsed() < Duration::from_secs(1));
}

fn draw_beside() -> Result<Missing, Error> {
    Document::new(file("", "", "", &[]))?.draw(0, 100).map(|picture| picture.missing)
}

#[test]
fn what_takes_memory_and_never_asks_is_put_to_sleep() {
    if !alone("what_takes_memory_and_never_asks_is_put_to_sleep") {
        return;
    }
    let most = Arc::new(AtomicUsize::new(0));
    let taken = most.clone();
    let error = guarded(&Arc::default(), move || -> Result<(), Error> {
        loop {
            std::mem::forget(Vec::<u8>::with_capacity(1 << 20));
            taken.fetch_add(1 << 20, Ordering::Relaxed);
        }
    });
    assert_eq!(error.err(), Some(Error::TooLarge));
    let before = most.load(Ordering::Relaxed);
    assert!(before > MEMORY && before <= MEMORY + MEMORY / 4, "{before}");
    no_other_is_begun();
    assert_eq!(most.load(Ordering::Relaxed), before);
}

#[test]
fn what_goes_on_after_its_time_is_put_to_sleep_or_ends_before_another_begins() {
    if !alone("what_goes_on_after_its_time_is_put_to_sleep_or_ends_before_another_begins") {
        return;
    }
    // Neither asks nor allocates, and ends some time.
    let begun = Instant::now();
    let error = guarded(&Arc::default(), move || {
        while begun.elapsed() < TIME + GRACE + Duration::from_secs(2) {
            std::hint::spin_loop();
        }
        Ok(())
    });
    assert_eq!(error.err(), Some(Error::TooSlow));
    assert_eq!(GIVEN_UP.load(Ordering::Relaxed), 1);
    no_other_is_begun();
    std::thread::sleep(Duration::from_secs(3));
    assert_eq!(draw_beside(), Ok(Missing::default()));

    // Allocates and never ends.
    let rounds = Arc::new(AtomicUsize::new(0));
    let counted = rounds.clone();
    let error = guarded(&Arc::default(), move || -> Result<(), Error> {
        loop {
            std::hint::black_box(vec![0_u8; 100]);
            counted.fetch_add(1, Ordering::Relaxed);
        }
    });
    assert_eq!(error.err(), Some(Error::TooSlow));
    std::thread::sleep(LAST);
    let before = rounds.load(Ordering::Relaxed);
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(rounds.load(Ordering::Relaxed), before);
    no_other_is_begun();
}

#[test]
#[cfg(unix)]
fn while_the_program_is_stopped_no_time_passes() {
    if !alone("while_the_program_is_stopped_no_time_passes") {
        return;
    }
    // As a phone does with an app that is not in sight, for longer than a drawing may take in all.
    let begun = Instant::now();
    let pause = TIME + GRACE + LAST;
    let own = std::process::id();
    let mut other = std::process::Command::new("sh")
        .args(["-c", &format!("sleep 1; kill -STOP {own}; sleep {}; kill -CONT {own}", pause.as_secs())])
        .spawn()
        .expect("a shell");
    let drawn = guarded(&Arc::default(), || {
        for _ in 0..40 {
            std::thread::sleep(Duration::from_millis(50));
            drop(std::hint::black_box(vec![0_u8; 100]));
            if !budget::go_on() {
                break;
            }
        }
        Ok(())
    });
    other.wait().expect("it ends");
    assert!(begun.elapsed() > pause, "it was not stopped");
    assert_eq!(drawn, Ok(((), false)));
    assert_eq!(draw_beside(), Ok(Missing::default()));
}

// Nothing is missing without a word, and none is said where nothing is missing.

#[test]
fn what_cannot_be_read_is_told() {
    let broken = stream("/Filter /FlateDecode", "no flate");
    let form = stream("/Type /XObject /Subtype /Form /BBox [0 0 9 9] /Filter /FlateDecode", "no flate");
    let unread = "/Resources << /XObject << /X 5 0 R >> >>";
    for (what, page, content, object) in [
        ("a form", unread, "/X Do", form.as_str()),
        ("an object that is none", unread, "/X Do", "7"),
        ("an object that is not there", unread, "/Y Do", "7"),
        ("a shading", "", "/S sh", ""),
        ("an appearance", "/Annots [<< /Subtype /Square /Rect [0 0 9 9] /AP << /N 5 0 R >> >>]", "", broken.as_str()),
        ("an instruction", "", "0 0 9 9 re f oops", ""),
        ("a path", "", "0 0 9 re f", ""),
        ("a picture in the text", "", "BI /W 9 /H 9 /BPC 8 /CS /Nothing ID x EI", ""),
    ] {
        let picture = draw(file(page, content, "", &[object])).expect(what);
        assert!(picture.missing.parts || picture.missing.images, "{what}");
    }
    // The page itself.
    let whole = String::from_utf8(file("", "0 0 9 9 re f", "", &[])).expect("ASCII");
    let picture = draw(whole.replace("<<  /Length", "<< /Filter /FlateDecode /Length").into_bytes()).expect("a page");
    assert!(picture.missing.parts);
    let picture = draw(whole.replace("/Contents 4 0 R", "/Contents 9 0 R").into_bytes()).expect("a page");
    assert!(picture.missing.parts);
}

/// IBM Plex Sans, with outlines that are "broken", or "empty" as ConTeXt writes a space.
fn plex(outlines_are: &str) -> Vec<u8> {
    let mut font = include_bytes!("../../flutter/kernoid_ui/assets/fonts/IBMPlexSans-Regular.ttf").to_vec();
    let number = |at: usize| u32::from_be_bytes(font[at..at + 4].try_into().expect("four bytes")) as usize;
    let table = (12..).step_by(16).find(|at| &font[*at..at + 4] == b"glyf").expect("outlines");
    let outlines = number(table + 8)..number(table + 8) + number(table + 12);
    let table = (12..).step_by(16).find(|at| &font[*at..at + 4] == b"loca").expect("their places");
    let places = number(table + 8)..number(table + 8) + number(table + 12);
    match outlines_are {
        "broken" => font[outlines].fill(0xff),
        // Each has ten bytes, all zero: no contours, and not how long its instructions are.
        "empty" => {
            font[outlines].fill(0);
            for (index, place) in font[places].as_chunks_mut::<4>().0.iter_mut().enumerate() {
                *place = (index as u32 * 10).to_be_bytes();
            }
        }
        _ => {}
    }
    font
}

#[test]
fn a_letter_whose_outline_is_broken_is_told() {
    let told = |outlines_are: &str| {
        let data = stream("", &plex(outlines_are).iter().map(|byte| char::from(*byte)).collect::<String>());
        let font = "<< /Type /Font /Subtype /TrueType /BaseFont /Own /Encoding /WinAnsiEncoding /FirstChar 65 \
                    /LastChar 65 /Widths [600] /FontDescriptor << /Type /FontDescriptor /Flags 32 /FontFile2 6 0 R >> >>";
        let content = "BT /F 40 Tf 10 20 Td (A) Tj ET";
        let picture = with_resources("/Font << /F 5 0 R >>", content, &[font, &data]).expect("a page");
        (drawn(&picture, 0..100, 0..100) > 0, picture.missing.parts)
    };
    assert_eq!((told("sound"), told("broken")), ((true, false), (false, true)));
    assert_eq!(told("empty"), (false, false));
}

#[test]
fn an_empty_letter_is_looked_up_in_its_own_font_of_a_collection() {
    // As the system's fonts come: several in one file, each with tables whose places count from the file's start.
    let fonts = [plex("sound"), plex("empty"), plex("broken")];
    let mut collection = b"ttcf\0\x01\0\0\0\0\0\x03".to_vec();
    let mut start = collection.len() + 4 * fonts.len();
    for font in &fonts {
        collection.extend((start as u32).to_be_bytes());
        start += font.len().next_multiple_of(4);
    }
    for mut font in fonts {
        let start = collection.len() as u32;
        for table in 0..usize::from(u16::from_be_bytes([font[4], font[5]])) {
            let place = &mut font[12 + table * 16 + 8..][..4];
            let moved = start + u32::from_be_bytes((&*place).try_into().expect("four bytes"));
            place.copy_from_slice(&moved.to_be_bytes());
        }
        collection.extend(font);
        collection.resize(collection.len().next_multiple_of(4), 0);
    }
    let collection: FontData = Arc::new(collection);

    let font = "<< /Type /Font /Subtype /TrueType /BaseFont /Other /Encoding /WinAnsiEncoding >>";
    let content = "BT /F 40 Tf 10 20 Td (A) Tj ET";
    let pdf = Pdf::new(file("/Resources << /Font << /F 5 0 R >> >>", content, "", &[font])).expect("a file");
    let told = |index: u32| {
        let collection = collection.clone();
        let settings = InterpreterSettings {
            font_resolver: Arc::new(move |_| Some((collection.clone(), index))),
            ..InterpreterSettings::default()
        };
        let scale = PixmapSettings { x_scale: 1.0, y_scale: 1.0, bg_color: WHITE_PAGE };
        let (picture, report) = budget::run(budget(100 << 20), || {
            hayro::render(&pdf.pages()[0], &RenderCache::new(), &settings, &RenderSettings::default(), &scale)
                .data_as_u8_slice()
                .iter()
                .any(|byte| *byte != 255)
        });
        (picture, report.incomplete)
    };
    assert_eq!([told(0), told(1), told(2)], [(true, false), (false, false), (false, true)]);
}

#[test]
fn what_is_sound_has_no_hint() {
    let font = "/Resources << /Font << /F << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> >> >>";
    for (what, page, content) in [
        ("empty", "", ""),
        ("text", font, "BT /F 9 Tf 9 9 Td (Text) Tj ET"),
        ("dashes", "", "[3 1] 0 d 0 0 m 100 100 l S"),
        ("for other programs", "", "BX unknown EX 0 0 9 9 re f"),
        ("no line", "", "0 0 m 0 0 l S"),
    ] {
        assert_eq!(draw(file(page, content, "", &[])).expect(what).missing, Missing::default(), "{what}");
    }
}

#[test]
fn a_field_shows_its_value_if_the_file_says_that_its_appearance_is_old() {
    let old = stream("/Type /XObject /Subtype /Form /BBox [0 0 60 20]", "1 0 0 rg 0 0 60 20 re f");
    let page = "/Annots [<< /Subtype /Widget /FT /Tx /V (value) /Rect [20 40 80 60] /AP << /N 5 0 R >> >>]";
    let with = |entries: &str| {
        let form = format!("/AcroForm << /DA (/Helv 0 Tf 0 g) /Fields [] {entries} >>");
        draw(file(page, "", &form, &[&old])).expect("a page")
    };
    assert_eq!(at(&with(""), 21, 41), [255, 0, 0]);
    let renewed = with("/NeedAppearances true");
    assert_eq!(at(&renewed, 21, 41), WHITE);
    assert!(drawn(&renewed, 20..80, 40..60) > 20);
    // Without a value the old one is all there is.
    for value in ["", "/V null"] {
        let page = page.replace("/V (value)", value);
        let form = "/AcroForm << /Fields [] /NeedAppearances true >>";
        assert_eq!(at(&draw(file(&page, "", form, &[&old])).expect("a page"), 21, 41), [255, 0, 0], "{value}");
    }
}

// A font that stands in may lack a character.

#[test]
fn a_letter_of_a_font_that_is_not_there_is_the_right_one_or_missing() {
    let shown = |name: &str, codes: &str, unicode: &str| {
        let font = format!(
            "<< /Type /Font /Subtype /Type0 /BaseFont /{name} /Encoding /Identity-H {unicode} /DescendantFonts [<< \
             /Type /Font /Subtype /CIDFontType2 /BaseFont /{name} /CIDSystemInfo << /Registry (Adobe) \
             /Ordering (Identity) /Supplement 0 >> >>] >>"
        );
        let map = stream(
            "",
            "1 begincodespacerange <0000> <ffff> endcodespacerange 2 beginbfchar <0001> <0041> <0002> <0416> endbfchar",
        );
        let content = format!("BT /F 40 Tf 10 20 Td <{codes}> Tj ET");
        let picture = with_resources("/Font << /F 5 0 R >>", &content, &[&font, &map]).expect("a page");
        (drawn(&picture, 0..100, 0..100), picture.missing.fonts, picture.pixels)
    };
    let map = "/ToUnicode 6 0 R";
    // The file says that it is an A.
    let (ink, told, letter) = shown("Arial", "0001", map);
    assert!(ink > 0 && !told);
    // A Cyrillic letter, which the font standing in lacks: missing, not another letter, and told.
    let (ink, told, _) = shown("Arial", "0002", map);
    assert!(ink == 0 && told);
    // The file says nothing: the 36th glyph of Arial is its A, that of a font nobody knows is anything.
    let (_, told, usual) = shown("Arial", "0024", "");
    assert!(!told && usual == letter);
    // Beyond ASCII: a quotation mark, and a Cyrillic letter that the font standing in lacks.
    let (ink, told, _) = shown("TimesNewRomanPS-BoldMT", "00b3", "");
    assert!(ink > 0 && !told);
    let (ink, told, _) = shown("ArialMT", "025a", "");
    assert!(ink == 0 && told);
    for name in ["Arial-Black", "ABCDEF+Arial", "Unknown"] {
        let (ink, told, _) = shown(name, "0024", "");
        assert!(ink == 0 && told, "{name}");
    }
}

#[test]
fn a_font_of_pictures_that_is_not_there_does_not_become_letters() {
    let shown = |name: &str, text: &str| {
        let simple = format!("<< /Type /Font /Subtype /TrueType /BaseFont /{name} /Encoding /WinAnsiEncoding >>");
        let wide = format!(
            "<< /Type /Font /Subtype /Type0 /BaseFont /{name} /Encoding /Identity-H /ToUnicode 7 0 R /DescendantFonts [<< \
             /Type /Font /Subtype /CIDFontType2 /BaseFont /{name} /CIDSystemInfo << /Registry (Adobe) \
             /Ordering (Identity) /Supplement 0 >> >>] >>"
        );
        let map = stream(
            "",
            "1 begincodespacerange <0000> <ffff> endcodespacerange 2 beginbfchar <0020> <0020> <0061> <0061> endbfchar",
        );
        ["S", "W"].map(|font| {
            let text = if font == "S" { format!("({text})") } else { format!("<{:04x}>", text.as_bytes()[0]) };
            let content = format!("BT /{font} 40 Tf 10 20 Td {text} Tj ET");
            let picture =
                with_resources("/Font << /S 5 0 R /W 6 0 R >>", &content, &[&simple, &wide, &map]).expect("a page");
            (drawn(&picture, 0..100, 0..100), picture.missing.fonts, picture.pixels)
        })
    };
    for name in ["Wingdings-Regular", "Wingdings3", "ABCDEF+Webdings"] {
        assert!(shown(name, "a").iter().all(|(ink, told, _)| *ink == 0 && *told), "{name}");
        let [(ink, told, _), _] = shown(name, " ");
        assert!(ink == 0 && !told, "{name}");
    }
    // Windows' name of Symbol: an alpha, as there, and no letter a.
    let [(ink, told, alpha), _] = shown("SymbolMT", "a");
    assert!(ink > 0 && !told);
    let [(_, _, usual), _] = shown("Symbol", "a");
    let [(_, _, letter), _] = shown("Arial", "a");
    assert!(alpha == usual && alpha != letter);
}

#[test]
fn a_character_that_the_font_standing_in_lacks_is_not_another_one() {
    // Chinese with a font that has none.
    let plex: FontData = Arc::new(include_bytes!("../../flutter/kernoid_ui/assets/fonts/IBMPlexSans-Regular.ttf"));
    let settings = InterpreterSettings {
        font_resolver: Arc::new(move |_| Some((plex.clone(), 0))),
        ..InterpreterSettings::default()
    };
    let drawn = |text: &str| {
        let font = "<< /Type /Font /Subtype /Type0 /BaseFont /STSong /Encoding /UniGB-UCS2-H /DescendantFonts [<< \
                    /Type /Font /Subtype /CIDFontType0 /BaseFont /STSong /CIDSystemInfo << /Registry (Adobe) \
                    /Ordering (GB1) /Supplement 2 >> >>] >>";
        let content = format!("BT /F 80 Tf 10 20 Td <{text}> Tj ET");
        let pdf = Pdf::new(file("/Resources << /Font << /F 5 0 R >> >>", &content, "", &[font])).expect("a file");
        let scale = PixmapSettings { x_scale: 1.0, y_scale: 1.0, bg_color: WHITE_PAGE };
        hayro::render(&pdf.pages()[0], &RenderCache::new(), &settings, &RenderSettings::default(), &scale)
            .data_as_u8_slice()
            .to_vec()
    };
    let (letter, comma, character) = (drawn("0041"), drawn("3001"), drawn("4E2D"));
    assert!(letter != character);
    // Neither is in the font. The comma's number in Adobe's collection is that of a letter in this font.
    assert!(comma == character);
}

// Large scans are read smaller, without moving or losing anything at their edges.

#[test]
fn a_reduced_picture_covers_the_same_area() {
    const COLUMNS: usize = 8009;
    const ROWS: usize = 8387;
    // White, with one column of black at the right and one row of black at the bottom.
    let mut bits = String::from("001"); // Horizontal:
    bits += &"000000011111".repeat(3); // white 3 * 2560
    bits += "0011011010011"; // + 320 + 8,
    bits += "010"; // black 1.
    bits += &"11".repeat(ROWS - 2); // As the row above.
    bits += "00100110101"; // Horizontal: white 0,
    bits += &"000000011111".repeat(3); // black 3 * 2560
    bits += "000000110011000100"; // + 320 + 9.
    bits += "000000000001000000000001"; // The end.
    let data: String = bits
        .as_bytes()
        .chunks(8)
        .map(|byte| (0..8).fold(0, |sum, i| sum << 1 | u8::from(byte.get(i) == Some(&b'1'))))
        .map(char::from)
        .collect();

    for (black_is_1, target) in [(false, (1000, 1000)), (true, (1000, 1000)), (false, (3000, 4193))] {
        let entries = format!(
            "/Filter /CCITTFaxDecode /DecodeParms << /K -1 /Columns {COLUMNS} /Rows {ROWS} /BlackIs1 {black_is_1} >>"
        );
        let pdf = Pdf::new(file("", "", "", &[&stream(&entries, &data)])).expect("a file");
        let scan = pdf.xref().get::<Stream<'_>>(ObjectIdentifier::new(5, 0)).expect("the scan");
        let image_params = ImageDecodeParams {
            width: COLUMNS as u32,
            height: ROWS as u32,
            target_dimension: Some(target),
            ..Default::default()
        };
        let decoded = scan.decoded_image(&image_params).expect("a picture");
        let image = decoded.image_data.expect("its size");
        let (width, height) = (image.width as usize, image.height as usize);
        assert_eq!(image.width, (target.0 * 2).min(4004));
        assert_eq!(image.height, (target.1 * 2).min(4193));
        assert_eq!(decoded.data.len(), width * height);

        // The share of black in the last pixel of a row, and in one of the last row.
        let right = width as f64 / COLUMNS as f64;
        let bottom = height as f64 / ROWS as f64;
        let grey = |black: f64| {
            let share = if black_is_1 { black } else { 1.0 - black };
            (share * 255.0 + 0.5) as u8
        };
        let (rows, last) = decoded.data.split_at(width * (height - 1));
        for row in rows.chunks(width) {
            assert!(row[..width - 1].iter().all(|pixel| *pixel == grey(0.0)));
            assert_eq!(row[width - 1], grey(right));
        }
        assert!(last[..width - 1].iter().all(|pixel| *pixel == grey(bottom)));
        assert_eq!(last[width - 1], grey(right + bottom - right * bottom));
    }
}

#[test]
fn a_picture_that_fits_whole_pixels_is_not_blurred_by_a_rounding_error() {
    // 1400 * (100 / 1400) is a little over 100 with 32 bits.
    let scan = stream(
        "/Type /XObject /Subtype /Image /Width 1 /Height 1400 /BitsPerComponent 8 /ColorSpace /DeviceGray",
        &("\0".repeat(350) + &"\u{ff}".repeat(1050)),
    );
    let page = "/Resources << /XObject << /I 5 0 R >> >>";
    let picture = draw(file(page, "100 0 0 100 0 0 cm /I Do", "", &[&scan])).expect("a page");
    let rows: Vec<u8> = (0..100).rev().map(|y| at(&picture, 50, y)[0]).collect();
    // The black quarter ends between two rows, which are equally far from it.
    assert_eq!((rows[23], rows[26]), (0, 255));
    assert!((254..=256).contains(&(u16::from(rows[24]) + u16::from(rows[25]))), "{:?}", &rows[22..28]);
}

// The budget itself (`hayro_syntax::budget`).

fn budget(memory: usize) -> Budget {
    Budget { until: None, cancelled: Arc::default(), memory, watch: None }
}

#[test]
fn nothing_is_refused_without_a_budget() {
    assert!(budget::go_on() && budget::fits(usize::MAX));
    assert_eq!(budget::room(), usize::MAX);
}

#[test]
fn memory_comes_back_and_a_stop_stays() {
    let ((), report) = budget::run(budget(100), || {
        assert!(budget::keep(40));
        {
            let _held = budget::hold(50);
            assert_eq!(budget::room(), 10);
        }
        assert!(budget::fits(60));
        assert!(!budget::fits(61));
        assert!(!budget::fits(1) && !budget::go_on());
    });
    assert_eq!((report.stopped, report.kept), (Some(Stop::Memory), 40));
    assert!(budget::go_on());
}

#[test]
fn time_and_cancelling_stop() {
    let past = Budget { until: Some(Instant::now() - Duration::from_secs(1)), ..budget(1) };
    assert_eq!(budget::run(past, budget::go_on).1.stopped, Some(Stop::Time));
    let cancelled = budget(1);
    cancelled.cancelled.store(true, Ordering::Relaxed);
    assert_eq!(budget::run(cancelled, budget::go_on).1.stopped, Some(Stop::Cancelled));
}
