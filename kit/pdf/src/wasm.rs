// SPDX-License-Identifier: MIT
//! What `@kernoid/pdf` (`../web`) calls in the browser. It runs in a worker of its own, one instance for one file: what a
//! file made to break its reader can do ends with that worker, whose memory has a bound (`../scripts/build-wasm.sh`) and
//! which the page ends when it takes too long or reports an error.
//!
//! The browser calls by name – with `pdf_` before it, as a name alone would be the C library's elsewhere – and without
//! generated glue: numbers go in and out, bytes through memory it is told the address of.

use std::cell::RefCell;
use std::sync::Arc;

use hayro::RenderCache;
use hayro::hayro_syntax::Pdf;
use hayro::hayro_syntax::budget::{self, Budget, Stop};

use crate::{Error, Missing, paint, read};

/// What reading and drawing may take: half of what the instance can have at all.
const MEMORY: usize = 512 << 20;
/// The largest picture, in pixels: a page of A4 at 600 dots per inch.
const PIXELS: u32 = 35_000_000;

struct Open {
    pdf: &'static Pdf,
    /// What several parts of a page share, with the number of that page: its pictures are not decoded for each part.
    cache: Option<(usize, RenderCache<'static>)>,
}

#[derive(Default)]
struct State {
    file: Vec<u8>,
    open: Option<Open>,
    picture: Vec<u8>,
    missing: Missing,
}

thread_local! {
    static STATE: RefCell<State> = RefCell::default();
}

/// `web/src/index.ts` knows the numbers.
fn code(error: Error) -> i32 {
    match error {
        Error::Unreadable => -1,
        Error::Password => -2,
        Error::TooLarge => -3,
        Error::TooSlow | Error::Closed | Error::Failed | Error::Busy => -4,
    }
}

/// Runs `f` within the budget. The time is the page's to watch.
fn bounded<T>(f: impl FnOnce() -> Result<T, Error>) -> Result<(T, bool), Error> {
    let budget = Budget { until: None, cancelled: Arc::default(), memory: MEMORY, watch: None };
    let (result, report) = budget::run(budget, f);
    match report.stopped {
        Some(Stop::Memory) => Err(Error::TooLarge),
        Some(Stop::Time | Stop::Cancelled) => Err(Error::Failed),
        None => Ok((result?, report.incomplete)),
    }
}

/// Opens a file, and the number of its pages.
fn open(state: &mut State) -> Result<i32, Error> {
    let file = Arc::new(std::mem::take(&mut state.file));
    let (pdf, _) = bounded(|| read(&file))?;
    let pages = i32::try_from(pdf.pages().len()).ok().filter(|pages| *pages > 0).ok_or(Error::Unreadable)?;
    // It stays as long as the instance does, and there is only this one.
    state.open = Some(Open { pdf: Box::leak(Box::new(pdf)), cache: None });
    Ok(pages)
}

/// Draws the part of a page at `from` and of `size`, in pixels, at `scale` pixels for a point.
fn draw(state: &mut State, page: usize, scale: f32, from: (f64, f64), size: (u32, u32)) -> Result<(), Error> {
    let State { open, picture, missing, .. } = state;
    let Open { pdf, cache } = open.as_mut().ok_or(Error::Failed)?;
    let drawn = pdf.pages().get(page).ok_or(Error::Unreadable)?;
    let whole = |side: u32| u16::try_from(side).ok().filter(|side| *side > 0).ok_or(Error::TooLarge);
    let (width, height) = (whole(size.0)?, whole(size.1)?);
    if size.0 * size.1 > PIXELS || !(scale.is_finite() && scale > 0.0 && from.0.is_finite() && from.1.is_finite()) {
        return Err(Error::TooLarge);
    }
    if cache.as_ref().is_none_or(|(of, _)| *of != page) {
        // The last page's goes before anything of this one comes.
        *cache = None;
    }
    let (_, cache) = cache.get_or_insert_with(|| (page, RenderCache::new()));
    picture.clear();
    picture.resize(size.0 as usize * size.1 as usize * 4, 0);
    let (what, incomplete) = bounded(|| Ok(paint(drawn, cache, (scale, scale), from, (width, height), picture)))?;
    *missing = Missing { parts: what.parts || incomplete, ..what };
    Ok(())
}

fn state<T>(with: impl FnOnce(&mut State) -> T) -> T {
    STATE.with_borrow_mut(with)
}

/// Makes room for a file of so many bytes; the address to write them to.
#[expect(unsafe_code, reason = "exported by name")]
#[unsafe(no_mangle)]
pub extern "C" fn pdf_room(bytes: usize) -> *mut u8 {
    state(|state| {
        state.file = vec![0; bytes];
        state.file.as_mut_ptr()
    })
}

/// Opens what was written: the number of its pages, or what is wrong.
#[expect(unsafe_code, reason = "exported by name")]
#[unsafe(no_mangle)]
pub extern "C" fn pdf_open() -> i32 {
    state(open).unwrap_or_else(code)
}

fn size(page: usize) -> Option<(f32, f32)> {
    state(|state| Some(state.open.as_ref()?.pdf.pages().get(page)?.render_dimensions()))
}

/// How wide a page (from 0) is in points; 0 if there is none.
#[expect(unsafe_code, reason = "exported by name")]
#[unsafe(no_mangle)]
pub extern "C" fn pdf_page_width(page: usize) -> f32 {
    size(page).map_or(0.0, |(width, _)| width)
}

/// How high a page (from 0) is in points; 0 if there is none.
#[expect(unsafe_code, reason = "exported by name")]
#[unsafe(no_mangle)]
pub extern "C" fn pdf_page_height(page: usize) -> f32 {
    size(page).map_or(0.0, |(_, height)| height)
}

/// Draws a part of a page (from 0) on white: at `scale` pixels for a point, `width` by `height` pixels from (`x`, `y`)
/// on. 0, or what is wrong; the picture is at [`pdf_picture`], red, green, blue and alpha, a byte each.
#[expect(unsafe_code, reason = "exported by name")]
#[unsafe(no_mangle)]
pub extern "C" fn pdf_draw(page: usize, scale: f32, x: f64, y: f64, width: u32, height: u32) -> i32 {
    state(|state| draw(state, page, scale, (x, y), (width, height))).map_or_else(code, |()| 0)
}

/// Where the last picture is.
#[expect(unsafe_code, reason = "exported by name")]
#[unsafe(no_mangle)]
pub extern "C" fn pdf_picture() -> *const u8 {
    state(|state| state.picture.as_ptr())
}

/// What the last picture lacks: 1 for text, 2 for pictures, 4 for something else, added up.
#[expect(unsafe_code, reason = "exported by name")]
#[unsafe(no_mangle)]
pub extern "C" fn pdf_missing() -> u32 {
    state(|state| {
        let Missing { fonts, images, parts } = state.missing;
        u32::from(fonts) | u32::from(images) << 1 | u32::from(parts) << 2
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Two pages, 200 by 100 points; on the first the left half is black.
    fn file() -> Vec<u8> {
        let objects = [
            "<</Type/Catalog/Pages 2 0 R>>",
            "<</Type/Pages/Kids[3 0 R 5 0 R]/Count 2/MediaBox[0 0 200 100]>>",
            "<</Type/Page/Parent 2 0 R/Contents 4 0 R>>",
            "<</Length 16>>stream\n0 0 100 100 re f\nendstream",
            "<</Type/Page/Parent 2 0 R>>",
        ];
        let (mut pdf, mut places) = (String::from("%PDF-1.7\n"), Vec::new());
        for (at, object) in objects.iter().enumerate() {
            places.push(pdf.len());
            pdf += &format!("{} 0 obj\n{object}\nendobj\n", at + 1);
        }
        let table = pdf.len();
        pdf += "xref\n0 6\n0000000000 65535 f \n";
        places.iter().for_each(|place| pdf += &format!("{place:010} 00000 n \n"));
        pdf += &format!("trailer<</Size 6/Root 1 0 R>>\nstartxref\n{table}\n%%EOF");
        pdf.into_bytes()
    }

    fn open_file(bytes: Vec<u8>) -> i32 {
        pdf_room(bytes.len());
        state(|state| state.file = bytes);
        pdf_open()
    }

    fn pixels() -> Vec<[u8; 4]> {
        state(|state| state.picture.as_chunks::<4>().0.to_vec())
    }

    const BLACK: [u8; 4] = [0, 0, 0, 255];
    const WHITE: [u8; 4] = [255; 4];

    #[test]
    fn a_page_is_drawn_whole_or_in_part() {
        assert_eq!(open_file(file()), 2);
        assert_eq!((pdf_page_width(0), pdf_page_height(0)), (200.0, 100.0));
        assert_eq!(pdf_draw(0, 0.1, 0.0, 0.0, 20, 10), 0);
        let whole = pixels();
        assert_eq!((whole.len(), whole[2], whole[17], pdf_missing()), (200, BLACK, WHITE, 0));
        // Four pixels around the edge, twice as large.
        assert_eq!(pdf_draw(0, 2.0, 198.0, 50.0, 4, 1), 0);
        assert_eq!(pixels(), [BLACK, BLACK, WHITE, WHITE]);
        assert_eq!(pdf_draw(1, 0.1, 0.0, 0.0, 20, 10), 0);
        assert!(pixels().iter().all(|pixel| *pixel == WHITE), "an empty page is white paper");
    }

    #[test]
    fn what_cannot_be_drawn_is_said() {
        assert_eq!(pdf_draw(0, 1.0, 0.0, 0.0, 10, 10), code(Error::Failed));
        assert_eq!(open_file(b"no PDF".to_vec()), code(Error::Unreadable));
        assert_eq!(open_file(file()), 2);
        assert_eq!(pdf_page_width(2), 0.0);
        assert_eq!(pdf_draw(2, 1.0, 0.0, 0.0, 10, 10), code(Error::Unreadable));
        for (scale, x, width, height) in [
            (0.0, 0.0, 10, 10),
            (f32::NAN, 0.0, 10, 10),
            (1.0, f64::INFINITY, 10, 10),
            (1.0, 0.0, 0, 10),
            (1.0, 0.0, 70_000, 1),
            (1.0, 0.0, 60_000, 60_000),
        ] {
            assert_eq!(pdf_draw(0, scale, x, 0.0, width, height), code(Error::TooLarge));
        }
    }
}
