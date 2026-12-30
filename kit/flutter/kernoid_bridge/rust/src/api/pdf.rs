// SPDX-License-Identifier: MIT
//! PDFs as pictures (`kernoid_pdf`).

use flutter_rust_bridge::frb;

use kernoid_pdf::{Document, Error, Picture};

/// Why a PDF or a page of it is not shown.
#[derive(Clone, Copy, Debug)]
pub enum PdfError {
    /// Not a PDF, damaged, or without pages.
    Unreadable,
    /// Encrypted with a password.
    Password,
    /// It would take too much memory.
    TooLarge,
    /// It takes too long.
    TooSlow,
    /// It was closed.
    Closed,
    /// It cannot be drawn.
    Failed,
    /// Another PDF does not come to an end; nothing begins beside it.
    Busy,
}

impl From<Error> for PdfError {
    fn from(error: Error) -> Self {
        match error {
            Error::Unreadable => Self::Unreadable,
            Error::Password => Self::Password,
            Error::TooLarge => Self::TooLarge,
            Error::TooSlow => Self::TooSlow,
            Error::Closed => Self::Closed,
            Error::Failed => Self::Failed,
            Error::Busy => Self::Busy,
        }
    }
}

/// A page as a picture. Its pixels stay here, where Dart reads them (`toImage` in `lib/pdf_image.dart`): copied
/// over the bridge they took longer than drawing them, and waited in Dart's memory for its garbage collector.
#[frb(opaque)]
#[derive(Debug)]
pub struct PdfPicture(Picture);

impl PdfPicture {
    #[frb(sync, getter)]
    pub fn width(&self) -> u32 {
        self.0.width
    }

    #[frb(sync, getter)]
    pub fn height(&self) -> u32 {
        self.0.height
    }

    /// Text is missing: the file does not bring its font, and the system has none for it.
    #[frb(sync, getter)]
    pub fn missing_fonts(&self) -> bool {
        self.0.missing.fonts
    }

    /// Pictures are missing: they cannot be read.
    #[frb(sync, getter)]
    pub fn missing_images(&self) -> bool {
        self.0.missing.images
    }

    /// Something else is missing: it cannot be read, or would cost too much.
    #[frb(sync, getter)]
    pub fn missing_parts(&self) -> bool {
        self.0.missing.parts
    }

    /// Where the pixels lie, `width × height × 4` bytes, until this picture is disposed of. Only for `toImage`.
    #[frb(sync, getter)]
    pub fn address(&self) -> i64 {
        self.0.pixels.as_ptr().expose_provenance() as i64
    }
}

/// A PDF that is open. Everything about it runs outside the caller's thread, within limits of time and memory.
#[frb(opaque)]
#[derive(Debug)]
pub struct PdfFile(Document);

impl PdfFile {
    /// Opens a file.
    pub fn open(path: String) -> Result<PdfFile, PdfError> {
        Ok(Self(Document::open(path)?))
    }

    /// Each page's width and height in points, by turns.
    #[frb(sync)]
    pub fn sizes(&self) -> Vec<f32> {
        self.0.sizes().iter().flat_map(|(width, height)| [*width, *height]).collect()
    }

    /// Draws a page, counted from 0, on white, so many pixels wide – or fewer, if it is very long.
    pub fn draw(&self, page: u32, width: u32) -> Result<PdfPicture, PdfError> {
        Ok(PdfPicture(self.0.draw(page as usize, width)?))
    }

    /// Stops what is being drawn; nothing is drawn after that.
    #[frb(sync)]
    pub fn close(&self) {
        self.0.close();
    }
}
