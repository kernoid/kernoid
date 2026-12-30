// SPDX-License-Identifier: MIT
//! What form fields and annotations look like if the file does not say so: programs that fill in forms or mark text may
//! leave that to the viewer (ISO 32000-2, 12.5.5 and 12.7.4.3). Plain, and close to what other viewers show, so that
//! nothing a person wrote is missing without a word.

mod text;

use std::fmt::{self, Display, Write as _};
use std::sync::atomic::{AtomicBool, Ordering};

use hayro::hayro_interpret::{Appearance, BlendMode};
use hayro::hayro_syntax::budget;
use hayro::hayro_syntax::object::{self, Array, Dict, FromBytes, Name, Object, Stream};
use hayro::hayro_syntax::page::Resources;
use hayro::hayro_syntax::xref::XRef;

use text::{Face, Line, wrap};

/// How far up a field's parents are looked for.
const PARENTS: usize = 32;

/// Lines in a field or a note, points in a line, marked lines: more are not drawn.
const MOST: usize = 5_000;

/// More instructions are not written.
const LONGEST: usize = 4 << 20;

/// More bytes are not read for a text: a value or a note is no longer.
const TEXT: usize = 4 << 20;

/// How far the middle of capital letters is above the baseline, by the size.
const MIDDLE: f64 = 0.35;

/// The instructions that draw an annotation without an appearance of its own; nothing for those that are not to be
/// seen. `incomplete` is set if a character has no font.
pub(super) fn of_annotation<'a>(annot: &Dict<'a>, xref: &'a XRef, incomplete: &AtomicBool) -> Option<Appearance<'a>> {
    // It has appearances, but none for the state it is in.
    if let Some(Object::Dict(_)) = annot.get::<Dict<'_>>("AP").and_then(|states| states.get::<Object<'_>>("N")) {
        return None;
    }
    let area = Area::of(annot)?;
    let kind = annot.get::<Name<'_>>("Subtype")?;
    let mut sheet = Sheet { out: String::new(), incomplete };
    let mut blend_mode = BlendMode::Normal;
    match kind.as_str() {
        "Widget" => field(annot, xref, area, &mut sheet)?,
        "Highlight" => {
            blend_mode = BlendMode::Multiply;
            highlight(annot, area, &mut sheet);
        }
        "Underline" | "StrikeOut" | "Squiggly" => mark(annot, area, kind.as_str(), &mut sheet),
        "Square" | "Circle" => shape(annot, area, kind.as_str() == "Circle", &mut sheet),
        "Line" | "PolyLine" | "Polygon" => lines(annot, kind.as_str(), &mut sheet),
        "Ink" => ink(annot, &mut sheet),
        "FreeText" => free_text(annot, xref, area, &mut sheet),
        "Text" => note(annot, area, &mut sheet),
        "Stamp" => stamp(annot, area, &mut sheet),
        "Caret" => caret(annot, area, &mut sheet),
        "FileAttachment" => paper_clip(annot, area, &mut sheet),
        "Redact" => redaction(annot, area, &mut sheet),
        "Link" => link(annot, area, &mut sheet),
        "Sound" | "Movie" | "3D" | "RichMedia" => frame_with(kind.as_str(), "0.5 G 0.5 g", area, &mut sheet),
        // Pop-up windows, and what has nothing to show.
        _ => return None,
    }
    Some(Appearance {
        content: sheet.out.into_bytes(),
        resources: Resources::new(Dict::from_bytes(text::RESOURCES)?),
        opacity: annot
            .get::<f32>("CA")
            .filter(|opacity| opacity.is_finite())
            .map_or(1.0, |value| value.clamp(0.0, 1.0)),
        blend_mode,
    })
}

/// Whether an annotation's own appearance is out of date: the form asks for new ones (`/NeedAppearances`), which other
/// viewers make for what was typed or chosen.
pub(super) fn is_to_be_renewed(annot: &Dict<'_>, xref: &XRef) -> bool {
    let field = Field::of(annot);
    // Without a value there is nothing to renew it from, and it may be all that tells what was written.
    let has_value = || {
        field
            .with("V")
            .and_then(|field| field.get::<Object<'_>>("V"))
            .is_some_and(|value| !matches!(value, Object::Null(_)))
    };
    annot.get::<Name<'_>>("Subtype").is_some_and(|kind| kind.as_str() == "Widget")
        && form(xref).and_then(|form| form.get::<bool>("NeedAppearances")).unwrap_or(false)
        && field
            .with("FT")
            .and_then(|field| field.get::<Name<'_>>("FT"))
            .is_some_and(|kind| matches!(kind.as_str(), "Tx" | "Ch"))
        && has_value()
}

/// A number in instructions.
struct N(f64);

impl Display for N {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let value = if self.0.is_finite() { self.0.clamp(-1e6, 1e6) } else { 0.0 };
        write!(f, "{value:.3}")
    }
}

/// The instructions written so far.
struct Sheet<'s> {
    out: String,
    incomplete: &'s AtomicBool,
}

impl Sheet<'_> {
    /// Whether there is room and time for more.
    fn go_on(&self) -> bool {
        if self.out.len() >= LONGEST {
            budget::leave_out();
            return false;
        }
        budget::go_on()
    }

    fn put(&mut self, instructions: impl Display) {
        let _ = writeln!(self.out, "{instructions}");
    }

    fn points(&mut self, points: &[(f64, f64)]) {
        for (index, (x, y)) in points.iter().enumerate() {
            self.put(format_args!("{} {} {}", N(*x), N(*y), if index == 0 { "m" } else { "l" }));
        }
    }

    fn rect(&mut self, area: Area, paint: &str) {
        self.put(format_args!("{} {} {} {} re {paint}", N(area.x0), N(area.y0), N(area.width()), N(area.height())));
    }

    fn ellipse(&mut self, area: Area, paint: &str) {
        let (x, y) = area.middle();
        let (across, down) = (area.width() / 2.0, area.height() / 2.0);
        // The distance of the control points that makes four curves a circle.
        let (a, b) = (across * 0.5523, down * 0.5523);
        self.put(format_args!("{} {} m", N(x + across), N(y)));
        for [x1, y1, x2, y2, x3, y3] in [
            [x + across, y + b, x + a, y + down, x, y + down],
            [x - a, y + down, x - across, y + b, x - across, y],
            [x - across, y - b, x - a, y - down, x, y - down],
            [x + a, y - down, x + across, y - b, x + across, y],
        ] {
            self.put(format_args!("{} {} {} {} {} {} c", N(x1), N(y1), N(x2), N(y2), N(x3), N(y3)));
        }
        self.put(format_args!("h {paint}"));
    }

    fn line(&mut self, line: &Line, x: f64, y: f64, size: f64) {
        if line.incomplete {
            self.incomplete.store(true, Ordering::Relaxed);
        }
        line.draw(&mut self.out, x.clamp(-1e6, 1e6), y.clamp(-1e6, 1e6), size);
    }
}

/// A rectangle, its corners in order.
#[derive(Clone, Copy, Debug)]
struct Area {
    x0: f64,
    y0: f64,
    x1: f64,
    y1: f64,
}

impl Area {
    fn of(annot: &Dict<'_>) -> Option<Self> {
        let numbers = numbers(annot, "Rect");
        let &[a, b, c, d] = numbers.first_chunk::<4>()?;
        Some(Self { x0: a.min(c), y0: b.min(d), x1: a.max(c), y1: b.max(d) })
    }

    fn width(self) -> f64 {
        self.x1 - self.x0
    }

    fn height(self) -> f64 {
        self.y1 - self.y0
    }

    fn middle(self) -> (f64, f64) {
        (f64::midpoint(self.x0, self.x1), f64::midpoint(self.y0, self.y1))
    }

    /// Smaller by so much on each side, but never less than nothing.
    fn within(self, by: f64) -> Self {
        let (x, y) = self.middle();
        Self {
            x0: (self.x0 + by).min(x),
            y0: (self.y0 + by).min(y),
            x1: (self.x1 - by).max(x),
            y1: (self.y1 - by).max(y),
        }
    }

    /// Without the differences that `/RD` names: left, bottom, right, top.
    fn without_differences(self, annot: &Dict<'_>) -> Self {
        let numbers = numbers(annot, "RD");
        let Some(&[left, bottom, right, top]) = numbers.first_chunk::<4>() else { return self };
        let smaller = Self { x0: self.x0 + left, y0: self.y0 + bottom, x1: self.x1 - right, y1: self.y1 - top };
        let sound = [left, bottom, right, top].iter().all(|side| *side >= 0.0);
        if sound && smaller.x0 < smaller.x1 && smaller.y0 < smaller.y1 { smaller } else { self }
    }
}

/// The numbers of an array, those that can be drawn with.
fn numbers(dict: &Dict<'_>, key: &str) -> Vec<f64> {
    dict.get::<Array<'_>>(key).map(|array| numbers_of(&array)).unwrap_or_default()
}

fn numbers_of(array: &Array<'_>) -> Vec<f64> {
    let sound = |number: f64| if number.is_finite() { number.clamp(-1e6, 1e6) } else { 0.0 };
    let mut numbers = array.iter::<f64>();
    let read = numbers.by_ref().take(MOST * 8).map(sound).collect();
    if numbers.next().is_some() {
        budget::leave_out();
    }
    read
}

fn pairs(numbers: &[f64]) -> Vec<(f64, f64)> {
    let pairs = numbers.as_chunks::<2>().0;
    if pairs.len() > MOST {
        budget::leave_out();
    }
    pairs.iter().take(MOST).map(|[x, y]| (*x, *y)).collect()
}

/// A colour's instruction, for lines or for areas; none if it is transparent.
fn colour(numbers: &[f64], lines: bool) -> Option<String> {
    let operator = match (numbers.len(), lines) {
        (1, true) => "G",
        (1, false) => "g",
        (3, true) => "RG",
        (3, false) => "rg",
        (4, true) => "K",
        (4, false) => "k",
        _ => return None,
    };
    let mut instruction = String::new();
    for number in numbers {
        let _ = write!(instruction, "{} ", N(number.clamp(0.0, 1.0)));
    }
    Some(instruction + operator)
}

/// The colour of an annotation, or `or` if it names none.
fn colour_of(annot: &Dict<'_>, or: &str, lines: bool) -> Option<String> {
    if annot.contains_key("C") { colour(&numbers(annot, "C"), lines) } else { Some(or.to_owned()) }
}

/// A line around something: its width, and the instruction for its dashes.
struct Border {
    width: f64,
    dashes: String,
    /// Only at the bottom.
    underline: bool,
}

impl Border {
    fn of(annot: &Dict<'_>, or: f64) -> Self {
        let dashes = |numbers: Vec<f64>| {
            let sound =
                !numbers.is_empty() && numbers.iter().all(|length| *length >= 0.0) && numbers.iter().sum::<f64>() > 0.1;
            let mut instruction = String::from("[");
            for length in numbers.iter().take(8).filter(|_| sound) {
                let _ = write!(instruction, "{} ", N(*length));
            }
            instruction + "] 0 d"
        };
        if let Some(style) = annot.get::<Dict<'_>>("BS") {
            let kind = style.get::<Name<'_>>("S");
            let dashed = kind.as_ref().is_some_and(|kind| kind.as_str() == "D");
            let lengths = if !dashed {
                Vec::new()
            } else if style.contains_key("D") {
                numbers(&style, "D")
            } else {
                vec![3.0]
            };
            return Self {
                width: style.get::<f64>("W").unwrap_or(1.0).clamp(0.0, 1000.0),
                dashes: dashes(lengths),
                underline: kind.is_some_and(|kind| kind.as_str() == "U"),
            };
        }
        let Some(array) = annot.get::<Array<'_>>("Border") else {
            return Self { width: or, dashes: dashes(Vec::new()), underline: false };
        };
        let mut items = array.iter::<Object<'_>>();
        let width = match items.nth(2) {
            Some(Object::Number(width)) => width.as_f64().clamp(0.0, 1000.0),
            _ => or,
        };
        let lengths = match items.next() {
            Some(Object::Array(lengths)) => numbers_of(&lengths),
            _ => Vec::new(),
        };
        Self { width, dashes: dashes(lengths), underline: false }
    }

    fn put(&self, sheet: &mut Sheet<'_>) {
        sheet.put(format_args!("{} w {}", N(self.width), self.dashes));
    }
}

/// The marked lines of a text: each with its corners at the top left, top right, bottom left and bottom right.
fn marked(annot: &Dict<'_>, area: Area) -> Vec<[(f64, f64); 4]> {
    let quads: Vec<_> = pairs(&numbers(annot, "QuadPoints")).as_chunks::<4>().0.to_vec();
    if quads.is_empty() {
        return vec![[(area.x0, area.y1), (area.x1, area.y1), (area.x0, area.y0), (area.x1, area.y0)]];
    }
    quads
}

fn highlight(annot: &Dict<'_>, area: Area, sheet: &mut Sheet<'_>) {
    let Some(colour) = colour_of(annot, "1 0.9 0.2 rg", false) else { return };
    sheet.put(colour);
    for [a, b, c, d] in marked(annot, area) {
        sheet.points(&[a, b, d, c]);
        sheet.put("h f");
    }
}

fn mark(annot: &Dict<'_>, area: Area, kind: &str, sheet: &mut Sheet<'_>) {
    let Some(colour) = colour_of(annot, "0 G", true) else { return };
    sheet.put(colour);
    for [a, b, c, d] in marked(annot, area) {
        if !sheet.go_on() {
            return;
        }
        let between = |from: (f64, f64), to: (f64, f64), part: f64| {
            (from.0 + (to.0 - from.0) * part, from.1 + (to.1 - from.1) * part)
        };
        let height = (a.0 - c.0).hypot(a.1 - c.1);
        sheet.put(format_args!("{} w", N((height / 16.0).clamp(0.5, 4.0))));
        // How far above the bottom of the text.
        let level = if kind == "StrikeOut" { 0.45 } else { 0.07 };
        let (from, to) = (between(c, a, level), between(d, b, level));
        if kind == "Squiggly" {
            let steps = ((to.0 - from.0).hypot(to.1 - from.1) / (height / 8.0).max(1.0)).clamp(2.0, 500.0) as u32;
            let points: Vec<_> = (0..=steps)
                .map(|step| {
                    let level = if step % 2 == 0 { 0.02 } else { 0.12 };
                    between(between(c, a, level), between(d, b, level), f64::from(step) / f64::from(steps))
                })
                .collect();
            sheet.points(&points);
        } else {
            sheet.points(&[from, to]);
        }
        sheet.put("S");
    }
}

/// The instruction that paints a path, given whether it has an area and a line.
fn paint(area: bool, line: bool) -> &'static str {
    match (area, line) {
        (true, true) => "B",
        (true, false) => "f",
        (false, true) => "S",
        (false, false) => "n",
    }
}

fn shape(annot: &Dict<'_>, area: Area, round: bool, sheet: &mut Sheet<'_>) {
    let border = Border::of(annot, 1.0);
    let line = colour_of(annot, "0 G", true).filter(|_| border.width > 0.0);
    let inside = colour(&numbers(annot, "IC"), false);
    let paint = paint(inside.is_some(), line.is_some());
    border.put(sheet);
    for colour in [line, inside].into_iter().flatten() {
        sheet.put(colour);
    }
    let area = area.without_differences(annot).within(border.width / 2.0);
    if round { sheet.ellipse(area, paint) } else { sheet.rect(area, paint) }
}

fn lines(annot: &Dict<'_>, kind: &str, sheet: &mut Sheet<'_>) {
    let points = pairs(&numbers(annot, if kind == "Line" { "L" } else { "Vertices" }));
    let border = Border::of(annot, 1.0);
    let line = colour_of(annot, "0 G", true).filter(|_| border.width > 0.0);
    let inside = colour(&numbers(annot, "IC"), false);
    if points.len() < 2 || line.is_none() && inside.is_none() {
        return;
    }
    border.put(sheet);
    let has_line = line.is_some();
    let has_inside = inside.is_some();
    for colour in [line, inside].into_iter().flatten() {
        sheet.put(colour);
    }
    sheet.points(&points);
    if kind == "Polygon" {
        sheet.put(format_args!("h {}", paint(has_inside, has_line)));
        return;
    }
    sheet.put(if has_line { "S" } else { "n" });
    let endings: Vec<_> =
        annot.get::<Array<'_>>("LE").map(|ends| ends.iter::<Name<'_>>().take(2).collect()).unwrap_or_default();
    sheet.put("[] 0 d");
    let size = 3.0 + border.width * 3.0;
    let last = points.len() - 1;
    for (ending, tip, before) in [(0, points[0], points[1]), (1, points[last], points[last - 1])] {
        if let Some(ending) = endings.get(ending) {
            line_ending(ending.as_str(), tip, before, size, paint(has_inside, has_line), sheet);
        }
    }
}

/// What a line ends with at `tip`, coming from `before`.
fn line_ending(kind: &str, tip: (f64, f64), before: (f64, f64), size: f64, paint: &str, sheet: &mut Sheet<'_>) {
    let length = (tip.0 - before.0).hypot(tip.1 - before.1);
    if length < 1e-6 {
        return;
    }
    let (along, across) = ((tip.0 - before.0) / length, (tip.1 - before.1) / length);
    // So far back from the tip, and so far to its side.
    let at = |back: f64, side: f64| (tip.0 - along * back - across * side, tip.1 - across * back + along * side);
    let half = size / 2.0;
    match kind {
        "OpenArrow" | "ClosedArrow" | "ROpenArrow" | "RClosedArrow" => {
            let back = if kind.starts_with('R') { -size } else { size };
            sheet.points(&[at(back, half), tip, at(back, -half)]);
            sheet.put(if kind.ends_with("OpenArrow") { "S" } else { "h" });
            if kind.ends_with("ClosedArrow") {
                sheet.put(paint);
            }
        }
        "Butt" | "Slash" => {
            let lean = if kind == "Slash" { size * 0.29 } else { 0.0 };
            sheet.points(&[at(-lean, half), at(lean, -half)]);
            sheet.put("S");
        }
        "Circle" => {
            sheet.ellipse(Area { x0: tip.0 - half, y0: tip.1 - half, x1: tip.0 + half, y1: tip.1 + half }, paint)
        }
        "Square" => sheet.rect(Area { x0: tip.0 - half, y0: tip.1 - half, x1: tip.0 + half, y1: tip.1 + half }, paint),
        "Diamond" => {
            sheet.points(&[at(half, 0.0), at(0.0, half), at(-half, 0.0), at(0.0, -half)]);
            sheet.put(format_args!("h {paint}"));
        }
        _ => {}
    }
}

fn ink(annot: &Dict<'_>, sheet: &mut Sheet<'_>) {
    let border = Border::of(annot, 1.0);
    let Some(colour) = colour_of(annot, "0 G", true).filter(|_| border.width > 0.0) else { return };
    sheet.put(format_args!("{colour} 1 J 1 j"));
    border.put(sheet);
    let Some(strokes) = annot.get::<Array<'_>>("InkList") else { return };
    for stroke in strokes.iter::<Array<'_>>() {
        if !sheet.go_on() {
            return;
        }
        let points = pairs(&numbers_of(&stroke));
        match points.as_slice() {
            [] => continue,
            // A dot.
            [point] => sheet.points(&[*point, *point]),
            _ => sheet.points(&points),
        }
        sheet.put("S");
    }
}

/// How a text is to look, from a string of instructions (`/DA`).
struct Style {
    face: Face,
    /// None if it is to fit.
    size: Option<f64>,
    colour: String,
}

impl Style {
    fn of(instructions: &str) -> Self {
        let mut style = Self { face: Face::Sans, size: None, colour: "0 g".to_owned() };
        let mut operands: Vec<&str> = Vec::new();
        let spaced = instructions.replace('/', " /");
        for word in spaced.split_ascii_whitespace().take(100) {
            let given = |count: usize| {
                let numbers: Vec<f64> =
                    operands.iter().rev().take(count).rev().filter_map(|word| word.parse().ok()).collect();
                if numbers.len() == count { colour(&numbers, false) } else { None }
            };
            match word {
                "Tf" => {
                    if let [.., name, size] = operands.as_slice() {
                        style.face = Face::named(name.trim_start_matches('/'));
                        style.size = size.parse().ok().filter(|size| (0.1..=1000.0).contains(size));
                    }
                }
                "g" => style.colour = given(1).unwrap_or(style.colour),
                "rg" => style.colour = given(3).unwrap_or(style.colour),
                "k" => style.colour = given(4).unwrap_or(style.colour),
                _ => {
                    operands.push(word);
                    continue;
                }
            }
            operands.clear();
        }
        style
    }
}

/// Where a line of this width begins: at the left, in the middle or at the right.
fn aligned(quadding: i32, area: Area, width: f64) -> f64 {
    match quadding {
        1 => area.middle().0 - width / 2.0,
        2 => area.x1 - width,
        _ => area.x0,
    }
}

/// Text in lines from the top, as large as it says or as fits.
fn paragraphs(text: &str, style: &Style, quadding: i32, area: Area, sheet: &mut Sheet<'_>) {
    let lines_at = |size: f64| {
        let most = (area.height() / (size * 1.15)).ceil().clamp(1.0, MOST as f64) as usize;
        wrap(text, style.face, size, area.width(), most + 1)
    };
    let size = style.size.unwrap_or_else(|| {
        let mut size: f64 = 12.0;
        while size > 4.0 && budget::go_on() && lines_at(size).len() as f64 * size * 1.15 > area.height() {
            size -= 1.0;
        }
        size
    });
    let mut y = area.y1 - size * 0.9;
    for line in lines_at(size) {
        if y < area.y0 - size || !sheet.go_on() {
            return;
        }
        sheet.line(&line, aligned(quadding, area, line.width(size)), y, size);
        y -= size * 1.15;
    }
}

/// Text in one line, in the middle of the height.
fn single(text: &str, style: &Style, quadding: i32, area: Area, sheet: &mut Sheet<'_>) {
    let line = Line::new(&text.replace('\n', " "), style.face);
    let fits = || {
        let by_width = area.width() / line.width(1.0).max(0.01);
        (area.height() * 0.75).min(by_width).clamp(4.0, 144.0)
    };
    let size = style.size.unwrap_or_else(fits);
    let y = area.middle().1 - size * MIDDLE;
    sheet.line(&line, aligned(quadding, area, line.width(size)), y, size);
}

fn text_of(dict: &Dict<'_>, key: &str) -> Option<String> {
    match dict.get::<Object<'_>>(key)? {
        Object::String(string) => Some(text::read(string.as_bytes())),
        Object::Name(name) => Some(name.as_str().to_owned()),
        _ => {
            let stream = dict.get::<Stream<'_>>(key)?;
            let bytes = budget::within(TEXT, || stream.decoded().ok()).flatten();
            if bytes.is_none() {
                budget::leave_out();
            }
            bytes.map(|bytes| text::read(&bytes))
        }
    }
}

fn free_text(annot: &Dict<'_>, xref: &XRef, area: Area, sheet: &mut Sheet<'_>) {
    let given = text_of(annot, "DA").or_else(|| form(xref).and_then(|form| text_of(&form, "DA"))).unwrap_or_default();
    let mut style = Style::of(&given);
    style.size = style.size.or(Some(12.0));
    let border = Border::of(annot, 1.0);
    // Its lines are of the colour of its text.
    let line = style.colour.replace("rg", "RG").replace('g', "G").replace('k', "K");
    border.put(sheet);
    sheet.put(&line);
    let callout = pairs(&numbers(annot, "CL"));
    if callout.len() >= 2 && border.width > 0.0 {
        sheet.points(&callout[..callout.len().min(3)]);
        sheet.put("S");
        if let Some(ending) = annot.get::<Name<'_>>("LE") {
            line_ending(ending.as_str(), callout[0], callout[1], 3.0 + border.width * 3.0, "S", sheet);
        }
    }
    let area = area.without_differences(annot);
    let background = colour(&numbers(annot, "C"), false);
    if let Some(colour) = &background {
        sheet.put(colour);
    }
    sheet.rect(area.within(border.width / 2.0), paint(background.is_some(), border.width > 0.0));
    let Some(text) = text_of(annot, "Contents") else { return };
    let inside = area.within(border.width + 2.0);
    sheet.rect(inside, "W n");
    sheet.put(&style.colour);
    paragraphs(&text, &style, annot.get::<i32>("Q").unwrap_or(0), inside, sheet);
}

/// A sheet with writing on it.
fn note(annot: &Dict<'_>, area: Area, sheet: &mut Sheet<'_>) {
    // The icon has a size of its own, at the top left.
    let side = area.width().max(area.height()).clamp(12.0, 24.0);
    let area = Area { x0: area.x0, y0: area.y1 - side, x1: area.x0 + side, y1: area.y1 }.within(1.0);
    let Some(colour) = colour_of(annot, "1 0.9 0.2 rg", false) else { return };
    sheet.put(format_args!("{colour} 0.2 G 1 w"));
    sheet.rect(area, "B");
    for level in [0.3, 0.5, 0.7] {
        let y = area.y0 + area.height() * level;
        sheet.points(&[(area.x0 + side * 0.18, y), (area.x1 - side * 0.18, y)]);
        sheet.put("S");
    }
}

fn frame_with(text: &str, colours: &str, area: Area, sheet: &mut Sheet<'_>) {
    sheet.put(format_args!("{colours} 1.5 w"));
    sheet.rect(area.within(1.0), "S");
    let style = Style { face: Face::SansBold, size: None, colour: String::new() };
    single(text, &style, 1, area.within(4.0), sheet);
}

fn stamp(annot: &Dict<'_>, area: Area, sheet: &mut Sheet<'_>) {
    let name = annot.get::<Name<'_>>("Name");
    let name = name.as_ref().map_or("Draft", |name| name.as_str());
    // `NotApproved` is to be read as two words.
    let mut text = String::new();
    for c in name.trim_start_matches("SB").trim_start_matches('#').chars().take(100) {
        if c.is_uppercase() && text.chars().next_back().is_some_and(char::is_lowercase) {
            text.push(' ');
        }
        text.push(c);
    }
    let red = "0.75 0.1 0.1";
    let lines = colour_of(annot, &format!("{red} RG"), true).unwrap_or_else(|| format!("{red} RG"));
    let letters = colour_of(annot, &format!("{red} rg"), false).unwrap_or_else(|| format!("{red} rg"));
    frame_with(&text.to_uppercase(), &format!("{lines} {letters}"), area, sheet);
}

fn caret(annot: &Dict<'_>, area: Area, sheet: &mut Sheet<'_>) {
    let Some(colour) = colour_of(annot, "0 0 1 rg", false) else { return };
    let area = area.without_differences(annot);
    sheet.put(colour);
    sheet.points(&[(area.x0, area.y0), (area.middle().0, area.y1), (area.x1, area.y0)]);
    sheet.put("h f");
}

fn paper_clip(annot: &Dict<'_>, area: Area, sheet: &mut Sheet<'_>) {
    let Some(colour) = colour_of(annot, "0.2 G", true) else { return };
    let side = area.width().max(area.height()).clamp(12.0, 24.0);
    let at = |x: f64, y: f64| (area.x0 + side * x, area.y1 - side * (1.0 - y));
    sheet.put(format_args!("{colour} 1.5 w 1 J 1 j"));
    sheet.points(&[
        at(0.7, 0.75),
        at(0.7, 0.25),
        at(0.6, 0.1),
        at(0.4, 0.1),
        at(0.3, 0.25),
        at(0.3, 0.8),
        at(0.38, 0.92),
        at(0.5, 0.92),
        at(0.57, 0.8),
        at(0.57, 0.35),
        at(0.5, 0.27),
        at(0.43, 0.35),
        at(0.43, 0.7),
    ]);
    sheet.put("S");
}

/// Marked to be blackened, which has not been done: what is below is still in the file, and shown.
fn redaction(annot: &Dict<'_>, area: Area, sheet: &mut Sheet<'_>) {
    sheet.put(colour(&numbers(annot, "OC"), true).unwrap_or_else(|| "0.8 0 0 RG".to_owned()));
    sheet.put("1 w");
    for [a, b, c, d] in marked(annot, area) {
        sheet.points(&[a, b, d, c]);
        sheet.put("h S");
    }
}

/// Links have a frame only if they say so, as in other viewers.
fn link(annot: &Dict<'_>, area: Area, sheet: &mut Sheet<'_>) {
    let border = Border::of(annot, 0.0);
    let Some(colour) = colour_of(annot, "0 G", true).filter(|_| border.width > 0.0) else { return };
    sheet.put(colour);
    border.put(sheet);
    let area = area.within(border.width / 2.0);
    if border.underline {
        sheet.points(&[(area.x0, area.y0), (area.x1, area.y0)]);
        sheet.put("S");
    } else {
        sheet.rect(area, "S");
    }
}

fn form(xref: &XRef) -> Option<Dict<'_>> {
    xref.get::<Dict<'_>>(xref.root_id())?.get::<Dict<'_>>("AcroForm")
}

/// A field and those it belongs to, the nearest first: what one does not say, the next one does.
struct Field<'a>(Vec<Dict<'a>>);

impl<'a> Field<'a> {
    fn of(widget: &Dict<'a>) -> Self {
        let mut chain = vec![widget.clone()];
        while chain.len() < PARENTS {
            let Some(parent) = chain.last().and_then(|field| field.get::<Dict<'_>>("Parent")) else { break };
            chain.push(parent);
        }
        Self(chain)
    }

    fn with(&self, key: &str) -> Option<&Dict<'a>> {
        self.0.iter().find(|field| field.contains_key(key))
    }

    fn text(&self, key: &str) -> Option<String> {
        text_of(self.with(key)?, key)
    }

    fn number(&self, key: &str) -> Option<i32> {
        self.with(key)?.get::<i32>(key)
    }
}

// What a field's flags (`/Ff`) say.
const MULTILINE: i32 = 1 << 12;
const PASSWORD: i32 = 1 << 13;
const RADIO: i32 = 1 << 15;
const PUSH: i32 = 1 << 16;
const COMBO: i32 = 1 << 17;
const COMB: i32 = 1 << 24;

fn field(widget: &Dict<'_>, xref: &XRef, area: Area, sheet: &mut Sheet<'_>) -> Option<()> {
    let field = Field::of(widget);
    let flags = field.number("Ff").unwrap_or(0);
    let looks = widget.get::<Dict<'_>>("MK").unwrap_or_default();
    let kind = field.with("FT")?.get::<Name<'_>>("FT")?;
    let form = form(xref);
    let style = field.text("DA").or_else(|| form.as_ref().and_then(|form| text_of(form, "DA"))).unwrap_or_default();
    let style = Style::of(&style);
    let quadding = field.number("Q").or_else(|| form.as_ref().and_then(|form| form.get::<i32>("Q"))).unwrap_or(0);

    // Drawn upright, and turned as a whole.
    let turned = looks.get::<i32>("R").unwrap_or(0).rem_euclid(360);
    let (x, y) = (area.x0, area.y0);
    let (matrix, width, height) = match turned {
        90 => ([0, 1, -1, 0], area.height(), area.width()),
        180 => ([-1, 0, 0, -1], area.width(), area.height()),
        270 => ([0, -1, 1, 0], area.height(), area.width()),
        _ => ([1, 0, 0, 1], area.width(), area.height()),
    };
    let (right, up) = match turned {
        90 => (x + area.width(), y),
        180 => (x + area.width(), y + area.height()),
        270 => (x, y + area.height()),
        _ => (x, y),
    };
    let [a, b, c, d] = matrix;
    sheet.put(format_args!("q {a} {b} {c} {d} {} {} cm", N(right), N(up)));
    let area = Area { x0: 0.0, y0: 0.0, x1: width, y1: height };

    let is_radio = kind.as_str() == "Btn" && flags & RADIO != 0 && flags & PUSH == 0;
    let border = Border::of(widget, 1.0);
    let line = colour(&numbers(&looks, "BC"), true).filter(|_| border.width > 0.0);
    if let Some(background) = colour(&numbers(&looks, "BG"), false) {
        sheet.put(background);
        if is_radio { sheet.ellipse(area, "f") } else { sheet.rect(area, "f") }
    }
    let edge = if line.is_some() { border.width } else { 0.0 };
    if let Some(line) = line {
        sheet.put(line);
        border.put(sheet);
        let within = area.within(border.width / 2.0);
        if border.underline {
            sheet.points(&[(within.x0, within.y0), (within.x1, within.y0)]);
            sheet.put("S");
        } else if is_radio {
            sheet.ellipse(within, "S");
        } else {
            sheet.rect(within, "S");
        }
    }

    let inside = area.within(edge);
    sheet.rect(inside, "W n");
    sheet.put(&style.colour);
    let inside = Area { x0: (inside.x0 + 2.0).min(inside.x1), x1: (inside.x1 - 2.0).max(inside.x0), ..inside };
    match kind.as_str() {
        "Tx" => {
            let mut value = field.text("V").unwrap_or_default();
            if flags & PASSWORD != 0 {
                value = "*".repeat(value.chars().count());
            }
            let cells = field.number("MaxLen").filter(|cells| flags & COMB != 0 && (1..=1000).contains(cells));
            if flags & MULTILINE != 0 {
                paragraphs(&value, &style, quadding, inside, sheet);
            } else if let Some(cells) = cells {
                in_cells(&value, cells, &style, area, sheet);
            } else {
                single(&value, &style, quadding, inside, sheet);
            }
        }
        "Ch" if flags & COMBO != 0 => {
            let chosen = field.text("V").unwrap_or_default();
            let shown = options(&field).find(|(export, _)| *export == chosen).map(|(_, shown)| shown);
            single(&shown.unwrap_or(chosen), &style, quadding, inside, sheet);
        }
        "Ch" => list(&field, &style, quadding, inside, sheet),
        "Btn" if flags & PUSH != 0 => single(&text_of(&looks, "CA").unwrap_or_default(), &style, 1, inside, sheet),
        "Btn" => {
            let state = widget.get::<Name<'_>>("AS").or_else(|| field.with("V")?.get::<Name<'_>>("V"));
            if state.is_some_and(|state| state.as_str() != "Off") {
                tick(&text_of(&looks, "CA").unwrap_or_default(), is_radio, &style, area.within(edge), sheet);
            }
        }
        // A signature that is not to be seen, or a field no form has.
        _ => {}
    }
    sheet.put("Q");
    Some(())
}

/// The mark of a check box or radio button: a character of the font Zapf Dingbats.
fn tick(mark: &str, is_radio: bool, style: &Style, area: Area, sheet: &mut Sheet<'_>) {
    let mark = match mark.bytes().next() {
        Some(mark @ 0x21..=0x7e) => mark,
        _ if is_radio => b'l',
        _ => b'4',
    };
    let size = style.size.unwrap_or_else(|| area.width().min(area.height()) * 0.8).max(1.0);
    let (x, y) = area.middle();
    // The marks in use (4 5 8 l n u H) are about as wide and as high as this.
    let width = match mark {
        b'5' | b'8' | b'n' | b'u' => 0.76,
        b'l' => 0.79,
        _ => 0.83,
    };
    let (x, y) = (N(x - size * width / 2.0), N(y - size * MIDDLE));
    sheet.put(format_args!("BT /Za {} Tf 1 0 0 1 {x} {y} Tm <{mark:02x}> Tj ET", N(size)));
}

/// Each character in a cell of its own.
fn in_cells(value: &str, cells: i32, style: &Style, area: Area, sheet: &mut Sheet<'_>) {
    let across = area.width() / f64::from(cells);
    let size = style.size.unwrap_or_else(|| (area.height() * 0.75).min(across * 1.2).clamp(4.0, 144.0));
    let mut x = area.x0 + across / 2.0;
    for c in value.chars().take(cells as usize) {
        let line = Line::new(c.encode_utf8(&mut [0; 4]), style.face);
        sheet.line(&line, x - line.width(size) / 2.0, area.middle().1 - size * MIDDLE, size);
        x += across;
    }
}

/// What can be chosen: what the form hands on, and what is shown.
fn options(field: &Field<'_>) -> impl Iterator<Item = (String, String)> {
    let options = field.with("Opt").and_then(|field| field.get::<Array<'_>>("Opt")).unwrap_or_default();
    let read = |string: &object::String<'_>| text::read(string.as_bytes());
    let option = move |option: Object<'_>| match option {
        Object::String(string) => Some((read(&string), read(&string))),
        Object::Array(pair) => {
            let mut pair = pair.iter::<object::String<'_>>();
            let export = pair.next()?;
            Some((read(&export), read(&pair.next().unwrap_or(export))))
        }
        _ => None,
    };
    let options: Vec<_> = options.iter::<Object<'_>>().take(MOST).collect();
    options.into_iter().take_while(|_| budget::go_on()).filter_map(option)
}

fn list(field: &Field<'_>, style: &Style, quadding: i32, area: Area, sheet: &mut Sheet<'_>) {
    let chosen: Vec<String> = match field.with("V").and_then(|field| field.get::<Object<'_>>("V")) {
        Some(Object::Array(values)) => {
            let mut read = 0;
            let short = |value: &object::String<'_>| {
                read += value.as_bytes().len();
                read <= TEXT
            };
            values
                .iter::<object::String<'_>>()
                .take(MOST)
                .take_while(short)
                .map(|value| text::read(value.as_bytes()))
                .collect()
        }
        Some(Object::String(value)) => vec![text::read(value.as_bytes())],
        _ => Vec::new(),
    };
    let first = field.number("TI").and_then(|index| usize::try_from(index).ok()).unwrap_or(0);
    let size = style.size.unwrap_or(12.0);
    let mut y1 = area.y1;
    for (export, shown) in options(field).skip(first) {
        if y1 <= area.y0 || !sheet.go_on() {
            return;
        }
        let row = Area { y0: y1 - size * 1.15, y1, ..area };
        if chosen.contains(&export) {
            sheet.put("q 0.6 0.76 0.85 rg");
            sheet.rect(row, "f Q");
        }
        let line = Line::new(&shown, style.face);
        sheet.line(&line, aligned(quadding, row, line.width(size)), row.middle().1 - size * MIDDLE, size);
        y1 = row.y0;
    }
}
