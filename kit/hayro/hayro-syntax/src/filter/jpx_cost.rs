//! kernoid: what a JPEG 2000 picture takes to decode, from its headers alone.
//!
//! The decoder makes a record of every tile, precinct, code block and quality layer before it looks at what they hold,
//! so that a file of some hundred bytes can ask for gigabytes. What is counted here is close to its own structures
//! (hayro-jpeg2000 0.6), and rather more than less.

use crate::budget;
use crate::util::find_needle;

const SIZ: u8 = 0x51;
const COD: u8 = 0x52;
const COC: u8 = 0x53;
const QCD: u8 = 0x5c;
const QCC: u8 = 0x5d;
const SOT: u8 = 0x90;
const SOD: u8 = 0x93;

const PRECINCT: u64 = 200;
const CODE_BLOCK: u64 = 210;
const LAYER: u64 = 24;
const COMPONENT_OF_TILE: u64 = 192;
const TILE: u64 = 192;

/// What the headers of a picture say.
pub(super) struct Cost {
    /// The bytes for the records of its tiles and of the largest tile's parts.
    pub(super) records: u64,
    /// How many components there are, whatever the colour space.
    pub(super) components: u64,
    /// The area of the largest tile, and of the picture.
    tile_area: u64,
    area: u64,
}

impl Cost {
    /// The bytes for the samples if the picture comes out in this size: 32 bits each in the decoder, for the largest
    /// tile three times over, and a byte in what comes out.
    pub(super) fn samples(&self, width: u32, height: u32) -> u64 {
        let area = u64::from(width) * u64::from(height);
        let tile = (u128::from(area) * u128::from(self.tile_area) / u128::from(self.area.max(1))) as u64;
        area.saturating_mul(self.components).saturating_mul(5).saturating_add(tile.saturating_mul(12))
    }
}

/// The most expensive of the pictures in the file: which one is decoded is for the decoder to find.
pub(super) fn read(data: &[u8]) -> Option<Cost> {
    let mut most: Option<Cost> = None;
    let mut from = 0;
    while let Some(at) = find_needle(&data[from..], &[0xff, 0x4f, 0xff, SIZ]) {
        from += at + 2;
        if !budget::go_on() {
            return None;
        }
        if let Some(cost) = codestream(&data[from..])
            && most.as_ref().is_none_or(|most| cost.records > most.records || cost.components > most.components)
        {
            let before = most.map_or((0, 0), |most| (most.records, most.components));
            most = Some(Cost { records: cost.records.max(before.0), components: cost.components.max(before.1), ..cost });
        }
    }
    most
}

/// The finest division that any header names: a tile may have its own.
struct Style {
    layers: u64,
    levels: u32,
    /// Exponents of two.
    block: (u32, u32),
    precincts: [(u32, u32); 33],
    /// The longest list of step sizes, in bytes.
    steps: u64,
}

struct Headers<'a> {
    data: &'a [u8],
    at: usize,
}

impl<'a> Headers<'a> {
    fn marker(&self) -> Option<u8> {
        match self.data.get(self.at..self.at + 2)? {
            [0xff, marker] => Some(*marker),
            _ => None,
        }
    }

    /// The next segment's marker and content.
    fn segment(&mut self) -> Option<(u8, &'a [u8])> {
        let marker = self.marker()?;
        self.at += 2;
        if marker == SOD || (0x30..=0x3f).contains(&marker) {
            return Some((marker, &[]));
        }
        let length = usize::from(number::<2>(self.data, self.at)? as u16);
        let content = self.data.get(self.at + 2..self.at + length.max(2))?;
        self.at += length.max(2);
        Some((marker, content))
    }
}

fn number<const N: usize>(data: &[u8], at: usize) -> Option<u64> {
    let bytes = data.get(at..at + N)?;
    Some(bytes.iter().fold(0, |number, byte| number << 8 | u64::from(*byte)))
}

impl Style {
    fn read(&mut self, marker: u8, content: &[u8], components: u64) -> Option<()> {
        let index = if components < 257 { 1 } else { 2 };
        let (flags, parameters) = match marker {
            COD => {
                self.layers = self.layers.max(number::<2>(content, 2)?.min(32));
                (*content.first()?, content.get(5..)?)
            }
            COC => (*content.get(index)?, content.get(index + 1..)?),
            QCD | QCC => {
                // The decoder keeps two numbers of 16 bits for each byte or pair of bytes.
                self.steps = self.steps.max(content.len() as u64 * 4);
                return Some(());
            }
            _ => return Some(()),
        };
        let [levels, width, height, _, _, precincts @ ..] = parameters else { return None };
        self.levels = self.levels.max(u32::from(*levels).min(32));
        self.block.0 = self.block.0.min(u32::from(*width) + 2);
        self.block.1 = self.block.1.min(u32::from(*height) + 2);
        if flags & 1 != 0 {
            for (least, size) in self.precincts.iter_mut().zip(precincts) {
                *least = (least.0.min(u32::from(size & 15)), least.1.min(u32::from(size >> 4)));
            }
        }
        Some(())
    }

    /// The bytes for the records of one component of a tile of this size.
    fn records(&self, width: u64, height: u64) -> u64 {
        let mut bytes = 0_u64;
        for resolution in 0..=self.levels {
            let (px, py) = self.precincts[resolution as usize];
            // The size of the picture at this resolution, and of each of its bands.
            let across = |length: u64, down: u32| length.div_ceil(1 << down);
            let down = self.levels - resolution;
            let (bands, band_down) = if resolution == 0 { (1, down) } else { (3, down + 1) };
            let precincts = |length, exponent: u32| (across(length, down) >> exponent) + 2;
            let (many_x, many_y) = (precincts(width, px), precincts(height, py));
            // A code block does not reach over the edge of its precinct.
            let inner = |exponent: u32| if resolution == 0 { exponent } else { exponent.saturating_sub(1) };
            let blocks = |length, block: u32, precinct: u32| {
                (across(length, band_down) >> block.min(inner(precinct))) + 2
            };
            let count = blocks(width, self.block.0, px).saturating_mul(blocks(height, self.block.1, py));
            let one = many_x.saturating_mul(many_y).saturating_mul(PRECINCT)
                .saturating_add(count.saturating_mul(CODE_BLOCK + LAYER * self.layers));
            bytes = bytes.saturating_add(one.saturating_mul(bands));
        }
        // Lists grow by doubling.
        bytes.saturating_add(bytes / 2)
    }
}

fn codestream(data: &[u8]) -> Option<Cost> {
    let mut headers = Headers { data, at: 0 };
    let (_, size) = headers.segment()?;
    let at = |index: usize| number::<4>(size, 2 + index * 4);
    let (width, height, left, top) = (at(0)?, at(1)?, at(2)?, at(3)?);
    let (tile_width, tile_height, tile_left, tile_top) = (at(4)?, at(5)?, at(6)?, at(7)?);
    let components = number::<2>(size, 34)?;
    if tile_width == 0 || tile_height == 0 || left >= width || top >= height || tile_left > left || tile_top > top {
        return None;
    }

    let mut style = Style { layers: 1, levels: 0, block: (10, 10), precincts: [(15, 15); 33], steps: 4 };
    let mut in_tiles = false;
    while let Some(marker) = headers.marker() {
        if marker != SOT {
            // Whatever follows the tiles is nothing to the decoder.
            if in_tiles {
                break;
            }
            let (marker, content) = headers.segment()?;
            style.read(marker, content, components);
            continue;
        }
        if !budget::go_on() {
            return None;
        }
        in_tiles = true;
        // A tile's part: its header, and what it holds.
        let start = headers.at;
        let (_, part) = headers.segment()?;
        let length = number::<4>(part, 2)? as usize;
        while headers.marker().is_some_and(|marker| marker != SOT) {
            let Some((marker, content)) = headers.segment() else { break };
            if marker == SOD {
                if length == 0 {
                    headers.at = data.len();
                } else {
                    headers.at = headers.at.max(start.saturating_add(length));
                }
                break;
            }
            style.read(marker, content, components);
        }
    }

    let tiles = (width - tile_left).div_ceil(tile_width).saturating_mul((height - tile_top).div_ceil(tile_height));
    let (tile_width, tile_height) = (tile_width.min(width), tile_height.min(height));
    let component = COMPONENT_OF_TILE + style.steps;
    let records = tiles
        .saturating_add(2)
        .saturating_mul(TILE + components * component)
        .saturating_add(components.saturating_mul(style.records(tile_width, tile_height)));
    Some(Cost { records, components, tile_area: tile_width * tile_height, area: (width - left) * (height - top) })
}
