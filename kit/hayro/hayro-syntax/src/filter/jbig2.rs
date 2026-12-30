use crate::budget;
use crate::object::Dict;
use crate::object::Stream;
use crate::object::dict::keys::JBIG2_GLOBALS;
use crate::object::stream::{FilterResult, ImageColorSpace, ImageData, ImageDecodeParams};
use alloc::borrow::Cow;
use alloc::vec::Vec;

pub(crate) fn decode(
    data: &[u8],
    params: &Dict<'_>,
    image_params: &ImageDecodeParams,
) -> Option<FilterResult<'static>> {
    let globals = params
        .get::<Stream<'_>>(JBIG2_GLOBALS)
        .and_then(|g| g.decoded_data().ok());

    // kernoid: within the budget.
    let settings = hayro_jbig2::DecodeSettings {
        memory_limit: Some(budget::room().min(1 << 30)),
        cancel: Some(hayro_jbig2::CancelHandle::new(|| !budget::go_on())),
        ..Default::default()
    };
    let globals = globals
        .map(|globals| hayro_jbig2::Globals::new(&globals, &settings))
        .transpose()
        .ok()?;
    let page = hayro_jbig2::Page::new_embedded(data, globals.as_ref(), &settings).ok()?;
    let bitmap = match page.decode() {
        Ok(bitmap) => bitmap,
        Err(hayro_jbig2::DecodeError::MemoryLimitExceeded) => {
            budget::fits(usize::MAX);
            return None;
        }
        Err(_) => return None,
    };
    if !budget::fits((bitmap.width() as usize).saturating_mul(bitmap.height() as usize)) {
        return None;
    }

    // Expand to 8 bpc unless indexed, for easier RGBA8 conversion.
    // JBIG2 uses 1 for black, PDF uses 0.
    let (decoded, bpc) = if image_params.is_indexed {
        let width = bitmap.width() as usize;
        let row_bytes = width.div_ceil(8);
        let mut packed = Vec::with_capacity(row_bytes * bitmap.height() as usize);
        let padding_mask = !0_u8 << ((8 - width % 8) % 8);

        for row in bitmap.rows() {
            packed.extend(bytes(row, row_bytes).map(|byte| !byte));

            if let Some(last) = packed.last_mut() {
                *last &= padding_mask;
            }
        }

        (packed, 1)
    } else {
        (bitmap.data_u8().ok()?, 8)
    };

    Some(FilterResult {
        data: Cow::Owned(decoded),
        image_data: Some(ImageData {
            alpha: None,
            color_space: Some(ImageColorSpace::Gray),
            bits_per_component: bpc,
            width: bitmap.width(),
            height: bitmap.height(),
        }),
    })
}

fn bytes(row: &[u32], len: usize) -> impl Iterator<Item = u8> + '_ {
    row.iter().flat_map(|word| word.to_be_bytes()).take(len)
}
