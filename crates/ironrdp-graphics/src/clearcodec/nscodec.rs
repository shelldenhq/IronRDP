//! Shellden patch: the NSCodec subcodec (MS-RDPNSC 2.2.1, 3.1.8), which
//! Windows uses inside ClearCodec for picture-like parts of a region
//! (icons, tiles). Left undecoded, those parts stayed black for good.
//! Four planes (luma, orange and green chroma, alpha), each raw or in
//! NSCodec's RLE, optional 2×2 chroma subsampling and color loss; read as
//! FreeRDP's `nsc_rle_decompress_data` / `nsc_decode` do.

/// BGRA pixels (alpha 0xFF: ClearCodec carries none) of a `width`×`height`
/// NSCodec bitmap stream; None when the stream is malformed.
pub(crate) fn decode(data: &[u8], width: u16, height: u16) -> Option<Vec<u8>> {
    let (w, h) = (usize::from(width), usize::from(height));
    let header = data.get(..20)?;
    let mut counts = [0usize; 4];
    for (i, count) in counts.iter_mut().enumerate() {
        let bytes: [u8; 4] = header[i * 4..i * 4 + 4].try_into().ok()?;
        *count = usize::try_from(u32::from_le_bytes(bytes)).ok()?;
    }
    let loss = header[16];
    let subsampled = header[17] != 0;
    if !(1..=7).contains(&loss) {
        return None;
    }
    let wide = w.div_ceil(8) * 8;
    let original = if subsampled {
        let chroma = (wide / 2) * (h.div_ceil(2));
        [wide * h, chroma, chroma, w * h]
    } else {
        [w * h; 4]
    };
    let mut rest = &data[20..];
    let mut planes: Vec<Vec<u8>> = Vec::with_capacity(4);
    for (count, size) in counts.iter().zip(original) {
        let stored = rest.get(..*count)?;
        rest = &rest[*count..];
        let plane = if *count == 0 {
            vec![0xFF; size]
        } else if *count < size {
            rle(stored, size)?
        } else {
            stored.get(..size)?.to_vec()
        };
        planes.push(plane);
    }
    Some(to_bgra(&planes, (w, h, wide), (loss - 1, subsampled)))
}

/// NSCodec's RLE: a byte, and when the next repeats it a run length
/// (u8 + 2, or 0xFF then u32 LE); the plane's last 4 bytes come raw.
fn rle(mut input: &[u8], size: usize) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(size);
    let mut left = size;
    while left > 4 {
        let (&value, after) = input.split_first()?;
        input = after;
        if left == 5 {
            out.push(value);
            left -= 1;
        } else if input.first() == Some(&value) {
            input = &input[1..];
            let (&n, after) = input.split_first()?;
            input = after;
            let run = if n < 0xFF {
                usize::from(n) + 2
            } else {
                let bytes: [u8; 4] = input.get(..4)?.try_into().ok()?;
                input = &input[4..];
                usize::try_from(u32::from_le_bytes(bytes)).ok()?
            };
            if run > left {
                return None;
            }
            out.resize(out.len() + run, value);
            left -= run;
        } else {
            out.push(value);
            left -= 1;
        }
    }
    out.extend_from_slice(input.get(..left)?);
    Some(out)
}

/// YCoCg → BGRA (MS-RDPNSC 3.1.8.1.5).
fn to_bgra(planes: &[Vec<u8>], (w, h, wide): (usize, usize, usize), (shift, sub): (u8, bool)) -> Vec<u8> {
    let mut out = Vec::with_capacity(w * h * 4);
    let chroma = |plane: &[u8], x: usize, y: usize| -> i16 {
        let at = if sub { (y / 2) * (wide / 2) + x / 2 } else { y * w + x };
        let byte = plane.get(at).copied().unwrap_or(0);
        // The chroma byte is signed once the color loss is shifted back.
        i16::from(i8::from_le_bytes([byte.wrapping_shl(u32::from(shift))]))
    };
    for y in 0..h {
        for x in 0..w {
            let luma_at = if sub { y * wide + x } else { y * w + x };
            let luma = i16::from(planes[0].get(luma_at).copied().unwrap_or(0));
            let co = chroma(&planes[1], x, y);
            let cg = chroma(&planes[2], x, y);
            let clamp = |v: i16| u8::try_from(v.clamp(0, 255)).unwrap_or(0);
            out.extend_from_slice(&[clamp(luma - co - cg), clamp(luma + cg), clamp(luma + co - cg), 0xFF]);
        }
    }
    out
}
