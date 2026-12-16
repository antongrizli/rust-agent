//! Bounded RecordBatch v2 conversion. A failure leaves the application buffer untouched.
use std::io::{Read, Write};
const LIMIT: usize = 4096;
const XERIAL: &[u8] = b"\x82SNAPPY\0\0\0\0\x01\0\0\0\x01";

fn read_bound(r: impl Read) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    r.take(LIMIT as u64 + 1).read_to_end(&mut out).ok()?;
    (out.len() <= LIMIT).then_some(out)
}
fn unpack(codec: u8, input: &[u8]) -> Option<Vec<u8>> {
    match codec {
        1 => {
            let mut r = flate2::bufread::GzDecoder::new(input);
            let out = read_bound(&mut r)?;
            r.into_inner().is_empty().then_some(out)
        }
        2 => {
            let mut out = Vec::new();
            let mut block = |data: &[u8]| {
                if snap::raw::decompress_len(data).ok()? > LIMIT - out.len() {
                    return None;
                }
                out.extend(snap::raw::Decoder::new().decompress_vec(data).ok()?);
                Some(())
            };
            if let Some(mut chunks) = input.strip_prefix(XERIAL) {
                while !chunks.is_empty() {
                    let n = u32::from_be_bytes(chunks.get(..4)?.try_into().ok()?) as usize;
                    block(chunks.get(4..4 + n)?)?;
                    chunks = &chunks[4 + n..];
                }
            } else {
                block(input)?;
            }
            Some(out)
        }
        3 => {
            let mut r = lz4_flex::frame::FrameDecoder::new(input);
            let out = read_bound(&mut r)?;
            r.into_inner().is_empty().then_some(out)
        }
        4 if zstd::zstd_safe::find_frame_compressed_size(input).ok()? == input.len() => {
            zstd::bulk::decompress(input, LIMIT).ok()
        }
        _ => None,
    }
}
fn pack(codec: u8, xerial: bool, data: &[u8]) -> Option<Vec<u8>> {
    match codec {
        1 => {
            let mut w = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
            w.write_all(data).ok()?;
            w.finish().ok()
        }
        2 => {
            let chunk = snap::raw::Encoder::new().compress_vec(data).ok()?;
            if !xerial {
                return Some(chunk);
            }
            let mut out = XERIAL.to_vec();
            out.extend((chunk.len() as u32).to_be_bytes());
            out.extend(chunk);
            Some(out)
        }
        3 => {
            let mut w = lz4_flex::frame::FrameEncoder::new(Vec::new());
            w.write_all(data).ok()?;
            w.finish().ok()
        }
        4 => zstd::bulk::compress(data, 1).ok(),
        _ => None,
    }
}
fn take<'a>(p: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
    let (a, b) = p.split_at_checked(n)?;
    *p = b;
    Some(a)
}
fn var(p: &mut &[u8]) -> Option<i64> {
    let mut v = 0u64;
    for shift in (0..64).step_by(7) {
        let b = take(p, 1)?[0];
        if shift == 63 && b > 1 {
            return None;
        }
        v |= ((b & 127) as u64) << shift;
        if b < 128 {
            return Some((v >> 1) as i64 ^ -((v & 1) as i64));
        }
    }
    None
}
fn number(p: &mut &[u8]) -> Option<usize> {
    var(p)?.try_into().ok()
}
fn field<'a>(p: &mut &'a [u8]) -> Option<&'a [u8]> {
    let n = var(p)?;
    if n == -1 {
        Some(&[])
    } else {
        take(p, n.try_into().ok()?)
    }
}
fn put(out: &mut Vec<u8>, n: usize) {
    let mut v = n * 2;
    while v >= 128 {
        out.push(v as u8 | 128);
        v >>= 7;
    }
    out.push(v as u8);
}
fn rewrite(
    mut raw: &[u8],
    count: usize,
    mut owner: impl FnMut(usize, &[u8]) -> Option<[u8; 55]>,
) -> Option<Vec<u8>> {
    if !(1..=8).contains(&count) {
        return None;
    }
    let mut out = Vec::new();
    for j in 0..count {
        let len = number(&mut raw)?;
        let record = take(&mut raw, len)?;
        let mut r = record;
        if take(&mut r, 1)?[0] != 0 {
            return None;
        }
        var(&mut r)?;
        if number(&mut r)? != j {
            return None;
        }
        field(&mut r)?;
        let value = field(&mut r)?;
        if value.is_empty() {
            return None;
        }
        let prefix = record.len() - r.len();
        let headers = number(&mut r)?;
        if headers > 32 {
            return None;
        }
        let fields = r;
        for _ in 0..headers {
            let k = number(&mut r)?;
            if take(&mut r, k)?.eq_ignore_ascii_case(b"traceparent") {
                return None;
            }
            field(&mut r)?;
        }
        if !r.is_empty() {
            return None;
        }
        let tp = owner(j, value)?;
        put(&mut out, prefix + 1 + fields.len() + 68);
        out.extend(&record[..prefix]);
        put(&mut out, headers + 1);
        out.extend(fields);
        out.extend(b"\x16traceparent\x6e");
        out.extend(tp);
        if out.len() > LIMIT {
            return None;
        }
    }
    raw.is_empty().then_some(out)
}

type Lookup = unsafe extern "C" fn(*mut std::ffi::c_void, usize, *const u8, usize, *mut u8) -> i32;
/// # Safety
/// Caller supplies distinct valid input and output buffers and a synchronous
/// callback which fills exactly 55 bytes on success. No references escape.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn broker_recompress(
    codec: u8,
    input: *const u8,
    n: usize,
    count: usize,
    out: *mut u8,
    cap: usize,
    ctx: *mut std::ffi::c_void,
    lookup: Lookup,
) -> usize {
    if n == 0 || n > LIMIT || cap > LIMIT {
        return 0;
    }
    std::panic::catch_unwind(|| {
        let bytes = unsafe { std::slice::from_raw_parts(input, n) };
        let raw = unpack(codec, bytes)?;
        let data = rewrite(&raw, count, |j, v| {
            let mut tp = [0; 55];
            (unsafe { lookup(ctx, j, v.as_ptr(), v.len(), tp.as_mut_ptr()) } == 1).then_some(tp)
        })?;
        let encoded = pack(codec, bytes.starts_with(XERIAL), &data)?;
        if encoded.len() > cap {
            return None;
        }
        unsafe { std::ptr::copy_nonoverlapping(encoded.as_ptr(), out, encoded.len()) };
        Some(encoded.len())
    })
    .ok()
    .flatten()
    .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    const RAW: &[u8] = &[
        14, 0, 0, 0, 1, 2, b'a', 0, 20, 0, 0, 2, 1, 2, b'b', 2, 2, b'k', 1,
    ];

    #[test]
    fn codecs_preserve_headers_and_order() {
        for (codec, xerial) in [(1, false), (2, true), (2, false), (3, false), (4, false)] {
            let input = pack(codec, xerial, RAW).unwrap();
            let raw = unpack(codec, &input).unwrap();
            assert_eq!(raw, RAW);
            let modified = rewrite(&raw, 2, |j, v| {
                assert_eq!(v, &[b'a' + j as u8]);
                Some([v[0]; 55])
            })
            .unwrap();
            assert!(modified.windows(4).any(|s| s == [4, 2, b'k', 1]));
            assert!(modified.ends_with(&[b'b'; 55]));
            assert!(rewrite(&modified, 2, |_, _| Some([1; 55])).is_none());
            let packed = pack(codec, xerial, &modified).unwrap();
            assert_eq!(unpack(codec, &packed).unwrap(), modified);
            assert!(unpack(codec, &input[..2]).is_none_or(|v| v.is_empty()));
            let huge = pack(codec, xerial, &[0; LIMIT + 1]).unwrap();
            assert!(unpack(codec, &huge).is_none());
        }
    }

    #[test]
    fn malformed_or_missing_owner_aborts_entire_batch() {
        for end in 0..RAW.len() {
            assert!(rewrite(&RAW[..end], 2, |_, _| Some([1; 55])).is_none());
        }
        assert!(rewrite(RAW, 2, |j, _| (j == 0).then_some([1; 55])).is_none());
        assert!(rewrite(RAW, 1, |_, _| Some([1; 55])).is_none());
        assert!(rewrite(&[255; 12], 1, |_, _| Some([1; 55])).is_none());
    }
}
