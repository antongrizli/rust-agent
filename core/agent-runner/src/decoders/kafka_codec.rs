//! Bounded decompressors for Kafka `RecordBatch` v2 payloads:
//! - Zstandard via the zstd crate
//! - GZIP (RFC 1952 + RFC 1951 Inflate: stored, fixed Huffman, dynamic Huffman)
//! - Snappy (both raw Snappy and Kafka's xerial `\x82SNAPPY\x00` framed format)
//! - LZ4 Frame Format (`0x184D2204`, compressed and uncompressed blocks)
//!
//! All decompressors strictly cap output to `MAX_DECOMPRESSED` (64 KiB) to prevent
//! zip-bomb memory amplification.

const MAX_DECOMPRESSED: usize = 65536;

/// Decompresses Kafka RecordBatch payload by codec ID (bits 0..2 of batch attributes):
/// 1 = GZIP, 2 = Snappy, 3 = LZ4, 4 = Zstandard.
pub(crate) fn decompress_kafka_records(codec: i16, data: &[u8]) -> Option<Vec<u8>> {
    match codec {
        1 => decompress_gzip(data),
        2 => decompress_snappy(data),
        3 => decompress_lz4_frame(data),
        4 if zstd::zstd_safe::find_frame_compressed_size(data).ok()? == data.len() => {
            zstd::bulk::decompress(data, MAX_DECOMPRESSED).ok()
        }
        _ => None,
    }
}

// ---------- Snappy (raw + Kafka xerial framing) ----------

fn read_snappy_varint(b: &[u8], i: &mut usize) -> Option<usize> {
    let mut val = 0usize;
    let mut shift = 0u32;
    while *i < b.len() && shift < 32 {
        let byte = b[*i];
        *i += 1;
        val |= usize::from(byte & 0x7f) << shift;
        if (byte & 0x80) == 0 {
            return Some(val);
        }
        shift += 7;
    }
    None
}

fn decompress_snappy_raw(b: &[u8], out: &mut Vec<u8>) -> Option<()> {
    let mut i = 0usize;
    let expected = read_snappy_varint(b, &mut i)?;
    if expected > MAX_DECOMPRESSED {
        return None;
    }
    let start_len = out.len();
    while i < b.len() && out.len() - start_len < expected {
        let tag = b[i];
        i += 1;
        match tag & 0x03 {
            0 => {
                // Literal
                let len = match tag >> 2 {
                    n @ 0..=59 => usize::from(n) + 1,
                    60 => {
                        let v = *b.get(i)? as usize;
                        i += 1;
                        v + 1
                    }
                    61 => {
                        let v = u16::from_le_bytes([*b.get(i)?, *b.get(i + 1)?]) as usize;
                        i += 2;
                        v + 1
                    }
                    62 => {
                        let v = (*b.get(i)? as usize)
                            | ((*b.get(i + 1)? as usize) << 8)
                            | ((*b.get(i + 2)? as usize) << 16);
                        i += 3;
                        v + 1
                    }
                    63 => {
                        let v = u32::from_le_bytes(b.get(i..i + 4)?.try_into().ok()?) as usize;
                        i += 4;
                        v + 1
                    }
                    _ => return None,
                };
                if i + len > b.len() || out.len() + len > MAX_DECOMPRESSED {
                    return None;
                }
                out.extend_from_slice(&b[i..i + len]);
                i += len;
            }
            kind => {
                let (len, off) = match kind {
                    1 => {
                        let l = usize::from((tag >> 2) & 0x07) + 4;
                        let o = (usize::from(tag >> 5) << 8) | usize::from(*b.get(i)?);
                        i += 1;
                        (l, o)
                    }
                    2 => {
                        let l = usize::from(tag >> 2) + 1;
                        let o = u16::from_le_bytes([*b.get(i)?, *b.get(i + 1)?]) as usize;
                        i += 2;
                        (l, o)
                    }
                    3 => {
                        let l = usize::from(tag >> 2) + 1;
                        let o = u32::from_le_bytes(b.get(i..i + 4)?.try_into().ok()?) as usize;
                        i += 4;
                        (l, o)
                    }
                    _ => return None,
                };
                let written = out.len() - start_len;
                if off == 0 || off > written || out.len() + len > MAX_DECOMPRESSED {
                    return None;
                }
                for _ in 0..len {
                    let byte = out[out.len() - off];
                    out.push(byte);
                }
            }
        }
    }
    Some(())
}

pub(crate) fn decompress_snappy(b: &[u8]) -> Option<Vec<u8>> {
    const XERIAL_MAGIC: &[u8; 8] = b"\x82SNAPPY\x00";
    let mut out = Vec::new();
    if b.len() >= 16 && &b[..8] == XERIAL_MAGIC {
        let mut i = 16; // magic(8) + version(4) + compat(4)
        while i + 4 <= b.len() && out.len() < MAX_DECOMPRESSED {
            let chunk_len = u32::from_be_bytes(b[i..i + 4].try_into().ok()?) as usize;
            i += 4;
            if chunk_len == 0 || i + chunk_len > b.len() {
                break;
            }
            decompress_snappy_raw(&b[i..i + chunk_len], &mut out)?;
            i += chunk_len;
        }
        return if out.is_empty() { None } else { Some(out) };
    }
    decompress_snappy_raw(b, &mut out)?;
    if out.is_empty() { None } else { Some(out) }
}

// ---------- LZ4 Frame Format (0x184D2204) ----------

fn decompress_lz4_block(b: &[u8], out: &mut Vec<u8>) -> Option<()> {
    let mut i = 0usize;
    while i < b.len() {
        let token = b[i];
        i += 1;
        let mut lit_len = usize::from(token >> 4);
        if lit_len == 15 {
            loop {
                let extra = *b.get(i)? as usize;
                i += 1;
                lit_len = lit_len.checked_add(extra)?;
                if extra != 255 {
                    break;
                }
            }
        }
        if i + lit_len > b.len() || out.len() + lit_len > MAX_DECOMPRESSED {
            return None;
        }
        out.extend_from_slice(&b[i..i + lit_len]);
        i += lit_len;
        if i >= b.len() {
            break;
        }
        let off = u16::from_le_bytes([*b.get(i)?, *b.get(i + 1)?]) as usize;
        i += 2;
        if off == 0 || off > out.len() {
            return None;
        }
        let mut match_len = usize::from(token & 0x0f) + 4;
        if (token & 0x0f) == 15 {
            loop {
                let extra = *b.get(i)? as usize;
                i += 1;
                match_len = match_len.checked_add(extra)?;
                if extra != 255 {
                    break;
                }
            }
        }
        if out.len() + match_len > MAX_DECOMPRESSED {
            return None;
        }
        for _ in 0..match_len {
            let byte = out[out.len() - off];
            out.push(byte);
        }
    }
    Some(())
}

pub(crate) fn decompress_lz4_frame(b: &[u8]) -> Option<Vec<u8>> {
    if b.len() < 7 || b[..4] != [0x04, 0x22, 0x4d, 0x18] {
        return None;
    }
    let flg = b[4];
    let has_block_checksum = (flg & 0x10) != 0;
    let has_content_size = (flg & 0x08) != 0;
    let has_dict_id = (flg & 0x01) != 0;
    let mut i = 6usize; // magic(4) + FLG(1) + BD(1)
    if has_content_size {
        i += 8;
    }
    if has_dict_id {
        i += 4;
    }
    i += 1; // header checksum byte
    if i > b.len() {
        return None;
    }
    let mut out = Vec::new();
    while i + 4 <= b.len() && out.len() < MAX_DECOMPRESSED {
        let raw_size = u32::from_le_bytes(b[i..i + 4].try_into().ok()?);
        i += 4;
        if raw_size == 0 {
            break; // EndMark
        }
        let uncompressed = (raw_size & 0x8000_0000) != 0;
        let blen = (raw_size & 0x7fff_ffff) as usize;
        if i + blen > b.len() {
            return None;
        }
        let block = &b[i..i + blen];
        i += blen;
        if has_block_checksum {
            i = i.checked_add(4)?;
        }
        if uncompressed {
            if out.len() + blen > MAX_DECOMPRESSED {
                return None;
            }
            out.extend_from_slice(block);
        } else {
            decompress_lz4_block(block, &mut out)?;
        }
    }
    if out.is_empty() { None } else { Some(out) }
}

// ---------- GZIP (RFC 1952 + RFC 1951 Inflate) ----------

struct BitReader<'a> {
    data: &'a [u8],
    pos: usize,
    bitbuf: u32,
    bitcnt: u8,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0, bitbuf: 0, bitcnt: 0 }
    }

    fn read_bits(&mut self, n: u8) -> Option<u32> {
        while self.bitcnt < n {
            let byte = *self.data.get(self.pos)?;
            self.pos += 1;
            self.bitbuf |= u32::from(byte) << self.bitcnt;
            self.bitcnt += 8;
        }
        let mask = if n == 32 { u32::MAX } else { (1u32 << n) - 1 };
        let val = self.bitbuf & mask;
        self.bitbuf >>= n;
        self.bitcnt -= n;
        Some(val)
    }

    fn align_byte(&mut self) {
        let drop = self.bitcnt & 7;
        self.bitbuf >>= drop;
        self.bitcnt -= drop;
    }

    fn read_u16_aligned(&mut self) -> Option<u16> {
        self.align_byte();
        let lo = self.read_bits(8)? as u16;
        let hi = self.read_bits(8)? as u16;
        Some(lo | (hi << 8))
    }
}

struct HuffTable {
    counts: [u16; 16],
    symbols: Vec<u16>,
}

impl HuffTable {
    fn from_lengths(lengths: &[u8]) -> Option<Self> {
        let mut counts = [0u16; 16];
        for &l in lengths {
            if l as usize >= 16 {
                return None;
            }
            if l > 0 {
                counts[l as usize] += 1;
            }
        }
        let mut offsets = [0u16; 16];
        let mut total = 0u16;
        for bits in 1..16 {
            offsets[bits] = total;
            total = total.checked_add(counts[bits])?;
        }
        let mut symbols = vec![0u16; total as usize];
        for (sym, &l) in lengths.iter().enumerate() {
            if l > 0 {
                let idx = offsets[l as usize] as usize;
                symbols[idx] = sym as u16;
                offsets[l as usize] += 1;
            }
        }
        Some(Self { counts, symbols })
    }

    fn decode(&self, r: &mut BitReader<'_>) -> Option<u16> {
        let mut code = 0i32;
        let mut first = 0i32;
        let mut index = 0i32;
        for len in 1..16 {
            code |= r.read_bits(1)? as i32;
            let count = i32::from(self.counts[len]);
            if code - count < first {
                return self.symbols.get((index + (code - first)) as usize).copied();
            }
            index += count;
            first = (first + count) << 1;
            code <<= 1;
        }
        None
    }
}

fn inflate_huff_block(
    r: &mut BitReader<'_>,
    litlen: &HuffTable,
    dist: &HuffTable,
    out: &mut Vec<u8>,
) -> Option<()> {
    const LEN_BASE: [u16; 29] = [
        3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31,
        35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258,
    ];
    const LEN_EXTRA: [u8; 29] = [
        0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2,
        3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
    ];
    const DIST_BASE: [u16; 30] = [
        1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193,
        257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
    ];
    const DIST_EXTRA: [u8; 30] = [
        0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6,
        7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13,
    ];
    loop {
        let sym = litlen.decode(r)?;
        if sym < 256 {
            if out.len() >= MAX_DECOMPRESSED {
                return None;
            }
            out.push(sym as u8);
        } else if sym == 256 {
            return Some(());
        } else {
            let lidx = usize::from(sym - 257);
            let length = usize::from(*LEN_BASE.get(lidx)?) + r.read_bits(*LEN_EXTRA.get(lidx)?)? as usize;
            let dsym = usize::from(dist.decode(r)?);
            let distance = usize::from(*DIST_BASE.get(dsym)?) + r.read_bits(*DIST_EXTRA.get(dsym)?)? as usize;
            if distance == 0 || distance > out.len() || out.len() + length > MAX_DECOMPRESSED {
                return None;
            }
            for _ in 0..length {
                let byte = out[out.len() - distance];
                out.push(byte);
            }
        }
    }
}

fn inflate_raw(data: &[u8]) -> Option<Vec<u8>> {
    let mut r = BitReader::new(data);
    let mut out = Vec::new();
    loop {
        let bfinal = r.read_bits(1)?;
        let btype = r.read_bits(2)?;
        match btype {
            0 => {
                // Stored block
                let len = r.read_u16_aligned()? as usize;
                let nlen = r.read_u16_aligned()?;
                if (len as u16) != !nlen || out.len() + len > MAX_DECOMPRESSED {
                    return None;
                }
                for _ in 0..len {
                    out.push(r.read_bits(8)? as u8);
                }
            }
            1 => {
                // Fixed Huffman
                let mut ll = [0u8; 288];
                ll[..144].fill(8);
                ll[144..256].fill(9);
                ll[256..280].fill(7);
                ll[280..288].fill(8);
                let dl = [5u8; 32];
                let lt = HuffTable::from_lengths(&ll)?;
                let dt = HuffTable::from_lengths(&dl)?;
                inflate_huff_block(&mut r, &lt, &dt, &mut out)?;
            }
            2 => {
                // Dynamic Huffman
                let hlit = r.read_bits(5)? as usize + 257;
                let hdist = r.read_bits(5)? as usize + 1;
                let hclen = r.read_bits(4)? as usize + 4;
                const ORDER: [usize; 19] = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];
                let mut cl = [0u8; 19];
                for k in 0..hclen {
                    cl[ORDER[k]] = r.read_bits(3)? as u8;
                }
                let ct = HuffTable::from_lengths(&cl)?;
                let mut lens = Vec::with_capacity(hlit + hdist);
                while lens.len() < hlit + hdist {
                    let sym = ct.decode(&mut r)?;
                    match sym {
                        0..=15 => lens.push(sym as u8),
                        16 => {
                            let prev = *lens.last()?;
                            let rep = r.read_bits(2)? as usize + 3;
                            for _ in 0..rep {
                                lens.push(prev);
                            }
                        }
                        17 => {
                            let rep = r.read_bits(3)? as usize + 3;
                            lens.resize(lens.len() + rep, 0);
                        }
                        18 => {
                            let rep = r.read_bits(7)? as usize + 11;
                            lens.resize(lens.len() + rep, 0);
                        }
                        _ => return None,
                    }
                }
                if lens.len() < hlit + hdist {
                    return None;
                }
                let lt = HuffTable::from_lengths(&lens[..hlit])?;
                let dt = HuffTable::from_lengths(&lens[hlit..hlit + hdist])?;
                inflate_huff_block(&mut r, &lt, &dt, &mut out)?;
            }
            _ => return None,
        }
        if bfinal != 0 {
            break;
        }
    }
    Some(out)
}

pub(crate) fn decompress_gzip(b: &[u8]) -> Option<Vec<u8>> {
    if b.len() < 18 || b[0] != 0x1f || b[1] != 0x8b || b[2] != 8 {
        return None;
    }
    let flg = b[3];
    let mut i = 10usize;
    if (flg & 0x04) != 0 {
        // FEXTRA
        let xlen = u16::from_le_bytes([*b.get(i)?, *b.get(i + 1)?]) as usize;
        i = i.checked_add(2 + xlen)?;
    }
    if (flg & 0x08) != 0 {
        // FNAME
        while *b.get(i)? != 0 {
            i += 1;
        }
        i += 1;
    }
    if (flg & 0x10) != 0 {
        // FCOMMENT
        while *b.get(i)? != 0 {
            i += 1;
        }
        i += 1;
    }
    if (flg & 0x02) != 0 {
        // FHCRC
        i += 2;
    }
    if i >= b.len() {
        return None;
    }
    inflate_raw(&b[i..b.len().saturating_sub(8)])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_zstd_batch() {
        let data = vec![42; MAX_DECOMPRESSED];
        let frame = zstd::bulk::compress(&data, 1).unwrap();
        assert_eq!(decompress_kafka_records(4, &frame), Some(data));
        for n in 0..frame.len() {
            assert!(decompress_kafka_records(4, &frame[..n]).is_none());
        }
        let oversized = zstd::bulk::compress(&vec![42; MAX_DECOMPRESSED+1], 1).unwrap();
        assert!(decompress_kafka_records(4, &oversized).is_none());
    }

    #[test]
    fn decompresses_snappy_xerial_and_lz4_and_gzip_stored() {
        let msg = b"traceparent:00-4bf92f3577b34da6a3ce929d0e0e4736-2222222222222222-01";

        // 1. Snappy (xerial framing with single literal chunk)
        let mut raw_snappy = vec![msg.len() as u8, ((msg.len() - 1) << 2) as u8];
        if msg.len() > 60 {
            raw_snappy = vec![msg.len() as u8, 60 << 2, (msg.len() - 1) as u8];
        }
        raw_snappy.extend_from_slice(msg);
        let mut xerial = b"\x82SNAPPY\x00".to_vec();
        xerial.extend_from_slice(&1u32.to_be_bytes());
        xerial.extend_from_slice(&1u32.to_be_bytes());
        xerial.extend_from_slice(&(raw_snappy.len() as u32).to_be_bytes());
        xerial.extend_from_slice(&raw_snappy);
        assert_eq!(decompress_snappy(&xerial).unwrap(), msg);

        // 2. LZ4 Frame (uncompressed block + EndMark)
        let mut lz4 = vec![0x04, 0x22, 0x4d, 0x18, 0x60, 0x40, 0x82];
        lz4.extend_from_slice(&((msg.len() as u32) | 0x8000_0000).to_le_bytes());
        lz4.extend_from_slice(msg);
        lz4.extend_from_slice(&0u32.to_le_bytes());
        assert_eq!(decompress_lz4_frame(&lz4).unwrap(), msg);

        // 3. GZIP (RFC 1952 + stored Deflate block)
        let mut gz = vec![0x1f, 0x8b, 0x08, 0x00, 0, 0, 0, 0, 0, 0xff];
        gz.push(0x01); // BFINAL=1, BTYPE=00 (stored)
        let len = msg.len() as u16;
        gz.extend_from_slice(&len.to_le_bytes());
        gz.extend_from_slice(&(!len).to_le_bytes());
        gz.extend_from_slice(msg);
        gz.extend_from_slice(&[0u8; 8]); // trailer
        assert_eq!(decompress_gzip(&gz).unwrap(), msg);
    }
}
