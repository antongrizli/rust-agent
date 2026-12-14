//! Standalone laboratory reader for TKE1. This is separate from the TLS FIFO.
//! Read a single producer's stream and emit the existing lab diagnostics.
use std::io::{self, BufReader, BufWriter, Read, Write};

fn decode(mut input: impl Read, mut output: impl Write) -> io::Result<()> {
    let bad = || io::Error::new(io::ErrorKind::InvalidData, "invalid TKE1 event");
    let mut h = [0u8; 40];
    let mut data = [0u8; 126];
    loop {
        match input.read(&mut h[..1]) {
            Ok(0) => break,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            result => {
                result?;
            }
        }
        input.read_exact(&mut h[1..])?;
        if &h[..4] != b"TKE1"
            || h[4] > 1
            || !(1..=95).contains(&h[5])
            || !(1..=31).contains(&h[6])
            || h[7] != 0
        {
            return Err(bad());
        }
        let bytes = &mut data[..usize::from(h[5]) + usize::from(h[6])];
        input.read_exact(bytes)?;
        if !bytes.iter().all(u8::is_ascii_graphic) {
            return Err(bad());
        }
        let (path, reason) = bytes.split_at(h[5] as usize);
        let kind = if h[4] == 1 { "in" } else { "out" };
        let root = u64::from_le_bytes(h[8..16].try_into().unwrap());
        let parent = u64::from_le_bytes(h[16..24].try_into().unwrap());
        let task = u64::from_le_bytes(h[24..32].try_into().unwrap());
        let fd = i32::from_le_bytes(h[32..36].try_into().unwrap());
        let calls = u32::from_le_bytes(h[36..40].try_into().unwrap());
        let path = std::str::from_utf8(path).map_err(|_| bad())?;
        let reason = std::str::from_utf8(reason).map_err(|_| bad())?;
        writeln!(
            output,
            "{kind} {path} {root} {parent} {fd} {task:x} {reason} {calls}"
        )?;
    }
    output.flush()
}

fn main() -> io::Result<()> {
    decode(
        BufReader::new(io::stdin().lock()),
        BufWriter::new(io::stdout().lock()),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    fn record() -> Vec<u8> {
        let mut h = vec![0; 40];
        h[..8].copy_from_slice(b"TKE1\0\x02\x02\0");
        h[8] = 42;
        h[16] = 7;
        h[24] = 255;
        h[32] = 11;
        h[36] = 3;
        h.extend_from_slice(b"/xok");
        h
    }
    #[test]
    fn fragmented_and_batched() {
        let bytes = record().repeat(2);
        let mut out = Vec::new();
        decode(BufReader::with_capacity(1, bytes.as_slice()), &mut out).unwrap();
        assert_eq!(out, b"out /x 42 7 11 ff ok 3\n".repeat(2));
    }
    #[test]
    fn rejects_truncation_and_invalid_fields() {
        let bytes = record();
        for n in 1..bytes.len() {
            assert!(decode(&bytes[..n], io::sink()).is_err());
        }
        for (i, b) in [(0, 0), (4, 2), (5, 96), (6, 32), (7, 1), (40, b'\n')] {
            let mut bad = record();
            bad[i] = b;
            assert!(decode(bad.as_slice(), io::sink()).is_err());
        }
    }
}
