//! RFC 7692 uses raw DEFLATE, a stripped sync-flush tail and an independent
//! history for each direction. Never feed an incomplete message into history.
use super::LIMIT;
use flate2::{Decompress, FlushDecompress, Status};

#[derive(Default)]
pub(super) struct Deflate {
    negotiated: bool,
    reset: bool,
    stream: Option<Box<Decompress>>,
    lost: bool,
}

impl Deflate {
    pub fn negotiate(&mut self, headers: &[u8], sending: bool) {
        let parameter = if sending {
            "client_no_context_takeover"
        } else {
            "server_no_context_takeover"
        };
        for line in headers.split(|b| *b == b'\n') {
            let Ok(line) = std::str::from_utf8(line) else {
                continue;
            };
            let Some((name, values)) = line.split_once(':') else {
                continue;
            };
            if !name.eq_ignore_ascii_case("sec-websocket-extensions") {
                continue;
            }
            for value in values.split(',') {
                let mut fields = value.split(';').map(str::trim);
                if fields
                    .next()
                    .is_some_and(|s| s.eq_ignore_ascii_case("permessage-deflate"))
                {
                    self.negotiated = true;
                    self.reset = fields.any(|f| f.eq_ignore_ascii_case(parameter));
                    return;
                }
            }
        }
    }

    pub fn gap(&mut self) {
        self.stream = None;
        self.lost = !self.reset;
    }

    pub fn decode(&mut self, mut bytes: Vec<u8>, limit: usize) -> Option<Vec<u8>> {
        if !self.negotiated || self.lost || bytes.is_empty() || bytes.len() > LIMIT {
            return None;
        }
        bytes.extend_from_slice(&[0, 0, 255, 255]);
        let mut state = self
            .stream
            .take()
            .unwrap_or_else(|| Box::new(Decompress::new(false)));
        self.lost = !self.reset;
        let mut input = &bytes[..];
        let mut out = Vec::new();
        let mut chunk = [0; 8192];
        loop {
            let (start, old) = (state.total_in(), state.total_out());
            let status = state
                .decompress(input, &mut chunk, FlushDecompress::Sync)
                .ok()?;
            let read = (state.total_in() - start) as usize;
            let wrote = (state.total_out() - old) as usize;
            if status == Status::StreamEnd || out.len() + wrote > limit {
                return None;
            }
            out.extend_from_slice(&chunk[..wrote]);
            input = &input[read..];
            if input.is_empty() && wrote < chunk.len() {
                break;
            }
            if read + wrote == 0 {
                return None;
            }
        }
        if !self.reset {
            self.stream = Some(state)
        }
        self.lost = false;
        Some(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const HELLO: &[u8] = &[0xf2, 0x48, 0xcd, 0xc9, 0xc9, 0x07, 0x00];
    const AGAIN: &[u8] = &[0xf2, 0x00, 0x11, 0x00, 0x00];
    #[test]
    fn takeover_is_directional_and_requires_negotiation() {
        let mut d = Deflate::default();
        assert!(d.decode(HELLO.to_vec(), LIMIT).is_none());
        let header = b"Sec-WebSocket-Extensions: permessage-deflate; client_no_context_takeover";
        d.negotiate(header, false);
        assert_eq!(d.decode(HELLO.to_vec(), LIMIT).unwrap(), b"Hello");
        assert_eq!(d.decode(AGAIN.to_vec(), LIMIT).unwrap(), b"Hello");
        d.gap();
        assert!(d.decode(AGAIN.to_vec(), LIMIT).is_none());
        let mut w = Deflate::default();
        w.negotiate(header, true);
        assert_eq!(w.decode(HELLO.to_vec(), LIMIT).unwrap(), b"Hello");
        assert!(w.decode(AGAIN.to_vec(), LIMIT).is_none());
        assert!(w.decode(vec![0xff; 64], LIMIT).is_none());
        assert!(w.decode(HELLO.to_vec(), 4).is_none());
        assert_eq!(w.decode(HELLO.to_vec(), 5).unwrap(), b"Hello");
    }
    #[test]
    fn compressed_masked_fragments_with_ping_and_capture_gap() {
        let mut bytes = vec![
            0x41,
            0x83,
            1,
            2,
            3,
            4,
            0xf2 ^ 1,
            0x48 ^ 2,
            0xcd ^ 3,
            0x89,
            0,
            0x80,
            4,
        ];
        bytes.extend_from_slice(&HELLO[3..]);
        for split in 0..=bytes.len() {
            let mut f = super::super::Frames::default();
            f.inflate
                .negotiate(b"Sec-WebSocket-Extensions: permessage-deflate", false);
            let mut items = f.feed(&bytes[..split], split);
            items.extend(f.feed(&bytes[split..], bytes.len() - split));
            assert_eq!(items, [b"Hello".to_vec()]);
            assert!(f.feed(&[0xc1, 7, 0xf2], 9).is_empty());
            assert!(f.feed(&[0xc1, 5, 0xf2, 0, 0x11, 0, 0], 7).is_empty());
        }
    }
}
