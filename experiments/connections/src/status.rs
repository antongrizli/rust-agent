//! Sequential HTTP/1.1 exchanges with a single final response.
use crate::span::{Completed, Outcome, Start};

#[derive(Default)]
pub enum Phase {
    #[default]
    Waiting,
    Prefix {
        start: Start,
        offset: usize,
        code: u16,
    },
}

impl Phase {
    pub fn request_io(&mut self) {
        if matches!(self, Self::Waiting) {
            *self = Self::Prefix {
                start: Start::now(),
                offset: 0,
                code: 0,
            };
        }
    }

    pub fn interrupt(&mut self, reason: Outcome) -> Option<Completed> {
        match std::mem::take(self) {
            Self::Waiting => None,
            Self::Prefix { start, .. } => Some(start.finish(reason)),
        }
    }

    pub fn response_io(&mut self, data: &[u8]) -> Option<Completed> {
        const HTTP: &[u8] = b"HTTP/1.1 ";
        let Self::Prefix {
            start,
            offset,
            code,
        } = self
        else {
            return None;
        };
        for &byte in data {
            match *offset {
                0..=8 if byte == HTTP[*offset] => {}
                9..=11 if byte.is_ascii_digit() => {
                    *code = *code * 10 + u16::from(byte - b'0');
                }
                12 if byte == b' ' && (200..=599).contains(code) => {
                    let span = start.finish(Outcome::Response(*code));
                    *self = Self::Waiting;
                    return Some(span);
                }
                _ => {
                    *self = Self::Waiting;
                    return None;
                }
            }
            *offset += 1;
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_status_and_reuse() {
        let mut state = Phase::default();
        for code in 200..=599 {
            let line = format!("HTTP/1.1 {code} text\r\n");
            for split in 0..=line.len() {
                state.request_io();
                let (a, b) = line.as_bytes().split_at(split);
                let found = [state.response_io(a), state.response_io(b)];
                let outcomes: Vec<_> = found.into_iter().flatten().map(|s| s.outcome).collect();
                assert_eq!(outcomes, [Outcome::Response(code)]);
                assert!(state.response_io(b"HTTP/1.1 503 ").is_none());
            }
        }
    }

    #[test]
    fn ignores_invalid_or_unsupported_exchange_and_recovers() {
        let mut state = Phase::default();
        for bad in [
            "HTTP/1.1 103 ",
            "HTTP/1.1 600 ",
            "HTTP/1.1 40X ",
            "HTTP/1.0 200 ",
            "HTTP/1.1 2000 ",
        ] {
            state.request_io();
            assert!(state.response_io(bad.as_bytes()).is_none());
            assert!(state.response_io(b"HTTP/1.1 200 ").is_none());
        }
        state.request_io();
        assert_eq!(
            state.response_io(b"HTTP/1.1 204 ").unwrap().outcome,
            Outcome::Response(204)
        );
    }

    #[test]
    fn eof_only_finishes_an_active_exchange_once() {
        let mut state = Phase::default();
        assert!(state.interrupt(Outcome::Dropped).is_none());
        for prefix in [b"".as_slice(), b"HTTP/1.1 50"] {
            state.request_io();
            assert!(state.response_io(prefix).is_none());
            assert_eq!(
                state.interrupt(Outcome::UnexpectedEof).unwrap().outcome,
                Outcome::UnexpectedEof
            );
            assert!(state.interrupt(Outcome::Dropped).is_none());
        }
        state.request_io();
        assert!(state.response_io(b"HTTP/1.1 200 ").is_some());
        assert!(state.interrupt(Outcome::Dropped).is_none());
    }

    #[test]
    fn multiple_request_chunks_share_the_first_timestamp() {
        let mut state = Phase::default();
        state.request_io();
        std::thread::sleep(std::time::Duration::from_millis(5));
        state.request_io();
        let span = state.response_io(b"HTTP/1.1 418 ").unwrap();
        assert!(span.duration_ns >= 5_000_000);
    }
}
