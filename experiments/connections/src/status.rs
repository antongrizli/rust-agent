//! Only the two synthetic HTTP/1.1 response prefixes used in this experiment.
//! State holds a candidate and offset, never bytes from the connection.
#[derive(Clone, Copy, Default)]
pub enum Phase {
    #[default]
    Waiting,
    Prefix {
        offset: usize,
        ok: bool,
        unavailable: bool,
    },
    Done,
}

impl Phase {
    pub fn request_io(&mut self) {
        if matches!(self, Self::Waiting | Self::Done) {
            *self = Self::Prefix {
                offset: 0,
                ok: true,
                unavailable: true,
            };
        }
    }

    pub fn response_io(&mut self, data: &[u8]) -> Option<u16> {
        const OK: &[u8; 13] = b"HTTP/1.1 200 ";
        const UNAVAILABLE: &[u8; 13] = b"HTTP/1.1 503 ";
        let Self::Prefix {
            offset,
            ok,
            unavailable,
        } = self
        else {
            return None;
        };
        for &byte in data {
            *ok &= byte == OK[*offset];
            *unavailable &= byte == UNAVAILABLE[*offset];
            *offset += 1;
            if !*ok && !*unavailable {
                *self = Self::Done;
                break;
            }
            if *offset == OK.len() {
                let code = if *ok { 200 } else { 503 };
                *self = Self::Done;
                return Some(code);
            }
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
        for code in [200, 503, 200] {
            let line = format!("HTTP/1.1 {code} text\r\n");
            for split in 0..=line.len() {
                state.request_io();
                let (a, b) = line.as_bytes().split_at(split);
                let found = [state.response_io(a), state.response_io(b)];
                assert_eq!(found.into_iter().flatten().collect::<Vec<_>>(), [code]);
                assert_eq!(state.response_io(b"HTTP/1.1 503 "), None);
            }
        }
    }

    #[test]
    fn ignores_unrecognized_response_until_next_exchange() {
        let mut state = Phase::default();
        state.request_io();
        assert_eq!(state.response_io(b"HTTP/1.1 204 "), None);
        assert_eq!(state.response_io(b"HTTP/1.1 200 "), None);
    }
}
