//! W3C version 00 for the HTTP/1.1 fixture. Only numeric context survives parsing.
pub const BUDGET: usize = 4096;
const NAME: &[u8] = b"traceparent:";

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Parent {
    pub trace: u128,
    pub span: u64,
    pub flags: u8,
}

#[derive(Default)]
enum Line {
    #[default]
    Skip,
    Name(usize),
    Value(usize),
    Complete,
    Invalid,
}

#[derive(Default)]
pub struct Incoming {
    line: Line,
    consumed: usize,
    cr: bool,
    parent: Option<Parent>,
}

impl Incoming {
    pub fn parent(&self) -> Option<Parent> {
        if matches!(self.line, Line::Complete) {
            self.parent
        } else {
            None
        }
    }

    pub fn feed(&mut self, data: &[u8]) {
        for &byte in data {
            if self.consumed == BUDGET || matches!(self.line, Line::Complete | Line::Invalid) {
                break;
            }
            self.consumed += 1;
            if self.cr {
                self.cr = false;
                self.line = match (&self.line, byte) {
                    (Line::Name(0), b'\n') => Line::Complete,
                    (Line::Value(55) | Line::Skip, b'\n') => Line::Name(0),
                    _ => Line::Invalid,
                };
            } else if byte == b'\r' {
                self.cr = true;
            } else if byte == b'\n' {
                self.line = Line::Invalid;
            } else {
                self.consume(byte);
            }
        }
    }

    fn consume(&mut self, byte: u8) {
        match &mut self.line {
            Line::Name(0) if matches!(byte, b' ' | b'\t') => self.line = Line::Invalid,
            Line::Name(index) => {
                if byte.to_ascii_lowercase() != NAME[*index] {
                    self.line = Line::Skip;
                } else if *index + 1 == NAME.len() {
                    if self.parent.is_some() {
                        self.line = Line::Invalid;
                    } else {
                        self.parent = Some(Parent::default());
                        self.line = Line::Value(0);
                    }
                } else {
                    *index += 1;
                }
            }
            Line::Value(0 | 55) if matches!(byte, b' ' | b'\t') => {}
            Line::Value(index) => {
                if let Some(parent) = self.parent.as_mut()
                    && parent.push(*index, byte)
                {
                    *index += 1;
                } else {
                    self.line = Line::Invalid;
                }
            }
            _ => {}
        }
    }
}

impl Parent {
    pub fn parse_v00(value: &[u8]) -> Option<Self> {
        let mut parent = Self::default();
        (value.len() == 55 && value.iter().enumerate().all(|(i, b)| parent.push(i, *b)))
            .then_some(parent)
    }

    fn push(&mut self, index: usize, byte: u8) -> bool {
        match index {
            0 | 1 => return byte == b'0',
            2 => return byte == b'-',
            35 => return byte == b'-' && self.trace != 0,
            52 => return byte == b'-' && self.span != 0,
            _ => {}
        }
        let digit = match byte {
            b'0'..=b'9' => byte - b'0',
            b'a'..=b'f' => byte - b'a' + 10,
            _ => return false,
        };
        match index {
            3..=34 => self.trace = self.trace << 4 | u128::from(digit),
            36..=51 => self.span = self.span << 4 | u64::from(digit),
            53..=54 => self.flags = self.flags << 4 | digit,
            _ => return false,
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const VALUE: &str = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";

    #[test]
    fn fragmented_field_and_duplicate_in_body() {
        let wire = format!(
            "GET /orders/1 HTTP/1.1\r\nHost: localhost\r\nTrAcEpArEnT:\t{VALUE} \r\n\r\ntraceparent: {VALUE}\r\n"
        );
        for cut in 0..=wire.len() {
            let mut input = Incoming::default();
            let (left, right) = wire.as_bytes().split_at(cut);
            input.feed(left);
            input.feed(right);
            assert_eq!(
                input.parent(),
                Some(Parent {
                    trace: 0x4bf92f3577b34da6a3ce929d0e0e4736,
                    span: 0x00f067aa0ba902b7,
                    flags: 1
                })
            );
        }
    }

    #[test]
    fn reject_invalid_duplicate_truncated_and_oversize() {
        for value in [
            VALUE.replace(&VALUE[3..35], &"0".repeat(32)),
            VALUE.replace(&VALUE[36..52], &"0".repeat(16)),
            VALUE.to_uppercase(),
            VALUE.replacen("00-", "ff-", 1),
            VALUE.replace("-01", "-0z"),
            format!("{VALUE}0"),
            format!("{VALUE}\r\nTraceparent: {VALUE}"),
            format!("{VALUE}\r\nX-Test: {}", "x".repeat(BUDGET)),
        ] {
            let mut input = Incoming::default();
            input.feed(format!("GET / HTTP/1.1\r\ntraceparent: {value}\r\n\r\n").as_bytes());
            assert_eq!(input.parent(), None);
        }
        let mut input = Incoming::default();
        input.feed(format!("GET / HTTP/1.1\r\ntraceparent: {VALUE}\r\n").as_bytes());
        assert_eq!(input.parent(), None);
    }
}
