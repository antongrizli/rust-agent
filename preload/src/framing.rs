//! HTTP/1.1 body boundaries. No payload bytes are retained.
#[derive(Default, Debug)]
pub enum Body {
    #[default]
    Done,
    Fixed(u64),
    Close,
    ChunkSize,
    Chunk(u64),
    Cr,
    Lf,
    Trailers(usize),
}
impl Body {
    pub fn from_headers(h: &[httparse::Header<'_>], request: bool) -> Result<Self, ()> {
        let mut length = None;
        let mut chunked = false;
        for field in h {
            if field.name.eq_ignore_ascii_case("content-length") {
                let text = std::str::from_utf8(field.value).map_err(|_| ())?.trim();
                if length.is_some() || !text.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(());
                }
                length = Some(text.parse::<u64>().map_err(|_| ())?);
            }
            if field.name.eq_ignore_ascii_case("transfer-encoding") {
                if chunked || !field.value.eq_ignore_ascii_case(b"chunked") {
                    return Err(());
                }
                chunked = true
            }
        }
        match (length, chunked) {
            (Some(_), true) => Err(()),
            (None, true) => Ok(Self::ChunkSize),
            (Some(0), false) => Ok(Self::Done),
            (Some(n), false) => Ok(Self::Fixed(n)),
            (None, false) if request => Ok(Self::Done),
            _ => Ok(Self::Close),
        }
    }
    pub fn done(&self) -> bool {
        matches!(self, Self::Done)
    }
    pub fn consume(
        &mut self,
        buf: &mut Vec<u8>,
        input: &mut &[u8],
        payload: &mut u64,
    ) -> Result<(), ()> {
        while !input.is_empty() && !self.done() {
            match self {
                Self::Fixed(n) | Self::Chunk(n) => {
                    let take = (*n).min(input.len() as u64);
                    *input = &input[take as usize..];
                    *payload += take;
                    *n -= take;
                    if *n == 0 {
                        *self = if matches!(self, Self::Fixed(_)) {
                            Self::Done
                        } else {
                            Self::Cr
                        }
                    }
                }
                Self::Close => {
                    *payload += input.len() as u64;
                    *input = &[];
                }
                Self::Cr | Self::Lf => {
                    let cr = matches!(self, Self::Cr);
                    if input[0] != if cr { b'\r' } else { b'\n' } {
                        return Err(());
                    }
                    *input = &input[1..];
                    *self = if cr { Self::Lf } else { Self::ChunkSize };
                }
                Self::ChunkSize | Self::Trailers(_) => {
                    buf.push(input[0]);
                    *input = &input[1..];
                    if buf.len() > 16384 {
                        return Err(());
                    }
                    if buf.last() != Some(&b'\n') {
                        continue;
                    }
                    let line = buf.strip_suffix(b"\r\n").ok_or(())?;
                    if let Self::Trailers(total) = self {
                        *total += buf.len();
                        if *total > 16384 {
                            return Err(());
                        }
                        if line.is_empty() {
                            *self = Self::Done
                        } else if !line.contains(&b':') {
                            return Err(());
                        }
                    } else {
                        let hex = line.split(|b| *b == b';').next().ok_or(())?;
                        if !hex.iter().all(u8::is_ascii_hexdigit) {
                            return Err(());
                        }
                        let n = u64::from_str_radix(std::str::from_utf8(hex).map_err(|_| ())?, 16)
                            .map_err(|_| ())?;
                        *self = if n == 0 {
                            Self::Trailers(0)
                        } else {
                            Self::Chunk(n)
                        }
                    }
                    buf.fill(0);
                    buf.clear();
                }
                Self::Done => break,
            }
        }
        Ok(())
    }
}
