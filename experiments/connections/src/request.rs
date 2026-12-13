//! Recognize only the synthetic routes used by the local fixture.
const METHODS: &[&str] = &["GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH"];
const ROUTES: &[&str] = &["/orders/", "/stock/", "/price/"];
pub const LIMIT: usize = 40;

#[derive(Default)]
pub struct Request {
    incoming: crate::traceparent::Incoming,
    method: Option<&'static str>,
    token: [u8; 28],
    len: usize,
    done: bool,
}

impl Request {
    pub fn feed_incoming(&mut self, data: &[u8]) {
        self.feed(data);
        if !self.done || self.path().is_some() {
            self.incoming.feed(data);
        }
    }

    pub fn parent(&self) -> Option<crate::traceparent::Parent> {
        self.path().and_then(|_| self.incoming.parent())
    }

    pub fn feed(&mut self, data: &[u8]) {
        if self.done {
            return;
        }
        for &byte in data {
            if self.method.is_none() && byte == b' ' {
                self.method = METHODS
                    .iter()
                    .copied()
                    .find(|m| m.as_bytes() == &self.token[..self.len]);
                self.len = 0;
                if self.method.is_none() {
                    self.done = true;
                    break;
                }
            } else if byte == b' ' || byte == b'?' {
                self.done = true;
                break;
            } else if self.len == self.token.len()
                || !matches!(byte, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'/')
            {
                self.len = 0;
                self.done = true;
                break;
            } else {
                self.token[self.len] = byte;
                self.len += 1;
            }
        }
    }

    pub fn method(&self) -> Option<&'static str> {
        self.method
    }

    pub fn path(&self) -> Option<&str> {
        if !self.done || self.method.is_none() {
            return None;
        }
        let path = std::str::from_utf8(&self.token[..self.len]).ok()?;
        if path == "/missing"
            || ROUTES.iter().any(|route| {
                path.strip_prefix(route).is_some_and(|id| {
                    !id.is_empty()
                        && id.bytes().all(|b| b.is_ascii_digit())
                        && id.parse::<u64>().is_ok()
                })
            })
        {
            Some(path)
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognize_fragmented_target_and_ignore_query_and_body() {
        let data = b"POST /orders/123?test=PRIVATE HTTP/1.1\r\n\r\nGET /stock/42 ";
        for split in 0..=data.len() {
            let mut request = Request::default();
            request.feed(&data[..split]);
            request.feed(&data[split..]);
            assert_eq!(request.method(), Some("POST"));
            assert_eq!(request.path(), Some("/orders/123"));
        }
    }

    #[test]
    fn omit_unrecognized_or_incomplete_paths() {
        for line in [
            "GET /orders/0",
            "GET /orders/abc ",
            "GET /other/1 ",
            "GET /orders/18446744073709551616 ",
            "GET /orders/12/ ",
            "GET /stock/ ",
        ] {
            let mut request = Request::default();
            request.feed(line.as_bytes());
            assert_eq!(request.path(), None, "{line}");
        }
    }
}
