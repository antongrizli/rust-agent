//! Passive classification of the first TLS flight. No application data,
//! session IDs, random values, certificate material or names are exported.
use crate::metrics::Tls;
use std::time::Instant;

#[derive(Default)]
pub enum Protocol {
    #[default]
    Unknown,
    Http,
    Tls(Box<Probe>),
    Ignore,
}

#[derive(Default)]
struct Prefix {
    bytes: [u8; 9],
    used: usize,
}
impl Prefix {
    fn feed(&mut self, data: &mut &[u8]) -> bool {
        let n = data.len().min(9 - self.used);
        self.bytes[self.used..self.used + n].copy_from_slice(&data[..n]);
        *data = &data[n..];
        self.used += n;
        self.used == 9
    }
    fn hello_len(&self, kind: u8) -> Option<usize> {
        let [22, 3, 1..=3, a, b, k, 0, c, d] = self.bytes else {
            return None;
        };
        let record = u16::from_be_bytes([a, b]) as usize;
        let msg = u16::from_be_bytes([c, d]) as usize;
        (k == kind && (4..=16384).contains(&record) && msg >= 38 && msg + 4 <= record)
            .then_some(msg)
    }
}

pub struct Probe {
    start: Instant,
    client: Prefix,
    server: Prefix,
    identified: bool,
    retry: bool,
    skipped_ccs: bool,
    hello: Vec<u8>,
}
impl Probe {
    pub fn new() -> Self {
        Self {
            start: Instant::now(),
            client: Prefix::default(),
            server: Prefix::default(),
            identified: false,
            retry: false,
            skipped_ccs: false,
            hello: Vec::new(),
        }
    }
    // Return true as soon as the socket can be ignored. Only inspect the
    // opening handshake. A split handshake across TLS records is unsupported.
    pub fn feed(&mut self, request: bool, mut data: &[u8], stats: &Tls) -> bool {
        if request {
            if !self.identified && self.client.feed(&mut data) {
                if self.client.hello_len(1).is_none() {
                    return true;
                }
                self.identified = true;
                stats.client_hello();
            }
            return false;
        }
        if !self.identified {
            return true;
        }
        let mut ready = self.server.feed(&mut data);
        // After HelloRetryRequest the server may insert a compatibility CCS.
        if self.retry
            && !self.skipped_ccs
            && self.server.used >= 6
            && self.server.bytes[..6] == [20, 3, 3, 0, 1, 1]
        {
            self.skipped_ccs = true;
            self.server.bytes.copy_within(6..self.server.used, 0);
            self.server.used -= 6;
            ready = self.server.feed(&mut data);
        }
        if self.server.used >= 7
            && self.server.bytes[..2] == [21, 3]
            && self.server.bytes[3..5] == [0, 2]
        {
            stats.alert();
            return true;
        }
        if !ready {
            return false;
        }
        let Some(n) = self.server.hello_len(2) else {
            return true;
        };
        if n > 4096 {
            return true;
        }
        let take = (n - self.hello.len()).min(data.len());
        self.hello.extend_from_slice(&data[..take]);
        if self.hello.len() != n {
            return false;
        }
        if !self.retry && self.hello.get(2..34) == Some(&RETRY[..]) {
            self.retry = true;
            self.server = Prefix::default();
            self.hello.clear();
            return self.feed(false, &data[take..], stats);
        }
        if let Some((version, alpn)) = selection(&self.hello) {
            stats.server_hello(version, alpn, self.start.elapsed())
        }
        true
    }
}

// ServerHello. TLS 1.3 uses the legacy 0x0303 field and extension 43.
// A TLS 1.3 HelloRetryRequest has the same message type but a fixed random.
const RETRY: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];
fn selection(hello: &[u8]) -> Option<(u16, Option<&[u8]>)> {
    if hello.get(2..34)? == RETRY {
        return None;
    }
    if hello.get(..2)? != [3, 3] {
        return None;
    }
    let id = *hello.get(34)? as usize;
    if id > 32 {
        return None;
    }
    let mut rest = hello.get(38 + id..)?;
    if rest.is_empty() {
        return Some((12, None));
    }
    let len = u16::from_be_bytes(rest.get(..2)?.try_into().ok()?) as usize;
    rest = &rest[2..];
    if len != rest.len() {
        return None;
    }
    let mut selected = 12;
    let mut alpn = None;
    while !rest.is_empty() {
        let [a, b, c, d] = <[u8; 4]>::try_from(rest.get(..4)?).ok()?;
        let n = u16::from_be_bytes([c, d]) as usize;
        let value = rest.get(4..4 + n)?;
        if [a, b] == [0, 43] {
            if value != [3, 4] || selected == 13 {
                return None;
            }
            selected = 13;
        } else if [a, b] == [0, 16] {
            // RFC 7301: exactly one non-empty protocol in the server list.
            let [hi, lo, size, protocol @ ..] = value else {
                return None;
            };
            if alpn.is_some()
                || protocol.is_empty()
                || protocol.len() != *size as usize
                || u16::from_be_bytes([*hi, *lo]) as usize != protocol.len() + 1
            {
                return None;
            }
            alpn = Some(protocol);
        }
        rest = &rest[4 + n..];
    }
    // TLS 1.3 carries ALPN in EncryptedExtensions.
    Some((selected, if selected == 12 { alpn } else { None }))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn version_checks_extension_lengths() {
        let mut h = vec![0; 38];
        h[..2].copy_from_slice(&[3, 3]);
        assert_eq!(selection(&h), Some((12, None)));
        h.extend_from_slice(&[0, 6, 0, 43, 0, 2, 3, 4]);
        assert_eq!(selection(&h), Some((13, None)));
        for n in 0..h.len() {
            if n != 38 {
                assert_eq!(selection(&h[..n]), None)
            }
        }
    }
    #[test]
    fn selected_alpn_is_bounded_and_version_specific() {
        let mut h = vec![0; 38];
        h[..2].copy_from_slice(&[3, 3]);
        h.extend_from_slice(&[0, 9, 0, 16, 0, 5, 0, 3, 2, b'h', b'2']);
        assert_eq!(selection(&h), Some((12, Some(&b"h2"[..]))));
        h[46] = 3;
        assert!(selection(&h).is_none());
        h[46] = 2;
        h[39] = 15;
        h.extend_from_slice(&[0, 43, 0, 2, 3, 4]);
        assert_eq!(selection(&h), Some((13, None)));
    }
    #[test]
    fn retry_is_not_a_server_hello() {
        let mut h = [0; 38];
        h[..2].copy_from_slice(&[3, 3]);
        h[2..34].copy_from_slice(&RETRY);
        assert_eq!(selection(&h), None);
    }
    #[test]
    fn retry_then_ccs_then_final_hello() {
        let mut flight = vec![22, 3, 3, 0, 42, 2, 0, 0, 38, 3, 3];
        flight.extend(RETRY);
        flight.extend([0; 4]);
        flight.extend([20, 3, 3, 0, 1, 1]);
        flight.extend([22, 3, 3, 0, 50, 2, 0, 0, 46, 3, 3]);
        flight.extend([0; 36]);
        flight.extend([0, 6, 0, 43, 0, 2, 3, 4]);
        for split in 1..flight.len() {
            let stats = Tls::default();
            let mut probe = Probe::new();
            assert!(!probe.feed(true, &[22, 3, 1, 0, 42, 1, 0, 0, 38], &stats));
            assert!(!probe.feed(false, &flight[..split], &stats));
            assert_eq!(stats.value()["tls13"], 0);
            assert!(probe.feed(false, &flight[split..], &stats));
            assert_eq!(stats.value()["tls13"], 1);
        }
    }
    #[test]
    fn split_flight() {
        let stats = Tls::default();
        let mut p = Probe::new();
        for b in [22, 3, 1, 0, 42, 1, 0, 0, 38] {
            assert!(!p.feed(true, &[b], &stats))
        }
        let mut msg = vec![22, 3, 3, 0, 42, 2, 0, 0, 38, 3, 3];
        msg.resize(47, 0);
        for (i, b) in msg.iter().enumerate() {
            assert_eq!(p.feed(false, &[*b], &stats), i == 46)
        }
        assert_eq!(stats.value()["tls12"], 1);
    }
}
