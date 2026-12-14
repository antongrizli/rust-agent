use std::collections::HashSet;

use http::HeaderMap;
use http::header::{HeaderName, HeaderValue};
use rand::RngCore;

const TRACEPARENT: &str = "traceparent";
const TRACESTATE: &str = "tracestate";
const MAX_STATE_MEMBERS: usize = 32;
const MAX_STATE_BYTES: usize = 512;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Context {
    pub trace_id: [u8; 16],
    pub span_id: [u8; 8],
    pub flags: u8,
    pub tracestate: Option<String>,
}

impl Context {
    pub fn child(parent: Option<&Context>) -> Context {
        let mut rng = rand::rng();
        let span_id = random_nonzero::<8>(&mut rng);
        match parent {
            Some(p) => Context {
                trace_id: p.trace_id,
                span_id,
                flags: p.flags & 0x01,
                tracestate: p.tracestate.clone(),
            },
            None => Context {
                trace_id: random_nonzero::<16>(&mut rng),
                span_id,
                flags: 0x01,
                tracestate: None,
            },
        }
    }

    pub fn trace_id_hex(&self) -> String {
        encode_hex(&self.trace_id)
    }

    pub fn span_id_hex(&self) -> String {
        encode_hex(&self.span_id)
    }
}

pub fn extract(headers: &HeaderMap) -> Option<Context> {
    let mut values = headers.get_all(TRACEPARENT).iter();
    let raw = values.next()?;
    if values.next().is_some() {
        return None;
    }

    let bytes = raw.as_bytes();
    if bytes.len() < 55 {
        return None;
    }
    if bytes[2] != b'-' || bytes[35] != b'-' || bytes[52] != b'-' {
        return None;
    }

    let version = parse_hex_byte(bytes[0], bytes[1])?;
    if version == 0xff {
        return None;
    }
    if version == 0x00 {
        if bytes.len() != 55 {
            return None;
        }
    } else if bytes.len() > 55 && bytes[55] != b'-' {
        return None;
    }

    let mut trace_id = [0u8; 16];
    parse_hex_bytes(&bytes[3..35], &mut trace_id)?;
    if trace_id.iter().all(|&b| b == 0) {
        return None;
    }

    let mut span_id = [0u8; 8];
    parse_hex_bytes(&bytes[36..52], &mut span_id)?;
    if span_id.iter().all(|&b| b == 0) {
        return None;
    }

    let flags = parse_hex_byte(bytes[53], bytes[54])?;
    let tracestate = extract_tracestate(headers);

    Some(Context {
        trace_id,
        span_id,
        flags,
        tracestate,
    })
}

pub fn inject(ctx: &Context, headers: &mut HeaderMap) {
    headers.remove(TRACEPARENT);
    headers.remove(TRACESTATE);

    let tp = format!(
        "00-{}-{}-{:02x}",
        encode_hex(&ctx.trace_id),
        encode_hex(&ctx.span_id),
        ctx.flags & 0x01
    );
    if let Ok(val) = HeaderValue::from_str(&tp) {
        headers.insert(HeaderName::from_static(TRACEPARENT), val);
    }

    if let Some(state) = &ctx.tracestate
        && let Ok(val) = HeaderValue::from_str(state)
    {
        headers.insert(HeaderName::from_static(TRACESTATE), val);
    }
}

fn extract_tracestate(headers: &HeaderMap) -> Option<String> {
    let mut members: Vec<String> = Vec::new();
    let mut keys: HashSet<&[u8]> = HashSet::new();
    let mut total_bytes: usize = 0;

    for header in headers.get_all(TRACESTATE) {
        for part in header.as_bytes().split(|&b| b == b',') {
            let trimmed = trim_ows(part);
            if trimmed.is_empty() {
                continue;
            }
            if members.len() >= MAX_STATE_MEMBERS {
                return None;
            }
            let eq = trimmed.iter().position(|&b| b == b'=')?;
            let key = &trimmed[..eq];
            let val = &trimmed[eq + 1..];
            if !is_valid_key(key) || !is_valid_value(val) {
                return None;
            }
            if !keys.insert(key) {
                return None;
            }
            let added = trimmed.len() + usize::from(!members.is_empty());
            total_bytes = total_bytes.checked_add(added)?;
            if total_bytes > MAX_STATE_BYTES {
                return None;
            }
            let s = std::str::from_utf8(trimmed).ok()?;
            members.push(s.to_owned());
        }
    }

    if members.is_empty() {
        None
    } else {
        Some(members.join(","))
    }
}

fn trim_ows(mut bytes: &[u8]) -> &[u8] {
    while let Some(&first) = bytes.first() {
        if first == b' ' || first == b'\t' {
            bytes = &bytes[1..];
        } else {
            break;
        }
    }
    while let Some(&last) = bytes.last() {
        if last == b' ' || last == b'\t' {
            bytes = &bytes[..bytes.len() - 1];
        } else {
            break;
        }
    }
    bytes
}

fn is_valid_key(key: &[u8]) -> bool {
    if key.is_empty() || key.len() > 256 {
        return false;
    }
    if let Some(at) = key.iter().position(|&b| b == b'@') {
        let tenant = &key[..at];
        let system = &key[at + 1..];
        if tenant.is_empty() || tenant.len() > 241 || system.is_empty() || system.len() > 14 {
            return false;
        }
        if !matches!(tenant[0], b'a'..=b'z' | b'0'..=b'9') {
            return false;
        }
        if !system[0].is_ascii_lowercase() {
            return false;
        }
        tenant[1..].iter().all(|&b| is_key_char(b)) && system[1..].iter().all(|&b| is_key_char(b))
    } else {
        if !key[0].is_ascii_lowercase() {
            return false;
        }
        key[1..].iter().all(|&b| is_key_char(b))
    }
}

fn is_key_char(b: u8) -> bool {
    matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-' | b'*' | b'/')
}

fn is_valid_value(val: &[u8]) -> bool {
    if val.is_empty() || val.len() > 256 {
        return false;
    }
    let last = *val.last().unwrap();
    if !(0x21..=0x7e).contains(&last) || last == b',' || last == b'=' {
        return false;
    }
    val[..val.len() - 1]
        .iter()
        .all(|&b| (0x20..=0x7e).contains(&b) && b != b',' && b != b'=')
}

fn parse_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    }
}

fn parse_hex_byte(hi: u8, lo: u8) -> Option<u8> {
    Some((parse_hex_nibble(hi)? << 4) | parse_hex_nibble(lo)?)
}

fn parse_hex_bytes(src: &[u8], dst: &mut [u8]) -> Option<()> {
    if src.len() != dst.len() * 2 {
        return None;
    }
    for (i, slot) in dst.iter_mut().enumerate() {
        *slot = parse_hex_byte(src[2 * i], src[2 * i + 1])?;
    }
    Some(())
}

pub(crate) fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn random_nonzero<const N: usize>(rng: &mut impl RngCore) -> [u8; N] {
    let mut buf = [0u8; N];
    loop {
        rng.fill_bytes(&mut buf);
        if buf.iter().any(|&b| b != 0) {
            return buf;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_P: &str = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";

    #[test]
    fn round_trip() {
        let mut incoming = HeaderMap::new();
        incoming.insert(TRACEPARENT, HeaderValue::from_static(SAMPLE_P));
        incoming.insert(
            TRACESTATE,
            HeaderValue::from_static("rojo=00f067aa0ba902b7,congo=t61rcWkgMzE"),
        );

        let remote = extract(&incoming).expect("valid traceparent");
        assert_eq!(remote.trace_id_hex(), "4bf92f3577b34da6a3ce929d0e0e4736");
        assert_eq!(remote.span_id_hex(), "00f067aa0ba902b7");
        assert_eq!(remote.flags, 1);
        assert_eq!(
            remote.tracestate.as_deref(),
            Some("rojo=00f067aa0ba902b7,congo=t61rcWkgMzE")
        );

        let server = Context::child(Some(&remote));
        assert_eq!(server.trace_id, remote.trace_id);
        assert_ne!(server.span_id, remote.span_id);
        assert_eq!(server.flags, 1);
        assert_eq!(server.tracestate, remote.tracestate);

        let mut out = HeaderMap::new();
        out.append(TRACEPARENT, HeaderValue::from_static(SAMPLE_P));
        out.append(TRACEPARENT, HeaderValue::from_static(SAMPLE_P));
        out.insert(TRACESTATE, HeaderValue::from_static("stale=1"));
        inject(&server, &mut out);

        assert_eq!(out.get_all(TRACEPARENT).iter().count(), 1);
        assert_eq!(extract(&out).unwrap(), server);

        let root = Context::child(None);
        assert_eq!(root.flags, 1);
        assert!(root.tracestate.is_none());
        inject(&root, &mut out);
        assert!(out.get(TRACESTATE).is_none());
        assert_eq!(extract(&out).unwrap(), root);
    }

    #[test]
    fn invalid_parent() {
        let cases = [
            "00-00000000000000000000000000000000-00f067aa0ba902b7-01", // zero trace
            "00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01", // zero span
            "00-4BF92F3577B34DA6A3CE929D0E0E4736-00f067aa0ba902b7-01", // uppercase
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-extra", // v00 too long
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-0",  // too short
            "ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01", // forbidden version ff
            "00_4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01", // bad separator
        ];
        for raw in cases {
            let mut headers = HeaderMap::new();
            headers.insert(TRACEPARENT, HeaderValue::from_str(raw).unwrap());
            assert!(extract(&headers).is_none(), "should reject {raw}");
        }

        // Non-UTF8 bytes must not panic.
        let mut non_utf8 = HeaderMap::new();
        non_utf8.insert(TRACEPARENT, HeaderValue::from_bytes(&[0xff; 55]).unwrap());
        assert!(extract(&non_utf8).is_none());

        // Duplicate traceparent is rejected.
        let mut duplicate = HeaderMap::new();
        duplicate.append(TRACEPARENT, HeaderValue::from_static(SAMPLE_P));
        duplicate.append(TRACEPARENT, HeaderValue::from_static(SAMPLE_P));
        assert!(extract(&duplicate).is_none());
    }

    #[test]
    fn state_limits() {
        // Multiple lines combined with order preserved.
        let mut multi = HeaderMap::new();
        multi.insert(TRACEPARENT, HeaderValue::from_static(SAMPLE_P));
        multi.append(TRACESTATE, HeaderValue::from_static("a=1, b=2"));
        multi.append(TRACESTATE, HeaderValue::from_static("tenant@sys=3"));
        assert_eq!(
            extract(&multi).unwrap().tracestate.as_deref(),
            Some("a=1,b=2,tenant@sys=3")
        );

        // 32 members ok, 33 rejected (parent still preserved).
        let ok_32 = (0..32)
            .map(|i| format!("k{i}=v"))
            .collect::<Vec<_>>()
            .join(",");
        let mut h32 = HeaderMap::new();
        h32.insert(TRACEPARENT, HeaderValue::from_static(SAMPLE_P));
        h32.insert(TRACESTATE, HeaderValue::from_str(&ok_32).unwrap());
        assert_eq!(
            extract(&h32).unwrap().tracestate.as_deref(),
            Some(ok_32.as_str())
        );

        let bad_33 = (0..33)
            .map(|i| format!("k{i}=v"))
            .collect::<Vec<_>>()
            .join(",");
        let mut h33 = HeaderMap::new();
        h33.insert(TRACEPARENT, HeaderValue::from_static(SAMPLE_P));
        h33.insert(TRACESTATE, HeaderValue::from_str(&bad_33).unwrap());
        assert!(extract(&h33).unwrap().tracestate.is_none());

        // 512 bytes ok, 513 bytes rejected.
        // "k=" (2) + 255 + "," (1) + "m=" (2) + 252 = 512
        let ok_512 = format!("k={},m={}", "a".repeat(255), "b".repeat(252));
        assert_eq!(ok_512.len(), 512);
        let mut h512 = HeaderMap::new();
        h512.insert(TRACEPARENT, HeaderValue::from_static(SAMPLE_P));
        h512.insert(TRACESTATE, HeaderValue::from_str(&ok_512).unwrap());
        assert_eq!(
            extract(&h512).unwrap().tracestate.as_deref(),
            Some(ok_512.as_str())
        );

        let bad_513 = format!("k={},m={}", "a".repeat(255), "b".repeat(253));
        assert_eq!(bad_513.len(), 513);
        let mut h513 = HeaderMap::new();
        h513.insert(TRACEPARENT, HeaderValue::from_static(SAMPLE_P));
        h513.insert(TRACESTATE, HeaderValue::from_str(&bad_513).unwrap());
        assert!(extract(&h513).unwrap().tracestate.is_none());

        // Duplicate key or invalid syntax drops tracestate while keeping valid traceparent.
        let mut bad_state = HeaderMap::new();
        bad_state.insert(TRACEPARENT, HeaderValue::from_static(SAMPLE_P));
        bad_state.insert(TRACESTATE, HeaderValue::from_static("a=1,a=2"));
        assert!(extract(&bad_state).unwrap().tracestate.is_none());

        let mut bad_key = HeaderMap::new();
        bad_key.insert(TRACEPARENT, HeaderValue::from_static(SAMPLE_P));
        bad_key.insert(TRACESTATE, HeaderValue::from_static("BadKey=1"));
        assert!(extract(&bad_key).unwrap().tracestate.is_none());
    }

    #[test]
    fn future_version() {
        let mut headers = HeaderMap::new();
        headers.insert(
            TRACEPARENT,
            HeaderValue::from_static(
                "01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-03-extra-data",
            ),
        );
        let remote = extract(&headers).expect("future version 01 with dash");
        assert_eq!(remote.trace_id_hex(), "4bf92f3577b34da6a3ce929d0e0e4736");
        assert_eq!(remote.span_id_hex(), "00f067aa0ba902b7");

        let child = Context::child(Some(&remote));
        assert_eq!(child.flags, 1);

        let mut out = HeaderMap::new();
        inject(&child, &mut out);
        let injected = out.get(TRACEPARENT).unwrap().to_str().unwrap();
        assert!(injected.starts_with("00-4bf92f3577b34da6a3ce929d0e0e4736-"));
        assert!(injected.ends_with("-01"));

        // Future version with non-dash at byte 55 must be rejected.
        let mut bad = HeaderMap::new();
        bad.insert(
            TRACEPARENT,
            HeaderValue::from_static(
                "01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01extra",
            ),
        );
        assert!(extract(&bad).is_none());
    }

    #[test]
    fn sampled_zero() {
        let mut headers = HeaderMap::new();
        headers.insert(
            TRACEPARENT,
            HeaderValue::from_static("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-00"),
        );
        let remote = extract(&headers).unwrap();
        assert_eq!(remote.flags, 0);

        let child = Context::child(Some(&remote));
        assert_eq!(child.flags, 0);

        let mut out = HeaderMap::new();
        inject(&child, &mut out);
        let injected = out.get(TRACEPARENT).unwrap().to_str().unwrap();
        assert!(injected.ends_with("-00"));
        assert_eq!(extract(&out).unwrap(), child);
    }
}
