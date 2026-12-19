//! Correlate a forwarded HTTP/1 chat when the async client lost its task binding.
//! Keep only a keyed fingerprint after parsing, never export message contents.
use serde_json::Value;
use std::{
    hash::{BuildHasher, RandomState},
    sync::OnceLock,
};

#[derive(Default)]
pub(super) struct Relay {
    partial: Option<Vec<u8>>,
    header: Option<usize>,
    key: Option<u64>,
    pub(super) matched: bool,
}

impl Relay {
    pub(super) fn new(data: &[u8]) -> Self {
        let mut relay = Self {
            header: Some(0),
            partial: Some(Vec::new()),
            ..Self::default()
        };
        relay.feed(data);
        relay
    }

    pub(super) fn pending(&self) -> bool {
        self.partial.is_some()
    }

    pub(super) fn feed(&mut self, mut data: &[u8]) {
        if let Some(mut prefix) = self.header {
            // Carry only delimiter progress across split headers.
            for (i, &byte) in data.iter().enumerate() {
                prefix = if b"\r\n\r\n"[prefix] == byte {
                    prefix + 1
                } else {
                    usize::from(byte == b'\r')
                };
                if prefix == 4 {
                    self.header = None;
                    data = &data[i + 1..];
                    break;
                }
            }
            if self.header.is_some() {
                self.header = Some(prefix);
                return;
            }
        }
        let Some(mut buf) = self.partial.take() else {
            return;
        };
        if buf.len() + data.len() > 16384 {
            return;
        }
        buf.extend_from_slice(data);
        match serde_json::from_slice::<Value>(&buf) {
            Ok(v) => self.key = fingerprint(&v),
            Err(e) if e.is_eof() => self.partial = Some(buf),
            _ => {}
        }
    }
}

fn fingerprint(body: &Value) -> Option<u64> {
    static KEY: OnceLock<RandomState> = OnceLock::new();
    let mut turns = Vec::new();
    for message in body["messages"].as_array()? {
        let role = message["role"].as_str()?;
        if !matches!(role, "user" | "tool") {
            continue;
        }
        let content = message["content"].as_str()?;
        if content.is_empty() {
            return None;
        }
        let id = if role == "tool" {
            message["tool_call_id"].as_str()?
        } else {
            ""
        };
        // Some gateways serialize a string tool result as JSON once more.
        let text = if role == "tool" {
            serde_json::from_str::<String>(content).unwrap_or_else(|_| content.to_owned())
        } else {
            content.to_owned()
        };
        turns.push((role, id, text));
    }
    if turns.is_empty() {
        return None;
    }
    Some(KEY.get_or_init(RandomState::new).hash_one(turns))
}

impl super::LiveDecoder {
    pub(super) fn bind_relay(&mut self, conn: &str) {
        let client_key = (false, conn.to_owned());
        let Some(client) = self.h1_by_conn.get(&client_key) else {
            return;
        };
        if client.parent_ctx.is_some()
            || client.ctx.is_some()
            || client.native_covered
            || self.cli_parent.is_some()
        {
            return;
        }
        let Some(key) = client.relay.key else { return };
        let mut candidates = self
            .h1_by_conn
            .values()
            .filter(|p| p.is_server && p.relay.key == Some(key) && p.ts <= client.ts);
        let Some(server) = candidates.next() else {
            return;
        };
        if candidates.next().is_some() || server.native_covered {
            return;
        }
        let Some((trace, span, _, flags)) = &server.assigned_server_ctx else {
            return;
        };
        let ctx = (trace.clone(), span.clone(), *flags);
        if let Some(client) = self.h1_by_conn.get_mut(&client_key) {
            client.parent_ctx = Some(ctx);
            client.relay.matched = true;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{decoders::http1::Line, stream::LiveDecoder};

    #[test]
    fn fragment_limit_and_tool_encoding() {
        let mut relay = Relay::new(b"POST /chat/completions HTTP/1.1\r\n\r");
        relay.feed(b"\n{\"messages\":[");
        assert!(relay.key.is_none());
        relay.feed(br#"{"role":"tool","tool_call_id":"a","content":"\"ok\""}]}"#);
        assert!(relay.partial.is_none());
        assert!(relay.key.is_some());
        for id in ["a", "b"] {
            let body =
                serde_json::json!({"messages":[{"role":"tool","tool_call_id":id,"content":"ok"}]});
            assert_eq!(relay.key == fingerprint(&body), id == "a");
        }
        let mut large = Relay::new(b"\r\n\r\n");
        large.feed(&[b' '; 16385]);
        assert!(!large.pending() && large.key.is_none());
        assert!(Relay::new(b"\r\n\r\ninvalid").key.is_none());
    }

    #[test]
    fn split_server_headers_respect_disabled_extraction() {
        for extract in [true, false] {
            let mut decoder = LiveDecoder::new_auto("relay".into(), "test".into(), false)
                .with_sensors(true, true, extract);
            for payload in [
                "POST /v1/chat/completions HTTP/1.1\r\ntracepa",
                "rent: 00-11111111111111111111111111111111-2222222222222222-01\r\n\r\n{}",
            ] {
                decoder.push_parsed_line(Line {
                    dir: 'R', ts: 1, conn: "fd:5".into(), wall_ns: 1,
                    payload: payload.as_bytes().to_vec(), parent_ctx: None,
                });
            }
            decoder.flush_pending_reads(&mut Vec::new());
            let pending = &decoder.h1_by_conn[&(true, "fd:5".into())];
            let ctx = pending.assigned_server_ctx.as_ref().unwrap();
            assert_eq!(ctx.2.as_deref(), extract.then_some("2222222222222222"));
        }
    }

    #[test]
    fn only_a_unique_forwarded_request_can_supply_missing_context() {
        for (second, wire) in [("other", false), ("same", false), ("other", true)] {
            let mut d = LiveDecoder::new_auto("relay".into(), "test".into(), false);
            for (ts, dir, conn, msg) in [
                (1, 'R', "fd:1", "same"),
                (2, 'R', "fd:2", second),
                (3, 'W', "fd:3", "same"),
            ] {
                let body = serde_json::json!({"messages":[{"role":"user","content":msg}]});
                let header = if wire && dir == 'W' {
                    "traceparent: 00-11111111111111111111111111111111-2222222222222222-01\r\n"
                } else {
                    ""
                };
                for data in [
                    "POST /v1/chat/completions HTTP/1.1\r\n".to_owned(),
                    format!("{header}\r\n{body}"),
                ] {
                    d.push_parsed_line(Line {
                        dir,
                        ts,
                        conn: conn.into(),
                        wall_ns: ts as u128,
                        payload: data.into_bytes(),
                        parent_ctx: None,
                    });
                }
            }
            let p = &d.h1_by_conn[&(false, "fd:3".into())];
            assert_eq!(p.relay.matched, second != "same" && !wire);
            if wire {
                assert!(p.ctx.is_some());
            }
            if p.relay.matched {
                let ctx = d.h1_by_conn[&(true, "fd:1".into())]
                    .assigned_server_ctx
                    .as_ref()
                    .unwrap();
                assert_eq!(p.parent_ctx.as_ref().unwrap().1, ctx.1);
            }
        }
    }
}
