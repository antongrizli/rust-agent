//! Join process observations to Responses tool calls without retaining argv.
use serde_json::{Value, json};
use span_export::SpanRecord;
use std::{
    hash::{BuildHasher, RandomState},
    sync::OnceLock,
};

const MAX: usize = 256;

// Check a structured tool result, never prompt text or CLI diagnostics.
pub(super) fn missing_host(msg: &[u8]) -> bool {
    const PREFIX: &str = "failed to spawn code-mode host ";
    if !msg.windows(PREFIX.len()).any(|w| w == PREFIX.as_bytes()) {
        return false;
    }
    let Ok(v) = serde_json::from_slice::<Value>(msg) else {
        return false;
    };
    v["type"] == "response.create"
        && v["input"].as_array().is_some_and(|items| {
            items.iter().any(|i| {
                i["type"] == "custom_tool_call_output"
                    && i["output"].as_str().is_some_and(|s| {
                        s.starts_with(PREFIX) && s.ends_with(": host executable was not found")
                    })
            })
        })
}

fn digest(s: &str) -> u64 {
    static KEY: OnceLock<RandomState> = OnceLock::new();
    KEY.get_or_init(RandomState::new).hash_one(s)
}

// Never evaluate JavaScript. Only accept literal arguments to exec_command.
pub(super) fn requested(item: &Value) -> Option<u64> {
    let args: Value = match item["name"].as_str()? {
        "shell" => {
            let args: Value = serde_json::from_str(item["arguments"].as_str()?).ok()?;
            return Some(digest(args["command"].as_str()?));
        }
        "exec_command" => serde_json::from_str(item["arguments"].as_str()?).ok()?,
        "exec" => {
            let src = item["input"].as_str()?.trim();
            let src = src.strip_prefix("text(").unwrap_or(src).trim_start();
            let src = src.strip_prefix("await ").unwrap_or(src).trim_start();
            let src = src.strip_prefix("tools.exec_command(")?.trim_start();
            // A plain JS property name is common in Code Mode.
            let normalized;
            let src = if let Some(value) = src
                .strip_prefix('{')
                .and_then(|s| s.trim_start().strip_prefix("cmd"))
                .and_then(|s| s.trim_start().strip_prefix(':'))
            {
                normalized = format!(r#"{{"cmd":{value}"#);
                &normalized[..]
            } else {
                src
            };
            let mut parser = serde_json::Deserializer::from_str(src).into_iter::<Value>();
            let args = parser.next()?.ok()?;
            if !matches!(
                src[parser.byte_offset()..].trim().trim_end_matches(';'),
                ")" | "))"
            ) {
                return None;
            }
            args
        }
        _ => return None,
    };
    Some(digest(args["cmd"].as_str()?))
}
#[derive(Default)]
pub(super) struct Calls {
    items: Vec<(u64, SpanRecord)>,
    overflow: bool,
}
impl Calls {
    pub fn record(&mut self, key: u64, span: &SpanRecord) {
        if self.items.len() < MAX {
            self.items.push((key, span.clone()))
        } else {
            self.overflow = true
        }
    }
}
struct Run {
    key: u64,
    start: u64,
    end: Option<u64>,
    status: Option<i32>,
    pid: u32,
}

#[derive(Default)]
pub struct Commands {
    runs: Vec<Run>,
    limited: bool,
}
impl Commands {
    pub fn mark_partial(&mut self) {
        self.limited = true;
    }

    pub fn annotate(&self, root: &mut SpanRecord) {
        if self.limited {
            root.attributes
                .insert("agent.command.capture_partial".into(), json!(true));
        }
    }

    pub fn started(&mut self, pid: u32, start: u64, command: &str) -> bool {
        if self.runs.len() >= MAX {
            self.limited = true;
            return false;
        }
        self.runs.push(Run {
            pid,
            key: digest(command),
            start,
            end: None,
            status: None,
        });
        true
    }

    /// The raw Linux wait status distinguishes signals from exit codes.
    pub fn exited(&mut self, pid: u32, end: u64, status: Option<i32>) {
        if let Some(run) = self
            .runs
            .iter_mut()
            .rev()
            .find(|r| r.pid == pid && r.end.is_none())
        {
            run.end = Some(end);
            run.status = status;
            self.limited |= status.is_none();
        }
    }
    pub(super) fn finish(
        self,
        calls: Calls,
        root: &SpanRecord,
        end: u64,
        crash: bool,
        out: &mut Vec<SpanRecord>,
        id: &mut impl FnMut() -> String,
    ) {
        for run in self.runs {
            let mut matches = calls
                .items
                .iter()
                .filter(|(k, s)| *k == run.key && s.trace_id == root.trace_id);
            let (parent, correlation) = match (matches.next(), matches.next(), calls.overflow) {
                (Some((_, s)), None, false) => (s, "command"),
                (None, _, false) => (root, "unmatched"),
                _ => (root, "ambiguous"),
            };
            let mut s = SpanRecord {
                name: "command.exec".into(),
                kind: "INTERNAL".into(),
                span_id: id(),
                parent_span_id: Some(parent.span_id.clone()),
                start_unix_ns: run.start,
                duration_ns: run.end.unwrap_or(end).saturating_sub(run.start),
                attributes: Default::default(),
                status: "UNSET".into(),
                outcome: None,
                ..parent.clone()
            };
            let a = &mut s.attributes;
            a.insert("agent.command.correlation".into(), json!(correlation));
            a.insert(
                "agent.command.timing".into(),
                json!(if run.end.is_some() {
                    "proc_start_to_pidfd_exit"
                } else {
                    "proc_start_to_cli_shutdown"
                }),
            );
            if correlation == "command" {
                a.insert("gen_ai.operation.name".into(), json!("execute_tool"));
                a.insert(
                    "gen_ai.tool.name".into(),
                    parent.attributes["gen_ai.tool.name"].clone(),
                );
            }
            a.insert("process.pid".into(), json!(run.pid));
            let error = match run.status {
                None if crash && run.end.is_none() => {
                    s.outcome = Some("crash".into());
                    Some("process_crash")
                }
                None if run.end.is_some() => Some("exit_status_unavailable"),
                None => Some("incomplete"),
                Some(status) if status & 127 != 0 => {
                    a.insert("process.exit.signal".into(), json!(status & 127));
                    Some("command_signaled")
                }
                Some(status) => {
                    let code = (status >> 8) & 255;
                    a.insert("process.exit.code".into(), json!(code));
                    (code != 0).then_some("command_failed")
                }
            };
            if let Some(e) = error {
                s.status = "ERROR".into();
                a.insert("error.type".into(), json!(e));
            }
            out.push(s)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stream::cli_root;

    #[test]
    fn missing_host_requires_a_complete_tool_result() {
        let msg = br#"{"type":"response.create","input":[{"type":"custom_tool_call_output","output":"failed to spawn code-mode host TEST_SECRET: host executable was not found"}]}"#;
        assert!(missing_host(msg));
        assert!(!missing_host(&msg[..msg.len() - 1]));
        assert!(!missing_host(br#"{"type":"response.create","input":[{"type":"message","output":"failed to spawn code-mode host TEST_SECRET: host executable was not found"}]}"#));
    }

    #[test]
    fn literal_only() {
        let key = digest("echo TEST_SECRET");
        for input in [
            r#"text(await tools.exec_command({ cmd: "echo TEST_SECRET" }));"#,
            r#"await tools.exec_command({"cmd":"echo TEST_SECRET"})"#,
        ] {
            assert_eq!(requested(&json!({"name":"exec","input":input})), Some(key));
        }
        for input in [
            "tools.exec_command({cmd: variable})",
            r#"tools.exec_command({"cmd":"x"}"#,
            r#"tools.exec_command({"cmd":"x"}); other()"#,
        ] {
            assert_eq!(requested(&json!({"name":"exec","input":input})), None);
        }
    }

    #[test]
    fn missing_process_does_not_invent_execution_and_crash_drains_once() {
        let root = cli_root("test", 1);
        let mut c = Commands::default();
        assert!(c.runs.is_empty());
        c.started(5, 5, "TEST_SECRET");
        let mut calls = Calls::default();
        for _ in 0..2 {
            calls.record(digest("TEST_SECRET"), &root);
        }
        let mut spans = vec![];
        c.finish(calls, &root, 10, true, &mut spans, &mut || "child".into());
        assert_eq!(spans.len(), 1);
        let run = &spans[0];
        assert_eq!(run.parent_span_id.as_ref(), Some(&root.span_id));
        assert_eq!(run.attributes["agent.command.correlation"], "ambiguous");
        assert_eq!(run.duration_ns, 5);
        assert_eq!(run.outcome.as_deref(), Some("crash"));
        assert!(!run.attributes.contains_key("process.exit.code"));
        assert!(!format!("{root:?}{run:?}").contains("TEST_SECRET"));
    }

    #[test]
    fn unavailable_exit_and_signal_do_not_fabricate_codes() {
        let mut root = cli_root("test", 1);
        let mut c = Commands::default();
        for status in [None, Some(9)] {
            c.started(8, 5, "TEST_SECRET");
            c.exited(8, 8, status);
        }
        c.annotate(&mut root);
        assert_eq!(root.attributes["agent.command.capture_partial"], true);
        let mut spans = vec![];
        c.finish(Calls::default(), &root, 10, false, &mut spans, &mut || {
            "child".into()
        });
        assert_eq!(spans.len(), 2);
        assert_eq!(spans[0].attributes["error.type"], "exit_status_unavailable");
        assert_eq!(spans[1].attributes["process.exit.signal"], 9);
        assert!(
            spans
                .iter()
                .all(|s| !s.attributes.contains_key("process.exit.code"))
        );
        assert!(!format!("{spans:?}").contains("TEST_SECRET"));
    }
}
