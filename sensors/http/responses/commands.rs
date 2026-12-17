//! Join two independent streams at CLI drain. Item IDs are local to the CLI,
//! Responses call IDs are local to the API. Neither is a process ID.
use serde_json::{Value, json};
use span_export::SpanRecord;
use std::{
    hash::{BuildHasher, RandomState},
    sync::OnceLock,
};

const MAX: usize = 256;
fn digest(s: &str) -> u64 {
    static KEY: OnceLock<RandomState> = OnceLock::new();
    KEY.get_or_init(RandomState::new).hash_one(s)
}

// Never evaluate JavaScript. Only accept literal arguments to exec_command.
pub(super) fn requested(item: &Value) -> Option<u64> {
    let args: Value = match item["name"].as_str()? {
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
fn shell(words: &[String]) -> Option<&str> {
    match words {
        [_, flag, cmd] if matches!(flag.as_str(), "-lc" | "-c") => Some(cmd),
        _ => None,
    }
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
    id: u64,
    key: Option<u64>,
    start: u64,
    end: Option<u64>,
    code: Option<i64>,
    pid: Option<u32>,
    failed: bool,
}

#[derive(Default)]
pub struct Commands {
    line: Vec<u8>,
    skip: bool,
    runs: Vec<Run>,
    pid: Option<u32>,
    missing_host: bool,
    limited: bool,
}
impl Commands {
    pub fn new(pid: u32) -> Self {
        Self {
            pid: Some(pid),
            ..Self::default()
        }
    }
    pub fn annotate(&self, root: &mut SpanRecord) {
        if self.missing_host {
            root.attributes
                .insert("agent.command.host_missing".into(), json!(true));
        }
        if self.limited {
            root.attributes
                .insert("agent.command.capture_partial".into(), json!(true));
        }
    }
    pub fn push(&mut self, now: u64, bytes: &[u8]) {
        for chunk in bytes.split_inclusive(|b| *b == b'\n') {
            self.skip |= self.line.len() + chunk.len() > 1024 * 1024;
            self.limited |= self.skip;
            if !self.skip {
                self.line.extend_from_slice(chunk)
            }
            if chunk.ends_with(b"\n") {
                if !self.skip
                    && let Ok(v) = serde_json::from_slice::<Value>(&self.line)
                {
                    self.observe(now, &v)
                }
                self.line.clear();
                self.skip = false;
            }
        }
    }
    fn observe(&mut self, now: u64, v: &Value) {
        let item = &v["item"];
        if item["type"] == "error"
            && item["message"].as_str().is_some_and(|s| {
                s.contains("failed to spawn code-mode host")
                    && s.contains("host executable was not found")
            })
        {
            self.missing_host = true;
        }
        if item["type"] != "command_execution" {
            return;
        }
        let Some(id) = item["id"].as_str().map(digest) else {
            return;
        };
        let found = self.runs.iter_mut().find(|r| r.id == id);
        if v["type"] == "item.completed" {
            if let Some(run) = found
                && run.end.is_none()
            {
                run.end = Some(now);
                run.code = item["exit_code"].as_i64();
                run.failed = item["status"] == "failed";
            }
        } else if v["type"] == "item.started" && found.is_none() {
            if self.runs.len() >= MAX {
                self.limited = true;
                return;
            }
            let words = item["command"].as_str().and_then(shlex::split);
            let cmd = words.as_deref().and_then(shell);
            let process = self.pid.zip(cmd).and_then(|(pid, c)| child_start(pid, c));
            self.runs.push(Run {
                id,
                key: cmd.map(digest),
                start: now.saturating_sub(process.map_or(0, |p| p.1)),
                pid: process.map(|p| p.0),
                end: None,
                code: None,
                failed: false,
            });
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
                .filter(|(k, s)| Some(*k) == run.key && s.trace_id == root.trace_id);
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
                json!(if run.pid.is_some() {
                    "proc_start_to_cli_end"
                } else {
                    "cli_events"
                }),
            );
            if correlation == "command" {
                a.insert("gen_ai.operation.name".into(), json!("execute_tool"));
                a.insert(
                    "gen_ai.tool.name".into(),
                    parent.attributes["gen_ai.tool.name"].clone(),
                );
            }
            if let Some(pid) = run.pid {
                a.insert("process.pid".into(), json!(pid));
            }
            if let Some(code) = run.code {
                a.insert("process.exit.code".into(), json!(code));
            }
            let error = match run.code {
                None if crash && run.end.is_none() => {
                    s.outcome = Some("crash".into());
                    Some("process_crash")
                }
                None => Some("incomplete"),
                Some(0) if !run.failed => None,
                _ => Some("command_failed"),
            };
            if let Some(e) = error {
                s.status = "ERROR".into();
                a.insert("error.type".into(), json!(e));
            }
            out.push(s)
        }
    }
}

// Codex may emit item.started after an initial wait. Snapshot only its own
// direct children, and use kernel start ticks only for a unique matching shell.
#[cfg(target_os = "linux")]
fn child_start(pid: u32, cmd: &str) -> Option<(u32, u64)> {
    use std::fs;
    let mut matched = None;
    for task in fs::read_dir(format!("/proc/{pid}/task")).ok()? {
        let path = task.ok()?.path().join("children");
        let Ok(children) = fs::read_to_string(path) else {
            continue;
        };
        for child in children.split_whitespace() {
            let Ok(argv) = fs::read(format!("/proc/{child}/cmdline")) else {
                continue;
            };
            let Ok(argv) = std::str::from_utf8(&argv) else {
                continue;
            };
            let words: Vec<_> = argv.split_terminator('\0').map(String::from).collect();
            if shell(&words) != Some(cmd) {
                continue;
            }
            if matched.is_some() {
                return None;
            }
            let stat = fs::read_to_string(format!("/proc/{child}/stat")).ok()?;
            let start: u64 = stat
                .rsplit_once(')')?
                .1
                .split_whitespace()
                .nth(19)?
                .parse()
                .ok()?;
            let hz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
            if hz <= 0 {
                return None;
            }
            let mut ts = libc::timespec {
                tv_sec: 0,
                tv_nsec: 0,
            };
            if unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut ts) } != 0 {
                return None;
            }
            let now = ts.tv_sec as u64 * 1_000_000_000 + ts.tv_nsec as u64;
            matched = Some((
                child.parse().ok()?,
                now.checked_sub(start.checked_mul(1_000_000_000)? / hz as u64)?,
            ));
        }
    }
    matched
}
#[cfg(not(target_os = "linux"))]
fn child_start(_: u32, _: &str) -> Option<(u32, u64)> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stream::cli_root;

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
    fn truncated_oversize_missing_helper_and_crash() {
        let mut root = cli_root("test", 1);
        let mut c = Commands::default();
        c.push(2, &vec![b'x'; 1024 * 1024 + 1]);
        c.push(3, b"invalid\n");
        c.push(4,br#"{"type":"item.completed","item":{"type":"error","message":"failed to spawn code-mode host TEST_SECRET: host executable was not found"}}
"#);
        c.annotate(&mut root);
        assert_eq!(root.attributes["agent.command.host_missing"], true);
        assert_eq!(root.attributes["agent.command.capture_partial"], true);
        assert!(c.runs.is_empty());
        c.push(5,br#"{"type":"item.started","item":{"id":"a","type":"command_execution","command":"bash -lc TEST_SECRET"}}
{"type":"item.completed","item":{"id":"a","type":"command_execution","exit_code":0"#);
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
}
