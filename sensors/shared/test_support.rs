
use super::line::Line;
pub(super) fn event(dir: char, p: &[u8]) -> Line {
    Line {
        dir,
        ts: if dir == 'W' { 1 } else { 3 },
        wall_ns: 1,
        conn: "a".into(),
        payload: p.to_vec(),
        parent_ctx: None,
    }
}
pub(super) fn id(n: usize) -> String {
    "1".repeat(n * 2)
}
