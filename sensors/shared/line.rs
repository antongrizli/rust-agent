#[derive(Clone)]
pub struct Line {
    /// B is a read with a newly bound broker consumer ID, normalized at dispatch.
    pub dir: char,
    pub ts: u64,
    pub conn: String,
    pub payload: Vec<u8>,
    pub wall_ns: u128,
    pub parent_ctx: Option<(String, String, u8)>,
}
