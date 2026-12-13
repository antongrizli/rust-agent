//! Linux-only load marker. No HTTP interception.
#[cfg(not(target_os = "linux"))]
compile_error!("requires Linux ELF");

#[used]
#[unsafe(link_section = ".init_array")]
static INITIALIZE: extern "C" fn() = announce;

extern "C" fn announce() {
    use std::io::Write;
    let _ = std::io::stderr().write_all(b"rust-agent: loaded\n");
}
