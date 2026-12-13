mod diagnostic;

#[used]
#[unsafe(link_section = ".init_array")]
static INIT: extern "C" fn() = start;

extern "C" fn start() {
    diagnostic::install();
}
