// Positive control only. Reuse the same service with an explicitly linked observer.
mod diagnostic;
mod fixture {
    include!("../../fixture-a/src/main.rs");

    pub fn run() {
        main();
    }
}

fn main() {
    if std::env::var_os("LINKED_CONTROL").is_some() {
        diagnostic::install();
    }
    log::info!(target: "application_control", "log");
    tracing::info!(target: "application_control", "event");
    fixture::run();
}
