use std::sync::atomic::{AtomicU64, Ordering};
use tracing::{
    Event, Metadata, Subscriber,
    span::{Attributes, Id, Record},
};

struct Observer;

impl log::Log for Observer {
    fn enabled(&self, _: &log::Metadata<'_>) -> bool {
        true
    }
    fn log(&self, record: &log::Record<'_>) {
        eprintln!("log {}", record.target());
    }
    fn flush(&self) {}
}

impl Subscriber for Observer {
    fn enabled(&self, _: &Metadata<'_>) -> bool {
        true
    }
    fn new_span(&self, attrs: &Attributes<'_>) -> Id {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        eprintln!(
            "span {} {}",
            attrs.metadata().target(),
            attrs.metadata().name()
        );
        Id::from_u64(NEXT.fetch_add(1, Ordering::Relaxed))
    }
    fn record(&self, _: &Id, _: &Record<'_>) {}
    fn record_follows_from(&self, _: &Id, _: &Id) {}
    fn event(&self, event: &Event<'_>) {
        eprintln!("event {}", event.metadata().target());
    }
    fn enter(&self, _: &Id) {}
    fn exit(&self, _: &Id) {}
}

pub fn install() {
    if log::set_logger(&Observer).is_ok() {
        log::set_max_level(log::LevelFilter::Trace);
    }
    if tracing::subscriber::set_global_default(Observer).is_ok() {
        tracing::info!(target: "observer_control", "event");
    }
    log::info!(target: "observer_control", "log");
}
