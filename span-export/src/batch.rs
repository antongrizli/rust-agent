//! Continuous non-blocking batched span processor.
use crate::{exporter::SpanExporter, model::SpanRecord};
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
    mpsc::{self, RecvTimeoutError, SyncSender, TrySendError},
};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

#[derive(Debug, Clone)]
pub struct BatchConfig {
    pub max_batch_size: usize,
    pub flush_interval: Duration,
    pub max_queue_size: usize,
}

impl Default for BatchConfig {
    fn default() -> Self {
        Self {
            max_batch_size: 64,
            flush_interval: Duration::from_millis(500),
            max_queue_size: 2048,
        }
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct BatchStats {
    pub enqueued: u64,
    pub exported: u64,
    pub dropped: u64,
    pub batches: u64,
    pub errors: u64,
}

#[derive(Default)]
struct Counters {
    enqueued: AtomicU64,
    exported: AtomicU64,
    dropped: AtomicU64,
    batches: AtomicU64,
    errors: AtomicU64,
}

impl Counters {
    fn snapshot(&self) -> BatchStats {
        BatchStats {
            enqueued: self.enqueued.load(Ordering::Relaxed),
            exported: self.exported.load(Ordering::Relaxed),
            dropped: self.dropped.load(Ordering::Relaxed),
            batches: self.batches.load(Ordering::Relaxed),
            errors: self.errors.load(Ordering::Relaxed),
        }
    }
}

enum Msg {
    Span(SpanRecord),
    Shutdown,
}

pub struct BatchProcessor {
    tx: Option<SyncSender<Msg>>,
    counters: Arc<Counters>,
    worker: Option<JoinHandle<()>>,
}

impl BatchProcessor {
    pub fn start(mut exporter: Box<dyn SpanExporter>, cfg: BatchConfig) -> Self {
        let max_batch = cfg.max_batch_size.max(1);
        let max_queue = cfg.max_queue_size.max(1);
        let flush_every = cfg.flush_interval.max(Duration::from_millis(10));
        let (tx, rx) = mpsc::sync_channel::<Msg>(max_queue);
        let counters = Arc::new(Counters::default());
        let c = counters.clone();
        let worker = thread::spawn(move || {
            let mut buf: Vec<SpanRecord> = Vec::with_capacity(max_batch);
            let mut last_flush = Instant::now();
            let flush = |buf: &mut Vec<SpanRecord>, exp: &mut Box<dyn SpanExporter>, c: &Counters| {
                if buf.is_empty() {
                    return;
                }
                let n = buf.len() as u64;
                match exp.export_batch(buf) {
                    Ok(()) => {
                        c.exported.fetch_add(n, Ordering::Relaxed);
                        c.batches.fetch_add(1, Ordering::Relaxed);
                    }
                    Err(_) => {
                        c.errors.fetch_add(1, Ordering::Relaxed);
                    }
                }
                buf.clear();
            };
            loop {
                let wait = flush_every.saturating_sub(last_flush.elapsed());
                match rx.recv_timeout(wait) {
                    Ok(Msg::Span(s)) => {
                        buf.push(s);
                        if buf.len() >= max_batch {
                            flush(&mut buf, &mut exporter, &c);
                            last_flush = Instant::now();
                        }
                    }
                    Ok(Msg::Shutdown) | Err(RecvTimeoutError::Disconnected) => {
                        while let Ok(Msg::Span(s)) = rx.try_recv() {
                            buf.push(s);
                            if buf.len() >= max_batch {
                                flush(&mut buf, &mut exporter, &c);
                            }
                        }
                        flush(&mut buf, &mut exporter, &c);
                        exporter.shutdown();
                        break;
                    }
                    Err(RecvTimeoutError::Timeout) => {
                        if !buf.is_empty() {
                            flush(&mut buf, &mut exporter, &c);
                        }
                        last_flush = Instant::now();
                    }
                }
            }
        });
        Self { tx: Some(tx), counters, worker: Some(worker) }
    }

    /// Non-blocking enqueue: drops the span if the bounded queue is full.
    pub fn enqueue(&self, span: SpanRecord) -> bool {
        let Some(tx) = &self.tx else { return false };
        match tx.try_send(Msg::Span(span)) {
            Ok(()) => {
                self.counters.enqueued.fetch_add(1, Ordering::Relaxed);
                true
            }
            Err(TrySendError::Full(_)) | Err(TrySendError::Disconnected(_)) => {
                self.counters.dropped.fetch_add(1, Ordering::Relaxed);
                false
            }
        }
    }

    pub fn stats(&self) -> BatchStats {
        self.counters.snapshot()
    }

    pub fn shutdown(self) -> BatchStats {
        self.shutdown_with_timeout(Duration::from_secs(5))
    }

    /// Flushes buffered spans up to `timeout`; never blocks process exit past the deadline.
    pub fn shutdown_with_timeout(mut self, timeout: Duration) -> BatchStats {
        if let Some(tx) = self.tx.take() {
            let _ = tx.try_send(Msg::Shutdown);
        }
        if let Some(h) = self.worker.take() {
            let (done_tx, done_rx) = mpsc::channel();
            thread::spawn(move || {
                let _ = h.join();
                let _ = done_tx.send(());
            });
            let _ = done_rx.recv_timeout(timeout);
        }
        self.counters.snapshot()
    }
}

impl Drop for BatchProcessor {
    fn drop(&mut self) {
        if let Some(tx) = self.tx.take() {
            let _ = tx.try_send(Msg::Shutdown);
        }
        if let Some(h) = self.worker.take() {
            let (done_tx, done_rx) = mpsc::channel();
            thread::spawn(move || {
                let _ = h.join();
                let _ = done_tx.send(());
            });
            let _ = done_rx.recv_timeout(Duration::from_millis(200));
        }
    }
}
