//! Single producer and single HTTP sender. The producer owns the byte budget.
//! Credits return only after the request (including retries) finishes.
use super::Counters;
use crate::{OtlpHttpExporter, SpanRecord};
use std::collections::BTreeMap;
use std::sync::{Arc, mpsc};
use std::thread::{self, JoinHandle};

pub(super) struct Buffer {
    limit: usize,
    outstanding: usize,
    attrs: BTreeMap<String, String>,
    tx: mpsc::Sender<(Vec<u8>, u64)>,
    done: mpsc::Receiver<Vec<u8>>,
    worker: JoinHandle<()>,
}

impl Buffer {
    pub(super) fn start(
        mut exporter: OtlpHttpExporter,
        limit: usize,
        stats: Arc<Counters>,
    ) -> Self {
        let attrs = exporter.take_resource_attrs();
        let (tx, rx) = mpsc::channel::<(Vec<u8>, u64)>();
        let (ack, done) = mpsc::channel();
        let worker = thread::spawn(move || {
            for (body, count) in rx {
                stats.record(count, exporter.send_encoded(&body));
                if ack.send(body).is_err() {
                    break;
                }
            }
        });
        Self {
            limit,
            outstanding: 0,
            attrs,
            tx,
            done,
            worker,
        }
    }

    fn wait_for_credit(&mut self) -> Result<(), String> {
        self.outstanding -= self.done.recv().map_err(|e| e.to_string())?.capacity();
        Ok(())
    }

    pub(super) fn submit(&mut self, spans: &[SpanRecord]) -> Result<(), String> {
        // Recycle a completed allocation, releasing the rest after a burst.
        // Charge capacity, including unused space, until ownership returns.
        let mut body = Vec::new();
        for completed in self.done.try_iter() {
            self.outstanding -= completed.capacity();
            if completed.capacity() <= 1024 * 1024 {
                body = completed;
            }
        }
        OtlpHttpExporter::encode_batch(&mut body, spans, &self.attrs)?;
        // Preserve spare capacity on the steady-state path. Once another
        // request is pending, spend the backlog budget on payloads, not slack.
        if self.outstanding != 0 || body.capacity() > self.limit {
            body.shrink_to_fit();
        }
        let bytes = body.capacity();
        // Keep the input queue nonblocking. Only its consumer waits here.
        // An oversized batch goes through alone, preserving order and delivery.
        while self.outstanding > self.limit.saturating_sub(bytes) {
            self.wait_for_credit()?;
        }
        self.tx
            .send((body, spans.len() as u64))
            .map_err(|e| e.to_string())?;
        self.outstanding += bytes;
        if bytes > self.limit {
            self.wait_for_credit()?;
        }
        Ok(())
    }

    pub(super) fn finish(self) {
        drop(self.tx);
        let _ = self.worker.join();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn exact_byte_limit_waits_for_completed_requests() {
        let span = crate::tests::sample_span("CLIENT", "/queue/α", 200);
        let attrs = BTreeMap::new();
        let spans = std::slice::from_ref(&span);
        let mut encoded = Vec::new();
        OtlpHttpExporter::encode_batch(&mut encoded, spans, &attrs).unwrap();
        let size = encoded.capacity();
        let payload = encoded.len();
        let (tx, rx) = mpsc::channel::<(Vec<u8>, u64)>();
        let (ack, done) = mpsc::channel();
        let mut queue = Buffer {
            limit: size + payload,
            outstanding: 0,
            attrs,
            tx,
            done,
            worker: thread::spawn(|| {}),
        };
        queue.submit(spans).unwrap();
        queue.submit(spans).unwrap();
        assert_eq!(queue.outstanding, queue.limit);
        // Returning just one credit admits exactly one further request.
        let (body, count) = rx.recv_timeout(Duration::from_secs(1)).unwrap();
        assert_eq!((body.capacity(), count), (size, 1));
        ack.send(body).unwrap();
        queue.submit(spans).unwrap();
        assert_eq!(queue.outstanding, 2 * payload);
        assert_eq!(rx.try_iter().count(), 2);
        drop(ack);
        assert!(queue.submit(spans).is_err());
        queue.finish();
    }
}
