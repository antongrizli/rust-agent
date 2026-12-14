use std::cell::RefCell;
use std::future::Future;
use std::pin::Pin;
use std::task::{Context as TaskContext, Poll};

use crate::bridge::PollGuard;
use crate::context::Context;

thread_local! {
    static STACK: RefCell<Vec<Context>> = const { RefCell::new(Vec::new()) };
}

/// RAII guard that activates a trace `Context` on the current thread (both in
/// `scope::current()` and in `libtls_preload.so`'s native thread-local slot)
/// and restores the previous context on drop.
pub struct EnterGuard {
    _preload: PollGuard,
}

impl EnterGuard {
    #[inline]
    pub fn enter(ctx: Context) -> Self {
        let preload = PollGuard::enter(&ctx);
        STACK.with(|s| s.borrow_mut().push(ctx));
        Self { _preload: preload }
    }
}

impl Drop for EnterGuard {
    #[inline]
    fn drop(&mut self) {
        STACK.with(|s| {
            let _ = s.borrow_mut().pop();
        });
    }
}

/// Returns a clone of the active W3C trace context for the current async task or entered span.
#[inline]
pub fn current() -> Option<Context> {
    STACK.with(|s| s.borrow().last().cloned())
}

/// Future wrapper that binds a trace `Context` to both `scope::current()` and
/// `libtls_preload.so`'s native thread-local slot on every `poll()`.
pub struct ScopedFuture<F> {
    ctx: Context,
    future: F,
}

impl<F: Future> Future for ScopedFuture<F> {
    type Output = F::Output;

    fn poll(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<Self::Output> {
        let _guard = EnterGuard::enter(self.ctx.clone());
        // SAFETY: `ctx` is never pinned; `future` is structurally pinned.
        let inner = unsafe { self.map_unchecked_mut(|s| &mut s.future) };
        inner.poll(cx)
    }
}

/// Future wrapper that optionally binds a captured `Context` if one was active.
pub struct MaybeScopedFuture<F> {
    ctx: Option<Context>,
    future: F,
}

impl<F: Future> Future for MaybeScopedFuture<F> {
    type Output = F::Output;

    fn poll(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<Self::Output> {
        let _guard = self.ctx.clone().map(EnterGuard::enter);
        // SAFETY: `ctx` is never pinned; `future` is structurally pinned.
        let inner = unsafe { self.map_unchecked_mut(|s| &mut s.future) };
        inner.poll(cx)
    }
}

/// Runs `future` with `ctx` active on every poll (across work-stealing threads and `join!`).
pub fn within<F: Future>(ctx: Context, future: F) -> ScopedFuture<F> {
    ScopedFuture { ctx, future }
}

/// Spawns a Tokio task that inherits the current task's trace context, if present.
pub fn spawn<F>(future: F) -> tokio::task::JoinHandle<F::Output>
where
    F: Future + Send + 'static,
    F::Output: Send + 'static,
{
    match current() {
        Some(ctx) => tokio::spawn(within(ctx, future)),
        None => tokio::spawn(future),
    }
}

/// Spawns a Tokio task with an explicit trace context.
pub fn spawn_with<F>(ctx: Context, future: F) -> tokio::task::JoinHandle<F::Output>
where
    F: Future + Send + 'static,
    F::Output: Send + 'static,
{
    tokio::spawn(within(ctx, future))
}

/// Ergonomic combinators for attaching trace context to any `Future`.
pub trait FutureExt: Future + Sized {
    /// Binds `ctx` to every `poll()` of this future.
    fn with_context(self, ctx: Context) -> ScopedFuture<Self> {
        within(ctx, self)
    }

    /// Captures the current task's trace context (if any) and binds it to every `poll()`.
    fn in_current_context(self) -> MaybeScopedFuture<Self> {
        MaybeScopedFuture {
            ctx: current(),
            future: self,
        }
    }
}

impl<F: Future> FutureExt for F {}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use tokio::sync::Barrier;

    use super::*;

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn parallel_scopes() {
        let left = Context::child(None);
        let right = Context::child(None);
        let barrier = Arc::new(Barrier::new(2));

        let b1 = barrier.clone();
        let l = left.clone();
        let h1 = tokio::spawn(within(l, async move {
            b1.wait().await;
            tokio::task::yield_now().await;
            let seen = current();
            b1.wait().await;
            seen
        }));

        let b2 = barrier.clone();
        let r = right.clone();
        let h2 = tokio::spawn(within(r, async move {
            b2.wait().await;
            tokio::task::yield_now().await;
            let seen = current();
            b2.wait().await;
            seen
        }));

        let (left_parent, right_parent) = tokio::join!(h1, h2);
        assert_eq!(left_parent.unwrap(), Some(left));
        assert_eq!(right_parent.unwrap(), Some(right));
        assert_eq!(current(), None);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn restore_outer() {
        let left = Context::child(None);
        let inner = Context::child(Some(&left));

        let (inside_nested, after_nested, after_cancelled) = within(left.clone(), async {
            let inside_nested = within(inner.clone(), async { current() }).await;
            let after_nested = current();

            // Cancel an inner scoped future before completion and confirm outer scope stays intact.
            let _ = tokio::time::timeout(
                Duration::from_millis(5),
                within(inner.clone(), std::future::pending::<()>()),
            )
            .await;
            let after_cancelled = current();
            (inside_nested, after_nested, after_cancelled)
        })
        .await;

        assert_eq!(inside_nested, Some(inner));
        assert_eq!(after_nested, Some(left.clone()));
        assert_eq!(after_cancelled, Some(left));
        assert_eq!(current(), None);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn spawn_propagates_context_across_parallel_tasks() {
        let root = Context::child(None);
        let (plain_spawn, auto_spawn, join_a, join_b) = within(root.clone(), async {
            let plain = tokio::spawn(async { current() }).await.unwrap();
            let auto = spawn(async {
                tokio::task::yield_now().await;
                current()
            })
            .await
            .unwrap();
            let (a, b) = tokio::join!(
                spawn(async {
                    tokio::time::sleep(Duration::from_millis(2)).await;
                    current()
                }),
                tokio::spawn(
                    async {
                        tokio::time::sleep(Duration::from_millis(1)).await;
                        current()
                    }
                    .in_current_context()
                )
            );
            (plain, auto, a.unwrap(), b.unwrap())
        })
        .await;

        assert_eq!(plain_spawn, None);
        assert_eq!(auto_spawn, Some(root.clone()));
        assert_eq!(join_a, Some(root.clone()));
        assert_eq!(join_b, Some(root));
        assert_eq!(current(), None);
    }
}
