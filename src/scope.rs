use std::future::Future;

use crate::context::Context;

tokio::task_local! {
    static CURRENT: Context;
}

pub fn current() -> Option<Context> {
    CURRENT.try_with(Clone::clone).ok()
}

pub async fn within<F: Future>(ctx: Context, future: F) -> F::Output {
    CURRENT.scope(ctx, future).await
}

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
        let h1 = tokio::spawn(async move {
            within(l, async move {
                b1.wait().await;
                tokio::task::yield_now().await;
                let seen = current();
                b1.wait().await;
                seen
            })
            .await
        });

        let b2 = barrier.clone();
        let r = right.clone();
        let h2 = tokio::spawn(async move {
            within(r, async move {
                b2.wait().await;
                tokio::task::yield_now().await;
                let seen = current();
                b2.wait().await;
                seen
            })
            .await
        });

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
    async fn spawn_snapshot() {
        let root = Context::child(None);
        let (plain_spawn, explicit_spawn) = within(root.clone(), async {
            let plain = tokio::spawn(async { current() }).await.unwrap();
            let snapshot = current().expect("active context");
            let explicit = tokio::spawn(within(snapshot, async { current() }))
                .await
                .unwrap();
            (plain, explicit)
        })
        .await;

        assert_eq!(plain_spawn, None);
        assert_eq!(explicit_spawn, Some(root));
        assert_eq!(current(), None);
    }
}
