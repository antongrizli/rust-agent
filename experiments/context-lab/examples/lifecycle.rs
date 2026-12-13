//! Examine the caller, connection creation and body polling separately.
//! This control uses public Reqwest APIs and does not load the agent.
use agent_trace_context::Context;
use axum::{Router, body::Bytes, extract::State, routing::post};
use hyper::body::{Body, Frame};
use std::{
    convert::Infallible,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context as PollContext, Poll},
    time::Duration,
};
use tokio::{net::TcpListener, sync::Notify, task};

tokio::task_local! { static ACTIVE: Context; }

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Observation {
    task: task::Id,
    span: Option<u64>,
}

fn current() -> Observation {
    Observation {
        task: task::id(),
        span: ACTIVE.try_with(|c| c.current.span).ok(),
    }
}

type Samples = Arc<Mutex<Vec<Observation>>>;

struct ProbeBody {
    polls: Samples,
    sent: bool,
}

impl Body for ProbeBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _: &mut PollContext<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        if self.sent {
            return Poll::Ready(None);
        }
        self.sent = true;
        self.polls.lock().unwrap().push(current());
        Poll::Ready(Some(Ok(Frame::data(Bytes::from_static(b"x")))))
    }
}

async fn send(
    client: reqwest::Client,
    url: String,
    polls: Samples,
    context: Context,
) -> Observation {
    ACTIVE
        .scope(context, async move {
            let start = current();
            let body = reqwest::Body::wrap(ProbeBody { polls, sent: false });
            let response = client.post(url).body(body).send().await.unwrap();
            assert_eq!(response.text().await.unwrap(), "ok");
            assert_eq!(current().span, start.span);
            start
        })
        .await
}

async fn experiment() {
    let entered = Arc::new(Notify::new());
    let app = Router::new()
        .route("/", post(|_: Bytes| async { "ok" }))
        .route(
            "/hold",
            post(|State(entered): State<Arc<Notify>>, _: Bytes| async move {
                entered.notify_one();
                std::future::pending::<String>().await
            }),
        )
        .with_state(entered.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/", listener.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let connects = Samples::default();
    let polls = Samples::default();
    let recorder = connects.clone();
    let client = reqwest::Client::builder()
        .no_proxy()
        .http1_only()
        .connector_layer(tower::util::MapRequestLayer::new(move |request| {
            recorder.lock().unwrap().push(current());
            request
        }))
        .build()
        .unwrap();

    let mut callers = vec![];
    for _ in 0..2 {
        let task = tokio::spawn(send(
            client.clone(),
            url.clone(),
            polls.clone(),
            Context::start(None).unwrap(),
        ));
        callers.push(task.await.unwrap());
    }
    {
        let connections = connects.lock().unwrap();
        let bodies = polls.lock().unwrap();
        println!("callers={callers:?} connector={connections:?} body_polls={bodies:?}");
        assert_ne!(callers[0].task, callers[1].task);
        assert_ne!(callers[0].span, callers[1].span);
        assert_eq!(&*connections, &[callers[0]]);
        assert_eq!(bodies.len(), 2);
        assert_eq!(bodies[0], bodies[1]);
        assert!(bodies[0].span.is_none());
        assert!(callers.iter().all(|c| c.task != bodies[0].task));
    }

    // Wait until B has read the complete third request before cancelling it.
    let pending = tokio::spawn(send(
        client.clone(),
        format!("{url}hold"),
        polls.clone(),
        Context::start(None).unwrap(),
    ));
    entered.notified().await;
    pending.abort();
    assert!(pending.await.unwrap_err().is_cancelled());

    let new_context = Context::start(None).unwrap();
    let expected = new_context.current.span;
    let fresh = tokio::spawn(send(client, url, polls.clone(), new_context))
        .await
        .unwrap();
    assert_eq!(fresh.span, Some(expected));
    let connections = connects.lock().unwrap();
    let bodies = polls.lock().unwrap();
    println!("after abort: connector={connections:?} body_polls={bodies:?}");
    assert_eq!(connections.len(), 2);
    assert_eq!(connections[1], fresh);
    assert_eq!(bodies.len(), 4);
    assert_eq!(bodies[2], bodies[0]);
    assert_eq!(bodies[3].span, None);
    server.abort();
}

#[tokio::main(worker_threads = 2)]
async fn main() {
    tokio::time::timeout(Duration::from_secs(15), experiment())
        .await
        .expect("experiment timed out");
}
