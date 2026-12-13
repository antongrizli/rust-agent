use std::net::SocketAddr;

use axum::Router;
use axum::extract::{ConnectInfo, MatchedPath, OriginalUri, Request};
use axum::middleware::{self, Next};
use axum::response::Response;
use tokio::net::TcpSocket;
use tokio::task::JoinHandle;

use rust_agent::attributes::{self, Policy};
use rust_agent::context;
use rust_agent::scope;
use rust_agent::span::{Kind, Outcome, Recorder};

pub fn observe(router: Router, recorder: Recorder, policy: Policy) -> Router {
    router.layer(middleware::from_fn(move |req: Request, next: Next| {
        let recorder = recorder.clone();
        let policy = policy.clone();
        async move {
            let remote = context::extract(req.headers());
            let mut span = recorder.start(Kind::Server, remote.as_ref());

            let uri = req
                .extensions()
                .get::<OriginalUri>()
                .map(|u| &u.0)
                .unwrap_or_else(|| req.uri());
            let route = req
                .extensions()
                .get::<MatchedPath>()
                .map(MatchedPath::as_str);
            let (name, mut attrs) = attributes::server(
                req.method(),
                uri,
                route,
                req.version(),
                req.headers(),
                &policy,
            );
            if let Some(ConnectInfo(peer)) = req.extensions().get::<ConnectInfo<SocketAddr>>() {
                attributes::add_peer(&mut attrs, *peer);
            }
            span.set_request(name, attrs);

            let ctx = span.context().clone();
            let response: Response = scope::within(ctx, next.run(req)).await;
            let resp_attrs =
                attributes::response(Some(response.version()), response.headers(), &policy);
            span.finish(Outcome::Response(response.status().as_u16()), resp_attrs);
            response
        }
    }))
}

pub async fn serve(router: Router) -> (SocketAddr, JoinHandle<()>) {
    let socket = TcpSocket::new_v4().unwrap();
    socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let listener = socket.listen(1024).unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });
    (addr, handle)
}
