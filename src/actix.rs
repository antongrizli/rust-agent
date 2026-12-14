//! `actix-web` server middleware for W3C `traceparent` extraction and async context propagation.
//!
//! Usage:
//! ```ignore
//! App::new()
//!     .wrap(rust_agent::actix::Observe::new(recorder, Policy::default()))
//!     .route("/orders/{id}", web::get().to(handler))
//! ```

use std::future::{Future, Ready, ready};
use std::pin::Pin;

use actix_web::Error;
use actix_web::dev::{Service, ServiceRequest, ServiceResponse, Transform, forward_ready};
use http::{HeaderMap, HeaderName, HeaderValue, Method, Uri, Version};

use crate::attributes::{self, Policy};
use crate::context;
use crate::scope;
use crate::span::{Kind, Outcome, Recorder};

/// Actix-web `Transform` middleware that extracts W3C `traceparent`/`tracestate`,
/// records a `SERVER` span, and runs the handler inside `scope::within` (propagating
/// context to Tokio tasks, `tracing::Instrument`, and `libtls_preload.so`).
#[derive(Clone)]
pub struct Observe {
    recorder: Recorder,
    policy: Policy,
}

impl Observe {
    pub fn new(recorder: Recorder, policy: Policy) -> Self {
        Self { recorder, policy }
    }
}

impl<S, B> Transform<S, ServiceRequest> for Observe
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = Error>,
    S::Future: 'static,
    B: 'static,
{
    type Response = ServiceResponse<B>;
    type Error = Error;
    type InitError = ();
    type Transform = ObserveMiddleware<S>;
    type Future = Ready<Result<Self::Transform, Self::InitError>>;

    fn new_transform(&self, service: S) -> Self::Future {
        ready(Ok(ObserveMiddleware {
            service,
            recorder: self.recorder.clone(),
            policy: self.policy.clone(),
        }))
    }
}

pub struct ObserveMiddleware<S> {
    service: S,
    recorder: Recorder,
    policy: Policy,
}

fn convert_headers(src: &actix_web::http::header::HeaderMap) -> HeaderMap {
    let mut dst = HeaderMap::with_capacity(src.len());
    for (k, v) in src.iter() {
        if let (Ok(name), Ok(val)) = (
            HeaderName::from_bytes(k.as_str().as_bytes()),
            HeaderValue::from_bytes(v.as_bytes()),
        ) {
            dst.append(name, val);
        }
    }
    dst
}

fn convert_version(v: actix_web::http::Version) -> Version {
    match v {
        actix_web::http::Version::HTTP_09 => Version::HTTP_09,
        actix_web::http::Version::HTTP_10 => Version::HTTP_10,
        actix_web::http::Version::HTTP_11 => Version::HTTP_11,
        actix_web::http::Version::HTTP_2 => Version::HTTP_2,
        actix_web::http::Version::HTTP_3 => Version::HTTP_3,
        _ => Version::HTTP_11,
    }
}

impl<S, B> Service<ServiceRequest> for ObserveMiddleware<S>
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = Error>,
    S::Future: 'static,
    B: 'static,
{
    type Response = ServiceResponse<B>;
    type Error = Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>>>>;

    forward_ready!(service);

    fn call(&self, req: ServiceRequest) -> Self::Future {
        let req_headers = convert_headers(req.headers());
        let remote = context::extract(&req_headers);
        let mut span = self.recorder.start(Kind::Server, remote.as_ref());

        let method = Method::from_bytes(req.method().as_str().as_bytes()).unwrap_or(Method::GET);
        let uri = req
            .uri()
            .to_string()
            .parse::<Uri>()
            .unwrap_or_else(|_| Uri::from_static("/"));
        let route = req.match_pattern();
        let version = convert_version(req.version());
        let (name, mut attrs) = attributes::server(
            &method,
            &uri,
            route.as_deref(),
            version,
            &req_headers,
            &self.policy,
        );
        if let Some(peer) = req.peer_addr() {
            attributes::add_peer(&mut attrs, peer);
        }
        span.set_request(name, attrs);

        let ctx = span.context().clone();
        let policy = self.policy.clone();
        let fut = self.service.call(req);

        Box::pin(scope::within(ctx, async move {
            match fut.await {
                Ok(resp) => {
                    let resp_headers = convert_headers(resp.headers());
                    let resp_attrs = attributes::response(Some(version), &resp_headers, &policy);
                    span.finish(Outcome::Response(resp.status().as_u16()), resp_attrs);
                    Ok(resp)
                }
                Err(err) => {
                    let code = err.as_response_error().status_code().as_u16();
                    span.finish(Outcome::Response(code), Default::default());
                    Err(err)
                }
            }
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use actix_web::{App, HttpResponse, test, web};

    #[actix_web::test]
    async fn actix_observe_extracts_w3c_and_propagates_async_scope() {
        let rec = Recorder::new("actix-svc");
        let app = test::init_service(
            App::new()
                .wrap(Observe::new(rec.clone(), Policy::default()))
                .route(
                    "/items/{id}",
                    web::get().to(|path: web::Path<String>| async move {
                        let outer = scope::current().expect("active context in actix handler");
                        let spawned = scope::spawn(async {
                            tokio::task::yield_now().await;
                            scope::current()
                        })
                        .await
                        .unwrap();
                        assert_eq!(spawned, Some(outer));
                        HttpResponse::Ok().body(format!("item:{}", path.into_inner()))
                    }),
                ),
        )
        .await;

        let req = test::TestRequest::get()
            .uri("/items/42?token=SECRET")
            .insert_header((
                "traceparent",
                "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
            ))
            .to_request();
        let resp = test::call_service(&app, req).await;
        assert!(resp.status().is_success());

        let records = rec.records();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].kind, Kind::Server);
        assert_eq!(records[0].name, "GET /items/{id}");
        assert_eq!(records[0].trace_id, "4bf92f3577b34da6a3ce929d0e0e4736");
        assert_eq!(records[0].parent_span_id.as_deref(), Some("00f067aa0ba902b7"));
        assert_eq!(records[0].attributes["url.path"], "/items/42");
        assert_eq!(records[0].attributes["http.response.status_code"], 200);
        assert!(!serde_json::to_string(&records[0]).unwrap().contains("SECRET"));
    }
}
