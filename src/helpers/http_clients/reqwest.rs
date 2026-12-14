//! Async-context-aware wrapper around `reqwest::Client` with automatic W3C `traceparent` injection.

use crate::attributes::{self, Policy};
use crate::context;
use crate::scope;
use crate::span::{Attributes, Kind, Outcome, Recorder};

#[derive(Clone)]
pub struct TracedClient {
    client: reqwest::Client,
    recorder: Recorder,
    policy: Policy,
}

impl TracedClient {
    pub fn new(client: reqwest::Client, recorder: Recorder) -> Self {
        Self {
            client,
            recorder,
            policy: Policy::default(),
        }
    }

    pub fn with_policy(mut self, policy: Policy) -> Self {
        self.policy = policy;
        self
    }

    pub fn inner(&self) -> &reqwest::Client {
        &self.client
    }

    /// Executes an HTTP request as a child `CLIENT` span of `scope::current()`,
    /// injecting W3C `traceparent`/`tracestate` headers automatically.
    pub async fn execute(
        &self,
        mut request: reqwest::Request,
    ) -> Result<reqwest::Response, reqwest::Error> {
        let parent = scope::current();
        let mut span = self.recorder.start(Kind::Client, parent.as_ref());
        let (name, attrs) = attributes::client(
            request.method(),
            request.url(),
            request.headers(),
            &self.policy,
        );
        span.set_request(name, attrs);
        context::inject(span.context(), request.headers_mut());

        match self.client.execute(request).await {
            Ok(resp) => {
                let mut resp_attrs =
                    attributes::response(Some(resp.version()), resp.headers(), &self.policy);
                if let Some(peer) = resp.remote_addr() {
                    attributes::add_peer(&mut resp_attrs, peer);
                }
                span.finish(Outcome::Response(resp.status().as_u16()), resp_attrs);
                Ok(resp)
            }
            Err(err) => {
                let reason = if err.is_timeout() {
                    "timeout"
                } else if err.is_connect() {
                    "connect"
                } else {
                    "transport"
                };
                span.finish(Outcome::Failure(reason), Attributes::new());
                Err(err)
            }
        }
    }
}
