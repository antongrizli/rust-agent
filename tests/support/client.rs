use reqwest::redirect;
use reqwest::retry;

use rust_agent::attributes::{self, Policy};
use rust_agent::context;
use rust_agent::scope;
use rust_agent::span::{Attributes, Kind, Outcome, Recorder};

#[derive(Clone)]
pub struct ObservedClient {
    client: reqwest::Client,
    recorder: Recorder,
    policy: Policy,
}

impl ObservedClient {
    pub fn new(recorder: Recorder, policy: Policy) -> Result<Self, reqwest::Error> {
        let client = reqwest::Client::builder()
            .no_proxy()
            .redirect(redirect::Policy::none())
            .retry(retry::never())
            .build()?;
        Ok(Self {
            client,
            recorder,
            policy,
        })
    }

    pub fn client(&self) -> &reqwest::Client {
        &self.client
    }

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
