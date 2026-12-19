use async_trait::async_trait;
use pingora::prelude::*;

struct Loopback;

#[async_trait]
impl ProxyHttp for Loopback {
    type CTX = ();

    fn new_ctx(&self) {}

    async fn upstream_peer(&self, session: &mut Session, _: &mut ()) -> Result<Box<HttpPeer>> {
        // Deliberately block one executor poll to exercise the runtime sensor.
        if session.req_header().uri.path() == "/probe/0/0" {
            std::thread::sleep(std::time::Duration::from_millis(80));
        }
        Ok(Box::new(HttpPeer::new(
            ("127.0.0.1", 19082),
            false,
            String::new(),
        )))
    }
}

fn main() {
    let mut server = Server::new(None).unwrap();
    server.bootstrap();
    let mut proxy = http_proxy_service(&server.configuration, Loopback);
    proxy.add_tcp("127.0.0.1:19081");
    server.add_service(proxy);
    server.run_forever();
}
