use super::*;

fn send(x: &mut Exchange, req: bool, data: &[u8], sensor: &Sensor, events: &mut Vec<Event>) {
    x.feed(req, data, sensor, 1.0, &mut |e| events.push(e), |_| {})
        .unwrap();
}
const GET: &[u8] = b"GET /item/23 HTTP/1.1\r\nHost: a\r\n\r\n";
const EMPTY: &[u8] = b"HTTP/1.1 204 No Content\r\n\r\n";

#[test]
fn fragmented_headers_and_keep_alive() {
    let mut x = Exchange::new(Kind::Server);
    let mut events = vec![];
    let s = Sensor::default();
    let req=b"POST /v2/items/a%20b?key=SECRET HTTP/1.1\r\nHost: example.org\r\nContent-Length: 6\r\nAuthorization: SECRET\r\n\r\nSECRET";
    let res=b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3;foo=1\r\nabc\r\n2\r\nde\r\n0\r\nX-Test: SECRET\r\n\r\n";
    for _ in 0..2 {
        for a in req.chunks(1) {
            send(&mut x, true, a, &s, &mut events)
        }
        for b in res.chunks(1) {
            send(&mut x, false, b, &s, &mut events)
        }
    }
    assert_eq!(events.len(), 2);
    for e in events {
        assert!(!e.fields.windows(6).any(|s| s == b"SECRET"));
        let elapsed = e.elapsed.as_nanos() as u64;
        let row = decoded(
            e.record(&Recorder::new("test"), &mut Builder::new(&s), &s)
                .unwrap(),
        );
        assert_eq!(row.duration_ns, elapsed);
        assert_eq!(row.attributes["url.path"], "/v2/items/a%20b");
        for (name, size) in [("request", req.len()), ("response", res.len())] {
            assert_eq!(row.attributes[&format!("http.{name}.size")], size);
        }
        assert_eq!(row.attributes["http.request.body.size"], 6);
        assert_eq!(row.attributes["http.response.body.size"], 5);
    }
}

#[test]
fn pipeline_skips_excluded_and_handles_head() {
    let mut x = Exchange::new(Kind::Client);
    let mut events = vec![];
    let s = Sensor {
        exclude_paths: vec!["/health".into()],
        ..Sensor::default()
    };
    send(&mut x,true,b"GET /health HTTP/1.1\r\nHost: a\r\n\r\nHEAD /a HTTP/1.1\r\nHost: a\r\n\r\nGET /b HTTP/1.1\r\nHost: a\r\n\r\n",&s,&mut events);
    send(&mut x,false,b"HTTP/1.1 204 OK\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 77\r\n\r\nHTTP/1.1 304 Not Modified\r\n\r\n",&s,&mut events);
    assert_eq!(events.len(), 2);
    assert_eq!(events[0].method, Method::HEAD);
    assert_eq!(events[0].response.body, 0);
    assert_eq!(events[1].outcome, Outcome::Response(304));
}
#[test]
fn continue_and_close_delimited() {
    let mut x = Exchange::new(Kind::Client);
    let mut events = vec![];
    let s = Sensor::default();
    send(
        &mut x,
        true,
        b"POST / HTTP/1.1\r\nHost: a\r\nExpect: 100-continue\r\nTransfer-Encoding: chunked\r\n\r\n",
        &s,
        &mut events,
    );
    send(
        &mut x,
        false,
        b"HTTP/1.1 100 Continue\r\n\r\n",
        &s,
        &mut events,
    );
    send(&mut x, true, b"3\r\nabc\r\n0\r\n\r\n", &s, &mut events);
    send(
        &mut x,
        false,
        b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\ntest",
        &s,
        &mut events,
    );
    assert!(events.is_empty());
    x.end(true, |e| events.push(e));
    assert_eq!(events[0].response.body, 4);
    assert_eq!(events[0].request.body, 3);
    assert_eq!(events[0].outcome, Outcome::Response(200));
}
#[test]
fn sampling_keeps_message_boundaries() {
    let mut x = Exchange::new(Kind::Client);
    let mut events = vec![];
    let s = Sensor::default();
    for rate in [0.0, 1.0, 0.0] {
        x.feed(true, GET, &s, rate, &mut |_| panic!(), |_| {})
            .unwrap()
    }
    for _ in 0..3 {
        send(&mut x, false, EMPTY, &s, &mut events)
    }
    assert_eq!(events.len(), 1);
}
#[test]
fn reject_unsupported_or_oversized_input() {
    for data in [
        &b"\x16\x03\x01"[..],
        b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n",
        b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n",
        &vec![b'a'; LIMIT + 1],
    ] {
        let mut x = Exchange::new(Kind::Client);
        assert!(
            x.feed(
                true,
                data,
                &Sensor::default(),
                1.0,
                &mut |_| panic!(),
                |_| {}
            )
            .is_err()
        );
    }
}
#[test]
fn incomplete_body() {
    let mut x = Exchange::new(Kind::Client);
    let mut events = vec![];
    let s = Sensor::default();
    send(&mut x, true, GET, &s, &mut events);
    send(
        &mut x,
        false,
        b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\ntest",
        &s,
        &mut events,
    );
    assert!(events.is_empty());
    x.end(true, |e| events.push(e));
    assert_eq!(events[0].outcome, Outcome::Failure("unexpected_eof"));
}
#[test]
fn normalize_and_filter_before_queue() {
    let mut cfg:Sensors=serde_json::from_str(r#"{"http_server":{"enabled":true,"request_headers":["X-Tag","Cookie","Authorization","user-agent"],"response_headers":["x-test","set-cookie"],"mask_headers":["x-tag"],"max_values":1,"url_normalization":{"enabled":true,"rules":[{"pattern":"^/token/.*$","replacement":"/token/{private}"}]}}}"#).unwrap();
    cfg.prepare().unwrap();
    let s = cfg.get(Kind::Server);
    let mut x = Exchange::new(Kind::Server);
    let mut events = vec![];
    assert_eq!(s.normalization.path("/order/123").0, "/order/{id}");
    send(&mut x,true,b"GET /token/SECRET?q=SECRET HTTP/1.1\r\nHost: a\r\nX-Tag: SECRET\r\nCookie: SECRET\r\nAuthorization: SECRET\r\nUser-Agent: test\r\n\r\n",s,&mut events);
    send(
        &mut x,
        false,
        b"HTTP/1.1 204 OK\r\nX-Test: yes\r\nX-Test: SECRET\r\nSet-Cookie: SECRET\r\n\r\n",
        s,
        &mut events,
    );
    let e = events.pop().unwrap();
    assert!(!e.fields.windows(6).any(|a| a == b"SECRET"));
    let row = decoded(
        e.record(&Recorder::new("test"), &mut Builder::new(s), s)
            .unwrap(),
    );
    assert_eq!(row.name, "GET /token/{private}");
    assert_eq!(row.attributes["http.request.header.x-tag"][0], "[REDACTED]");
    assert_eq!(row.attributes["http.response.header.x-test"][0], "yes");
    assert_eq!(row.attributes["user_agent.original"], "test");
}

#[test]
fn route_limit_and_rule_provenance() {
    let mut cfg:Sensors=serde_json::from_str(r#"{"http_server":{"enabled":true,"url_normalization":{"enabled":true,"max_routes":1,"rules":[{"pattern":"^/other$","replacement":"/item/{id}"}]}}}"#).unwrap();
    cfg.prepare().unwrap();
    let s = cfg.get(Kind::Server);
    let mut builder = Builder::new(s);
    let mut x = Exchange::new(Kind::Server);
    let mut events = vec![];
    for path in ["/item/23", "/unexpected", "/other"] {
        send(
            &mut x,
            true,
            format!("GET {path} HTTP/1.1\r\nHost: local\r\n\r\n").as_bytes(),
            s,
            &mut events,
        );
        send(&mut x, false, EMPTY, s, &mut events);
    }
    let rows: Vec<_> = events
        .into_iter()
        .map(|e| decoded(e.record(&Recorder::new("test"), &mut builder, s).unwrap()))
        .collect();
    assert!(!rows[0].attributes.contains_key("http.route"));
    assert_eq!(rows[1].name, "GET {other}");
    assert_eq!(rows[2].attributes["http.route"], "/item/{id}");
}
#[test]
fn invalid_framing_and_pipeline_limit() {
    let mut x = Exchange::new(Kind::Server);
    let s = Sensor::default();
    let mut events = vec![];
    send(&mut x, true, GET, &s, &mut events);
    assert!(
        x.feed(
            false,
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nZZ\r\n",
            &s,
            1.0,
            &mut |_| panic!(),
            |_| {}
        )
        .is_err()
    );
    let mut x = Exchange::new(Kind::Client);
    assert!(
        x.feed(
            true,
            &GET.repeat(DEPTH + 1),
            &s,
            1.0,
            &mut |_| panic!(),
            |_| {}
        )
        .is_err()
    );
    x.end(false, |e| events.push(e));
    assert_eq!(events.len(), DEPTH);
}

fn decoded(row: Record<WireAttrs>) -> Record {
    serde_json::from_slice(&serde_json::to_vec(&row).unwrap()).unwrap()
}

#[test]
fn header_split_at_every_byte_preserves_tail() {
    let head = b"GET / HTTP/1.1\r\nHost: local\r\n\r\n";
    let tail = b"\r\nGET /next HTTP/1.1\r\n\r\n";
    let wire = [head.as_slice(), tail].concat();
    for split in 0..head.len() {
        let mut buf = Vec::new();
        let mut first = &wire[..split];
        assert_eq!(Stream::header(&mut buf, &mut first), Ok(None));
        assert!(first.is_empty());
        let mut rest = &wire[split..];
        let h = Stream::header(&mut buf, &mut rest).unwrap().unwrap();
        assert_eq!(h, head);
        assert_eq!(rest, tail);
        if split == 0 {
            assert_eq!(h.as_ptr(), wire.as_ptr());
            assert_eq!(buf.capacity(), 0);
        }
    }
}

#[test]
fn header_limit_includes_terminator() {
    for size in [LIMIT - 1, LIMIT, LIMIT + 1] {
        let mut bytes = vec![b'x'; size];
        bytes[size - 4..].copy_from_slice(b"\r\n\r\n");
        for split in [0, size - 3] {
            let mut buf = Vec::new();
            assert_eq!(Stream::header(&mut buf, &mut &bytes[..split]), Ok(None));
            let result = Stream::header(&mut buf, &mut &bytes[split..]);
            if size > LIMIT {
                assert!(result.is_err());
            } else {
                assert_eq!(result, Ok(Some(bytes.as_slice())));
            }
        }
    }
}

#[test]
fn lazy_addresses_cover_mixed_pipeline() {
    let mut x = Exchange::new(Kind::Server);
    let s = Sensor::default();
    x.feed(true, GET, &s, 0.0, &mut |_| panic!(), |_| {})
        .unwrap();
    x.resolve_pending_endpoints(|| panic!("unsampled request"));
    let mut events = vec![];
    send(&mut x, true, &[GET, GET].concat(), &s, &mut events);
    let peer = Some("127.0.0.1:8080".parse().unwrap());
    x.resolve_pending_endpoints(|| Endpoints { local: None, peer });
    for _ in 0..3 {
        send(&mut x, false, EMPTY, &s, &mut events);
    }
    assert_eq!(events.len(), 2);
    assert!(events.iter().all(|e| e.endpoints.peer == peer));
}

#[test]
fn keep_alive_reuses_pending_storage_and_pipeline_grows() {
    let mut x = Exchange::new(Kind::Server);
    let s = Sensor::default();
    let mut events = Vec::new();
    assert_eq!(x.pending.capacity(), 0);
    send(&mut x, true, GET, &s, &mut events);
    let capacity = x.pending.capacity();
    let first = x.pending.as_slices().0.as_ptr();
    send(&mut x, false, EMPTY, &s, &mut events);
    send(&mut x, true, GET, &s, &mut events);
    assert_eq!(x.pending.capacity(), capacity);
    assert_eq!(x.pending.as_slices().0.as_ptr(), first);
    send(&mut x, true, GET, &s, &mut events);
    assert_eq!(x.pending.len(), 2);
    send(&mut x, false, &[EMPTY, EMPTY].concat(), &s, &mut events);
    assert_eq!(events.len(), 3);
    assert!(!x.active());
}

#[test]
fn https_proxy_requires_explicit_loopback_endpoint() {
    for endpoint in ["0.0.0.0:443", "127.0.0.1:0", "192.0.2.1:8000"] {
        let mut sensors: Sensors = serde_json::from_value(serde_json::json!({
            "http_server":{"enabled":true, "https_proxy_endpoints":[endpoint]}
        }))
        .unwrap();
        assert!(sensors.prepare().is_none());
    }
    for kind in [Kind::Client, Kind::Server] {
        for (port, peer, expected) in [
            (443, "127.0.0.1", "https"),
            (80, "127.0.0.1", "http"),
            (443, "192.0.2.1", "http"),
        ] {
            let mut x = Exchange::new(kind);
            x.endpoints = Endpoints {
                peer: Some(
                    format!("{peer}:{}", if kind == Kind::Client { port } else { 9999 })
                        .parse()
                        .unwrap(),
                ),
                local: Some(
                    format!(
                        "127.0.0.1:{}",
                        if kind == Kind::Server { port } else { 9999 }
                    )
                    .parse()
                    .unwrap(),
                ),
            };
            let s = Sensor {
                https_proxy_endpoints: vec!["127.0.0.1:443".parse().unwrap()],
                ..Sensor::default()
            };
            let mut events = vec![];
            send(
                &mut x,
                true,
                b"GET /demo HTTP/1.1\r\nHost: local:443\r\nX-Forwarded-Proto: https\r\n\r\n",
                &s,
                &mut events,
            );
            send(&mut x, false, EMPTY, &s, &mut events);
            let record = decoded(
                events
                    .pop()
                    .unwrap()
                    .record(&Recorder::new("test"), &mut Builder::new(&s), &s)
                    .unwrap(),
            );
            assert_eq!(record.attributes["url.scheme"], expected);
            assert_eq!(
                record.attributes.contains_key("agent.https.source"),
                expected == "https"
            );
            assert_eq!(
                record.attributes.contains_key("server.port"),
                expected == "http"
            );
        }
    }
}

#[test]
fn standalone_otlp_redacts_and_preserves_partial_and_error_responses() {
    let sensor = Sensor::default();
    for kind in [Kind::Client, Kind::Server] {
        for complete in [true, false] {
            let mut x = Exchange::new(kind);
            let mut events = vec![];
            for chunk in b"GET /item?token=TEST_SECRET HTTP/1.1\r\nHost: local\r\nAuthorization: TEST_SECRET\r\n\r\n".chunks(3) {
                send(&mut x, true, chunk, &sensor, &mut events);
            }
            send(&mut x, false, b"HTTP/1.1 503", &sensor, &mut events);
            if complete {
                send(
                    &mut x,
                    false,
                    b" Unavailable\r\nContent-Length: 0\r\n\r\n",
                    &sensor,
                    &mut events,
                );
            }
            x.end(true, |e| events.push(e));
            assert_eq!(events.len(), 1);
            let record = events
                .pop()
                .unwrap()
                .record(
                    &Recorder::new("orders"),
                    &mut Builder::new(&sensor),
                    &sensor,
                )
                .unwrap();
            let span = span_export::SpanRecord::from_sensor(&record).unwrap();
            if complete {
                assert_eq!(span.attributes["http.response.status_code"], 503);
                assert_eq!(span.status, "ERROR");
            } else if kind == Kind::Client {
                assert_eq!(span.attributes["error.type"], "unexpected_eof");
            } else {
                assert_eq!(span.outcome.as_deref(), Some("dropped"));
            }
            let payload = span_export::encode_otlp_json(&[span]);
            assert!(!payload.to_string().contains("TEST_SECRET"));
        }
    }
}
