use super::*;

pub async fn run(mode: &str) {
    let batch = std::env::var("KAFKA_BATCH").as_deref() == Ok("1");
    let tls = std::env::var("BROKER_TLS").as_deref() == Ok("1");
    let mut wire = None;
    let mut n = None;
    let mut a = None;
    let mut k = None;
    match mode {
        "nats" => {
            if tls && std::env::var("NATS_OPENSSL").as_deref() != Ok("1") {
                n = Some(
                    async_nats::ConnectOptions::new()
                        .tls_first()
                        .require_tls(true)
                        .add_root_certificates("/tmp/server.crt".into())
                        .connect("127.0.0.1:4223")
                        .await
                        .unwrap(),
                );
            } else if tls {
                // Exercise the OpenSSL NATS wire path separately from async-nats (rustls).
                use std::io::{BufRead, Write};
                let conn = std::net::TcpStream::connect("127.0.0.1:4223").unwrap();
                let stream = native_tls::TlsConnector::new()
                    .unwrap()
                    .connect("127.0.0.1", conn)
                    .unwrap();
                let mut stream = std::io::BufReader::new(stream);
                let mut info = String::new();
                stream.read_line(&mut info).unwrap();
                assert!(info.starts_with("INFO "));
                stream.get_mut().write_all(b"CONNECT {\"verbose\":false,\"headers\":true}\r\nSUB orders.* 1\r\nPING\r\n").unwrap();
                let mut pong = String::new();
                stream.read_line(&mut pong).unwrap();
                assert_eq!(pong, "PONG\r\n");
                wire = Some(std::sync::Arc::new(std::sync::Mutex::new(stream)));
            } else {
                n = Some(async_nats::connect("127.0.0.1:4222").await.unwrap());
            }
        }
        "rabbitmq" => {
            let url = if tls {
                "amqps://guest:guest@127.0.0.1:5673/%2f"
            } else {
                "amqp://guest:guest@127.0.0.1:5672/%2f"
            };
            let conn = lapin::Connection::connect(url, Default::default())
                .await
                .unwrap();
            a = Some((conn.create_channel().await.unwrap(), conn));
        }
        "kafka" => {
            let mut cfg = rdkafka::ClientConfig::new();
            cfg.set(
                "bootstrap.servers",
                if tls {
                    "127.0.0.1:9095"
                } else {
                    "127.0.0.1:9092"
                },
            )
            .set(
                "compression.type",
                std::env::var("KAFKA_CODEC").unwrap_or("none".into()),
            )
            .set("batch.num.messages", if batch { "2" } else { "1" })
            .set("linger.ms", if batch { "500" } else { "5" });
            if tls {
                cfg.set("security.protocol", "ssl")
                    .set("ssl.ca.location", "/tmp/server.crt");
            }
            k = Some(cfg.create::<rdkafka::producer::FutureProducer>().unwrap());
        }
        _ => panic!(),
    }
    let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(2));
    let mut tasks = vec![];
    for dest in ["orders.alpha", "orders.beta"] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tasks.push(tokio::spawn(async move {
            let mut socket = TcpStream::connect(addr).await.unwrap();
            socket
                .write_all(
                    format!("GET /{dest} HTTP/1.1\r\nHost: local\r\nConnection: close\r\n\r\n")
                        .as_bytes(),
                )
                .await
                .unwrap();
            let mut response = vec![];
            socket.read_to_end(&mut response).await.unwrap();
            assert!(response.starts_with(b"HTTP/1.1 200"));
        }));
        let (n, a, k) = (n.clone(), a.as_ref().map(|(ch, _)| ch.clone()), k.clone());
        let wire = wire.clone();
        let gate = barrier.clone();
        tasks.push(tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = Vec::with_capacity(4096);
            while !request.ends_with(b"\r\n\r\n") {
                assert!(socket.read_buf(&mut request).await.unwrap() > 0);
            }
            let mut body =
                format!("SECRET_message_for_request_{:08}", std::process::id()).into_bytes();
            if n.is_some() && tls && std::env::var("NATS_OPENSSL").as_deref() != Ok("1") {
                body = b"abc".to_vec();
            }
            if batch && dest == "orders.beta" {
                body.push(42);
            }
            if let Some(stream) = wire {
                use std::io::{BufRead, Read, Write};
                let mut frame = Vec::with_capacity(256);
                frame.extend_from_slice(format!("PUB {dest} {}\r\n", body.len()).as_bytes());
                frame.extend_from_slice(&body);
                frame.extend_from_slice(b"\r\n");
                gate.wait().await;
                let mut stream = stream.lock().unwrap();
                stream.get_mut().write_all(&frame).unwrap();
                let mut header = String::new();
                stream.read_line(&mut header).unwrap();
                assert!(header.starts_with(&format!("HMSG {dest} ")));
                let size = header
                    .split_whitespace()
                    .last()
                    .unwrap()
                    .parse::<usize>()
                    .unwrap();
                let mut data = vec![0; size + 2];
                stream.read_exact(&mut data).unwrap();
                assert!(data.windows(11).any(|s| s == b"traceparent"));
                assert_eq!(&data[size - body.len()..size], body);
            } else if let Some(client) = n {
                let mut sub = client.subscribe(dest).await.unwrap();
                client.flush().await.unwrap();
                gate.wait().await;
                let custom = tls && dest == "orders.beta";
                if custom {
                    let mut headers = async_nats::HeaderMap::new();
                    headers.insert("X-Correlation", "SECRET_tag");
                    client
                        .publish_with_headers(dest, headers, body.clone().into())
                        .await
                        .unwrap();
                } else {
                    client.publish(dest, body.clone().into()).await.unwrap();
                }
                client.flush().await.unwrap();
                let msg = sub.next().await.unwrap();
                assert_eq!(&msg.payload[..], body);
                let headers = msg.headers.unwrap();
                assert_eq!(headers.get_all("traceparent").count(), 1);
                if custom {
                    assert_eq!(headers.get("X-Correlation").unwrap().as_str(), "SECRET_tag");
                }
            } else if let Some(ch) = a {
                use lapin::{options::*, types::*, *};
                ch.queue_declare(
                    dest,
                    QueueDeclareOptions {
                        exclusive: true,
                        ..Default::default()
                    },
                    FieldTable::default(),
                )
                .await
                .unwrap();
                let mut sub = ch
                    .basic_consume(dest, dest, Default::default(), FieldTable::default())
                    .await
                    .unwrap();
                gate.wait().await;
                ch.basic_publish(
                    "",
                    dest,
                    Default::default(),
                    &body,
                    BasicProperties::default(),
                )
                .await
                .unwrap()
                .await
                .unwrap();
                let msg = sub.next().await.unwrap().unwrap();
                assert_eq!(msg.data, body);
                assert!(
                    msg.properties
                        .headers()
                        .as_ref()
                        .unwrap()
                        .contains_key("traceparent")
                );
                msg.ack(Default::default()).await.unwrap();
            } else {
                gate.wait().await;
                kafka(k.unwrap(), body, true, if batch { DEST } else { dest }).await;
            }
            socket
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
        }));
    }
    for task in tasks {
        task.await.unwrap();
    }
}
