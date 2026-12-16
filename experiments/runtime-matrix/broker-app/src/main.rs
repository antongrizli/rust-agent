mod concurrent;
use futures_util::StreamExt;
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};
const TP: &str = "00-11111111111111111111111111111111-2222222222222222-01";
const BODY: &[u8] = b"SECRET_message";
const DEST: &str = "orders.events";

async fn setup_nats() {
    use async_nats::jetstream::{self, consumer, stream};
    let js = jetstream::new(async_nats::connect("127.0.0.1:4222").await.unwrap());
    let stream = js
        .create_stream(stream::Config {
            name: "ORDERS".into(),
            subjects: vec![DEST.into()],
            ..Default::default()
        })
        .await
        .unwrap();
    stream
        .create_consumer(consumer::push::Config {
            deliver_subject: "deliver.orders".into(),
            durable_name: Some("orders".into()),
            ack_wait: Duration::from_millis(500),
            max_deliver: 2,
            ..Default::default()
        })
        .await
        .unwrap();
}
async fn nats(client: async_nats::Client, body: Vec<u8>, auto: bool) {
    let mut sub = client.subscribe("deliver.orders").await.unwrap();
    client.flush().await.unwrap();
    if auto {
        client.publish(DEST, body.clone().into()).await.unwrap();
    } else {
        let mut h = async_nats::HeaderMap::new();
        h.insert("traceparent", TP);
        client
            .publish_with_headers(DEST, h, body.clone().into())
            .await
            .unwrap();
    }
    client.flush().await.unwrap();
    for count in 1..=2 {
        let msg = sub.next().await.unwrap();
        assert_eq!(&msg.payload[..], body);
        assert!(msg.headers.unwrap().get("traceparent").is_some());
        let reply = msg.reply.unwrap();
        assert_eq!(
            reply.as_str().split('.').rev().nth(4).unwrap(),
            count.to_string()
        );
    }
}
async fn rabbit(ch: lapin::Channel, body: Vec<u8>, auto: bool) {
    use lapin::{options::*, types::*, *};
    ch.queue_declare(
        DEST,
        QueueDeclareOptions {
            exclusive: true,
            ..Default::default()
        },
        FieldTable::default(),
    )
    .await
    .unwrap();
    let mut sub = ch
        .basic_consume(DEST, "worker", Default::default(), FieldTable::default())
        .await
        .unwrap();
    let mut h = FieldTable::default();
    h.insert("traceparent".into(), AMQPValue::LongString(TP.into()));
    ch.basic_publish(
        "",
        DEST,
        Default::default(),
        &body,
        if auto {
            BasicProperties::default()
        } else {
            BasicProperties::default().with_headers(h)
        },
    )
    .await
    .unwrap()
    .await
    .unwrap();
    let first = sub.next().await.unwrap().unwrap();
    assert_eq!(first.data, body);
    assert!(
        first
            .properties
            .headers()
            .as_ref()
            .unwrap()
            .contains_key("traceparent")
    );
    assert!(!first.redelivered);
    first
        .nack(BasicNackOptions {
            multiple: false,
            requeue: true,
        })
        .await
        .unwrap();
    let second = sub.next().await.unwrap().unwrap();
    assert!(second.redelivered);
    assert_eq!(second.data, body);
    second.ack(Default::default()).await.unwrap();
    ch.basic_cancel("worker", Default::default()).await.unwrap();
}
async fn kafka(producer: rdkafka::producer::FutureProducer, body: Vec<u8>, auto: bool, dest: &str) {
    use rdkafka::{
        ClientConfig, Message, Offset, TopicPartitionList,
        consumer::{Consumer, StreamConsumer},
        message::{Header, OwnedHeaders},
        producer::FutureRecord,
    };
    let mut cfg = ClientConfig::new();
    cfg.set("bootstrap.servers", "127.0.0.1:9092")
        .set("group.id", "matrix")
        .set("enable.auto.commit", "false");
    if std::env::var("BROKER_TLS").as_deref() == Ok("1") {
        cfg.set("bootstrap.servers", "127.0.0.1:9095")
            .set("security.protocol", "ssl")
            .set("ssl.ca.location", "/tmp/server.crt");
    }
    use rdkafka::message::Headers;
    let headers = OwnedHeaders::new().insert(Header {
        key: "traceparent",
        value: Some(TP),
    });
    let r: FutureRecord<'_, str, [u8]> = FutureRecord::to(dest).partition(0).payload(&body);
    let compressed = std::env::var("KAFKA_CODEC").is_ok_and(|v| v != "none");
    let r = if !auto {
        r.headers(headers)
    } else if compressed && body.ends_with(b"*") {
        r.headers(OwnedHeaders::new().insert(Header {
            key: "custom",
            value: Some("SECRET_tag"),
        }))
    } else {
        r
    };
    let trace = |h: &rdkafka::message::BorrowedHeaders, body: &[u8]| {
        let values: Vec<_> = h.iter().filter(|v| v.key == "traceparent").collect();
        assert_eq!(values.len(), 1);
        if compressed && body.ends_with(b"*") {
            assert_eq!(h.get(0).key, "custom");
            assert_eq!(h.get(0).value.unwrap(), b"SECRET_tag");
        }
        values[0].value.unwrap().to_vec()
    };
    let delivery = producer.send(r, Duration::from_secs(5)).await.unwrap();
    if auto && compressed && body.ends_with(b"*") {
        // The successful delivery guarantees topic metadata is already available.
        // On synchronous rejection the application regains its original headers.
        let invalid: FutureRecord<'_, str, [u8]> = FutureRecord::to(dest)
            .partition(i32::MAX)
            .payload(body.as_slice())
            .headers(OwnedHeaders::new().insert(Header {
                key: "custom",
                value: Some("SECRET_tag"),
            }));
        let Err((error, returned)) = producer.send_result(invalid) else {
            panic!("invalid partition accepted");
        };
        assert_eq!(
            error.rdkafka_error_code(),
            Some(rdkafka::error::RDKafkaErrorCode::UnknownPartition)
        );
        let original = returned.headers.unwrap();
        assert_eq!(original.count(), 1);
        assert_eq!(original.get(0).key, "custom");
        assert_eq!(original.get(0).value.unwrap(), b"SECRET_tag");
    }
    let batch = std::env::var("KAFKA_BATCH").as_deref() == Ok("1");
    if batch && delivery.offset != 0 {
        assert_eq!(delivery.offset, 1);
        return;
    }
    for _ in 0..2 {
        let consumer: StreamConsumer = cfg.create().unwrap();
        let mut list = TopicPartitionList::new();
        list.add_partition_offset(dest, 0, Offset::Offset(delivery.offset))
            .unwrap();
        consumer.assign(&list).unwrap();
        let msg = consumer.recv().await.unwrap();
        assert_eq!(msg.payload(), Some(body.as_slice()));
        let first = trace(msg.headers().unwrap(), &body);
        assert_eq!(msg.offset(), delivery.offset);
        if batch {
            let second = consumer.recv().await.unwrap();
            assert_eq!(second.offset(), 1);
            assert_ne!(second.payload().unwrap().len(), body.len());
            assert_ne!(
                trace(second.headers().unwrap(), second.payload().unwrap()),
                first
            );
        }
    }
}
#[tokio::main(flavor = "current_thread")]
async fn main() {
    let mode = std::env::args().nth(1).unwrap();
    if mode == "setup" {
        return setup_nats().await;
    }
    if std::env::var("BROKER_CONCURRENT").as_deref() == Ok("1") {
        return concurrent::run(&mode).await;
    }
    let auto = std::env::var("BROKER_AUTO").as_deref() == Ok("1");
    let mut n = None;
    let mut k = None;
    let mut a = None;
    for _ in 1..=if auto { 2 } else { 1 } {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client = tokio::spawn(async move {
            let mut socket = TcpStream::connect(addr).await.unwrap();
            let headers = if auto {
                ""
            } else {
                "traceparent: 00-11111111111111111111111111111111-1111111111111111-01\r\n"
            };
            socket.write_all(format!("GET /orders HTTP/1.1\r\nHost: localhost\r\n{headers}Connection: close\r\n\r\n").as_bytes()).await.unwrap();
            let mut resp = Vec::new();
            socket.read_to_end(&mut resp).await.unwrap();
            assert!(resp.starts_with(b"HTTP/1.1 200"));
        });
        let mode = mode.clone();
        (n, k, a) = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut req = vec![];
            while !req.ends_with(b"\r\n\r\n") {
                let mut buf = [0; 512];
                let n = socket.read(&mut buf).await.unwrap();
                assert!(n > 0);
                req.extend_from_slice(&buf[..n]);
            }
            let body = if auto {
                format!("SECRET_message_for_request_{:08}", std::process::id()).into_bytes()
            } else {
                BODY.to_vec()
            };
            match mode.as_str() {
                "nats" => {
                    if n.is_none() {
                        n = Some(async_nats::connect("127.0.0.1:4222").await.unwrap());
                    }
                    nats(n.as_ref().unwrap().clone(), body, auto).await;
                }
                "rabbitmq" => {
                    if a.is_none() {
                        let conn = lapin::Connection::connect(
                            "amqp://guest:guest@127.0.0.1:5672/%2f",
                            Default::default(),
                        )
                        .await
                        .unwrap();
                        let ch = conn.create_channel().await.unwrap();
                        a = Some((conn, ch));
                    }
                    rabbit(a.as_ref().unwrap().1.clone(), body, auto).await;
                }
                "kafka" => {
                    if k.is_none() {
                        k = Some(
                            rdkafka::ClientConfig::new()
                                .set("bootstrap.servers", "127.0.0.1:9092")
                                .create::<rdkafka::producer::FutureProducer>()
                                .unwrap(),
                        );
                    }
                    kafka(k.as_ref().unwrap().clone(), body, auto, DEST).await;
                }
                _ => panic!(),
            }
            socket
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            (n, k, a)
        })
        .await
        .unwrap();
        client.await.unwrap();
    }
}
