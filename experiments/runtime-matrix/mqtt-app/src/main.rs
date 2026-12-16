include!("../../request_driver.rs");
use rumqttc::{AsyncClient, Event, Incoming, MqttOptions, QoS};
async fn exercise() {
    exercise_v4().await;
    v5::exercise_v5().await;
}
async fn exercise_v4() {
    let tls = std::env::var("DATA_TLS").as_deref() == Ok("1");
    let mut options = MqttOptions::new("matrix", "127.0.0.1", if tls { 1884 } else { 1883 });
    if tls {
        options.set_transport(rumqttc::Transport::Tls(rumqttc::TlsConfiguration::Native));
    }
    options.set_credentials("fixture", "SECRET_login");
    let (client, mut events) = AsyncClient::new(options, 8);
    client
        .subscribe("orders/events", QoS::ExactlyOnce)
        .await
        .unwrap();
    while !matches!(
        events.poll().await.unwrap(),
        Event::Incoming(Incoming::SubAck(_))
    ) {}
    for qos in [QoS::AtMostOnce, QoS::AtLeastOnce, QoS::ExactlyOnce] {
        client
            .publish("orders/events", qos, false, "SECRET_payload")
            .await
            .unwrap();
        let mut ack = qos == QoS::AtMostOnce;
        let mut delivered = false;
        let mut completed = qos != QoS::ExactlyOnce;
        while !(ack && delivered && completed) {
            match events.poll().await.unwrap() {
                Event::Incoming(Incoming::Publish(msg)) => {
                    assert_eq!(&msg.payload[..], b"SECRET_payload");
                    assert_eq!(msg.qos, qos);
                    delivered = true;
                }
                Event::Incoming(Incoming::PubAck(_) | Incoming::PubComp(_)) => ack = true,
                Event::Outgoing(rumqttc::Outgoing::PubComp(_)) => completed = true,
                _ => (),
            }
        }
    }
    client.disconnect().await.unwrap();
    while !matches!(
        events.poll().await.unwrap(),
        Event::Outgoing(rumqttc::Outgoing::Disconnect)
    ) {}
}

mod v5 {
    use rumqttc::v5::{AsyncClient, Event, Incoming, MqttOptions, mqttbytes::QoS};
    pub async fn exercise_v5() {
        let tls = std::env::var("DATA_TLS").as_deref() == Ok("1");
        let mut options = MqttOptions::new("matrix", "127.0.0.1", if tls { 1884 } else { 1883 });
        if tls {
            options.set_transport(rumqttc::Transport::Tls(rumqttc::TlsConfiguration::Native));
        }
        options.set_credentials("fixture", "SECRET_login");
        let (client, mut events) = AsyncClient::new(options, 8);
        client
            .subscribe("orders/events", QoS::ExactlyOnce)
            .await
            .unwrap();
        while !matches!(
            events.poll().await.unwrap(),
            Event::Incoming(Incoming::SubAck(_))
        ) {}
        for qos in [QoS::AtMostOnce, QoS::AtLeastOnce, QoS::ExactlyOnce] {
            client
                .publish("orders/events", qos, false, "SECRET_payload")
                .await
                .unwrap();
            let mut ack = qos == QoS::AtMostOnce;
            let mut delivered = false;
            let mut completed = qos != QoS::ExactlyOnce;
            while !(ack && delivered && completed) {
                match events.poll().await.unwrap() {
                    Event::Incoming(Incoming::Publish(msg)) => {
                        assert_eq!(&msg.payload[..], b"SECRET_payload");
                        assert_eq!(msg.qos, qos);
                        delivered = true;
                    }
                    Event::Incoming(Incoming::PubAck(_) | Incoming::PubComp(_)) => ack = true,
                    Event::Outgoing(rumqttc::Outgoing::PubComp(_)) => completed = true,
                    _ => (),
                }
            }
        }
        client.disconnect().await.unwrap();
        while !matches!(
            events.poll().await.unwrap(),
            Event::Outgoing(rumqttc::Outgoing::Disconnect)
        ) {}
    }
}
