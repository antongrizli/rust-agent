//! Exercise Quinn's public state machine with a virtual clock. No live sockets.
use quinn_proto::{
    Connection, ConnectionHandle, DatagramEvent, Dir, Endpoint, Event, ServerConfig, StreamEvent,
    StreamId,
};
use std::{
    collections::BTreeMap,
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant},
};

struct Peer {
    addr: SocketAddr,
    endpoint: Endpoint,
    connection: Option<(ConnectionHandle, Connection)>,
}

impl Peer {
    fn new(port: u16, server: Option<ServerConfig>) -> Self {
        Self {
            addr: ([127, 0, 0, 1], port).into(),
            endpoint: Endpoint::new(Default::default(), server.map(Arc::new), true, None),
            connection: None,
        }
    }

    fn conn(&mut self) -> &mut Connection {
        &mut self.connection.as_mut().unwrap().1
    }

    fn deliver(&mut self, to: &mut Self, now: Instant, ecn: bool) -> Vec<usize> {
        let (handle, c) = self.connection.as_mut().unwrap();
        while let Some(event) = c.poll_endpoint_events() {
            if let Some(reply) = self.endpoint.handle_event(*handle, event) {
                c.handle_event(reply);
            }
        }
        if c.poll_timeout().is_some_and(|t| t <= now) {
            c.handle_timeout(now);
        }
        let mut buf = Vec::new();
        let mut sizes = Vec::new();
        while let Some(tx) = c.poll_transmit(now, 1, &mut buf) {
            sizes.push(tx.size);
            let mut scratch = Vec::new();
            let marking = if ecn { tx.ecn } else { None };
            match to.endpoint.handle(
                now,
                self.addr,
                None,
                marking,
                (&buf[..tx.size]).into(),
                &mut scratch,
            ) {
                Some(DatagramEvent::NewConnection(incoming)) => {
                    assert!(to.connection.is_none());
                    to.connection = Some(
                        to.endpoint
                            .accept(incoming, now, &mut scratch, None)
                            .unwrap(),
                    );
                }
                Some(DatagramEvent::ConnectionEvent(id, event)) => {
                    assert_eq!(id, to.connection.as_ref().unwrap().0);
                    to.conn().handle_event(event);
                }
                _ => panic!("unexpected datagram disposition"),
            }
            buf.clear();
        }
        sizes
    }

    fn stream_events(&mut self) -> Vec<StreamEvent> {
        let mut events = Vec::new();
        while let Some(event) = self.conn().poll() {
            match event {
                Event::Stream(event) => events.push(event),
                Event::HandshakeDataReady | Event::Connected => {}
                other => panic!("unexpected connection event {other:?}"),
            }
        }
        events
    }

    fn expect_bytes(&mut self, id: StreamId, expected: &[u8]) {
        let mut rx = self.conn().recv_stream(id);
        let mut chunks = rx.read(true).unwrap();
        let data = chunks.next(usize::MAX).unwrap().unwrap();
        assert_eq!(data.offset, 0);
        assert_eq!(&data.bytes[..], expected);
        let _ = chunks.finalize();
    }
}

#[derive(Debug, PartialEq, Eq)]
struct Observation {
    packet: (usize, u64),
    client: Vec<StreamEvent>,
    server: Vec<StreamEvent>,
}

fn response_datagram(frame: &[u8], delay_ms: u64, ecn: bool) -> Observation {
    let (cc, sc) = super::common::configs(true);
    let mut client = Peer::new(40334, None);
    let mut server = Peer::new(4433, Some(sc));
    let start = Instant::now();
    client.connection = Some(
        client
            .endpoint
            .connect(start, cc, server.addr, "localhost")
            .unwrap(),
    );
    let mut now = start;
    let tick = Duration::from_millis(1);
    // Complete the handshake before opening one control stream per side.
    for _ in 0..50 {
        client.deliver(&mut server, now, ecn);
        server.deliver(&mut client, now, ecn);
        now += tick;
    }
    for peer in [&mut client, &mut server] {
        assert!(!peer.conn().is_handshaking());
        let control = peer.conn().streams().open(Dir::Uni).unwrap();
        assert_eq!(
            peer.conn().send_stream(control).write(&[0, 4, 0]).unwrap(),
            3
        );
    }
    let id = client.conn().streams().open(Dir::Bi).unwrap();
    let mut request = client.conn().send_stream(id);
    assert_eq!(request.write(super::GET).unwrap(), super::GET.len());
    request.finish().unwrap();
    for _ in 0..delay_ms {
        client.deliver(&mut server, now, ecn);
        server.deliver(&mut client, now, ecn);
        now += tick;
    }
    assert_eq!(server.conn().streams().accept(Dir::Bi), Some(id));
    server.expect_bytes(id, super::GET);
    for peer in [&mut client, &mut server] {
        let control = peer.conn().streams().accept(Dir::Uni).unwrap();
        peer.expect_bytes(control, &[0, 4, 0]);
        // Exclude the handshake and request from the response observation.
        peer.stream_events();
    }

    let before = server.conn().stats().frame_tx;
    let mut reply = server.conn().send_stream(id);
    assert_eq!(reply.write(frame).unwrap(), frame.len());
    reply.finish().unwrap();
    let sizes = server.deliver(&mut client, now, ecn);
    let after = server.conn().stats().frame_tx;
    assert_eq!(sizes.len(), 1);
    assert_eq!(after.stream - before.stream, 1);
    let mut observation = Observation {
        packet: (sizes[0], after.acks - before.acks),
        client: client.stream_events(),
        server: server.stream_events(),
    };
    assert!(observation.client.contains(&StreamEvent::Readable { id }));
    // Verify the actual delivered bytes independently of the notification.
    client.expect_bytes(id, frame);
    for _ in 0..64 {
        now += tick;
        client.deliver(&mut server, now, ecn);
        server.deliver(&mut client, now, ecn);
        observation.client.extend(client.stream_events());
        observation.server.extend(server.stream_events());
        if observation.server.contains(&StreamEvent::Finished { id }) {
            return observation;
        }
    }
    panic!("no completion after delivery: {observation:?}")
}

#[test]
#[ignore = "requires PAIR_CERT_DIR, run scripts/test-quinn-replay.sh"]
fn ack_bundling_changes_datagram_size_for_every_short_status() {
    for ecn in [false, true] {
        let mut common = BTreeMap::new();
        for (code, status) in [(0xd9, 200), (0xda, 304), (0xdb, 404), (0xdc, 503)] {
            let frame = [1, 3, 0, 0, code];
            let mut observed = BTreeMap::new();
            for delay in 1..=64 {
                let observation = response_datagram(&frame, delay, ecn);
                let key = observation.packet;
                *observed.entry(key).or_insert(0_u32) += 1;
                // Bucket by measured packet and event sequence, never by
                // elapsed time. All four statuses must share a witness.
                let groups: &mut Vec<(Observation, u8)> = common.entry(key).or_default();
                let bit = 1 << (code - 0xd9);
                match groups.iter_mut().find(|(seen, _)| seen == &observation) {
                    Some((_, mask)) => *mask |= bit,
                    None => groups.push((observation, bit)),
                }
            }
            println!("QUINN_ACK ecn={ecn} status={status} (udp_bytes,acks)={observed:?}");
            // These sizes are specific to the pinned Quinn version and this
            // fixture. Allow other sizes and avoid depending on a timer tick.
            assert!(
                observed.contains_key(&(34, 0)),
                "{ecn} {code:#x} {observed:?}"
            );
            let with_ack = if ecn { 43 } else { 40 };
            assert!(
                observed.contains_key(&(with_ack, 1)),
                "{ecn} {code:#x} {observed:?}"
            );
        }
        for key in [(34, 0), (if ecn { 43 } else { 40 }, 1)] {
            let (witness, _) = common[&key]
                .iter()
                .find(|(_, mask)| *mask == 0xf)
                .expect("no identical application-facing events for all four statuses");
            println!("QUINN_EVENTS ecn={ecn} statuses=4 {witness:?}");
        }
    }
}
