import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from verify import assert_http, load


def verify(spans, system, auto=False):
    traces = {s["trace_id"] for s in spans}
    assert len(traces) == (2 if auto else 1)
    assert len({s["span_id"] for s in spans}) == len(spans)
    for trace in traces:
        verify_tree([s for s in spans if s["trace_id"] == trace], system, auto)


def verify_tree(spans, system, auto):
    server, client = assert_http(spans, "/orders")
    assert not client.get("parent_span_id")
    assert len(spans) == len({s["span_id"] for s in spans}) == 5
    producer, = [s for s in spans if s["kind"] == "PRODUCER"]
    assert producer["parent_span_id"] == server["span_id"]
    if not auto:
        assert producer["span_id"] == "2" * 16
        assert server["trace_id"] == "1" * 32
    assert producer["span_id"] != "0" * 16
    consumers = [s for s in spans if s["kind"] == "CONSUMER"]
    assert len(consumers) == 2
    if system == "rabbitmq":
        assert [s["attributes"]["messaging.rabbitmq.message.redelivered"]
                for s in consumers] == [False, True]
    for s in consumers:
        assert s["parent_span_id"] == producer["span_id"]
    for s in [producer, *consumers]:
        assert s["trace_id"] == server["trace_id"]
        assert s["attributes"]["messaging.system"] == system
        assert s["attributes"]["messaging.destination.name"] == "orders.events"
        assert s["status"] != "ERROR"


if __name__ == "__main__":
    spans, _ = load("broker-app")
    for s in spans:
        print(s["kind"], s["name"], s["trace_id"], s["span_id"], s.get("parent_span_id"))
    if os.getenv("BROKER_CONCURRENT") == "1":
        count = 2 if sys.argv[1] == "kafka" else 1
        assert len(spans) == 2 * (3 + count)
        assert len({s["trace_id"] for s in spans}) == 2
        assert len({s["span_id"] for s in spans}) == len(spans)
        for dest in ("orders.alpha", "orders.beta"):
            server, client = assert_http(spans, "/" + dest)
            assert not client.get("parent_span_id")
            messages = [s for s in spans if s["attributes"].get("messaging.destination.name") == dest]
            if os.getenv("KAFKA_BATCH")=="1":
                size = 35 if dest=="orders.alpha" else 36
                messages = [s for s in spans if s["attributes"].get("messaging.message.body.size")==size]
                assert all(s["attributes"]["messaging.destination.name"]=="orders.events" for s in messages)
                assert all(s["attributes"]["messaging.kafka.batch.record_count"]==2
                           and s["attributes"]["messaging.kafka.batch.compression"]==os.getenv("KAFKA_CODEC","none")
                           for s in messages if s["kind"]=="CONSUMER")
            producer, = [s for s in messages if s["kind"] == "PRODUCER"]
            assert producer["parent_span_id"] == server["span_id"]
            assert len(messages) == count + 1
            for s in messages:
                assert s["trace_id"] == server["trace_id"] and s["status"] != "ERROR"
                if s != producer:
                    assert s["kind"] == "CONSUMER" and s["parent_span_id"] == producer["span_id"]
    else:
        verify(spans, sys.argv[1], os.getenv("BROKER_AUTO") == "1")
    print("PASS", sys.argv[1])
