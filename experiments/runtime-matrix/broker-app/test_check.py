import unittest

from check import verify


class BrokerTests(unittest.TestCase):
    def setUp(self):
        def span(kind, sid, parent, attrs):
            return dict(name=kind, kind=kind, trace_id="1" * 32, span_id=sid * 16,
                        parent_span_id=parent * 16 if parent else None,
                        status="UNSET", attributes=attrs)

        path = {"url.path": "/orders"}
        attrs = {"messaging.system": "rabbitmq", "messaging.destination.name": "orders.events"}
        key = "messaging.rabbitmq.message.redelivered"
        self.spans = [span("CLIENT", "1", None, path), span("SERVER", "a", "1", path),
                      span("PRODUCER", "2", "a", attrs),
                      span("CONSUMER", "b", "2", {**attrs, key: False}),
                      span("CONSUMER", "c", "2", {**attrs, key: True})]

    def test_delivery(self):
        verify(self.spans, "rabbitmq")
        self.spans[-1]["attributes"]["messaging.rabbitmq.message.redelivered"] = False
        with self.assertRaises(AssertionError):
            verify(self.spans, "rabbitmq")

    def test_wrong_parent(self):
        self.spans[-1]["parent_span_id"] = "a" * 16
        with self.assertRaises(AssertionError):
            verify(self.spans, "rabbitmq")

    def test_duplicate_delivery_id(self):
        self.spans[-1]["span_id"] = self.spans[-2]["span_id"]
        with self.assertRaises(AssertionError):
            verify(self.spans, "rabbitmq")

    def test_shared_producer(self):
        second = []
        for s in self.spans:
            parent = s["parent_span_id"]
            second.append(dict(s, trace_id="e" * 32, span_id="f" + s["span_id"][1:],
                               parent_span_id=("f" + parent[1:]) if parent else None))
        verify(self.spans + second, "rabbitmq", auto=True)
        second[2]["parent_span_id"] = self.spans[1]["span_id"]
        with self.assertRaises(AssertionError):
            verify(self.spans + second, "rabbitmq", auto=True)
