import unittest

from scripts.e2e.check_h3_edge import compare


class GatewayChecks(unittest.TestCase):
    def setUp(self):
        self.edge, self.backend = [], []
        for lane in range(1, 17):
            trace, parent = f"{(lane - 1) // 4 + 1:032x}", f"{lane:016x}"
            status = 200 if lane % 2 == 0 else 503
            self.edge.append(dict(protocol="h3", cipher="TLS_AES_128_GCM_SHA256",
                                  traceparent=f"00-{trace}-{parent}-01", status=status, seconds=.015))
            self.backend.append(dict(kind="SERVER", trace_id=trace, parent_span_id=parent,
                                     span_id=f"{lane+16:016x}", duration_ns=12000000,
                                     attributes={"network.protocol.version": "1.1",
                                                 "url.path": f"/hop/{lane}/{0 if status == 200 else 3}",
                                                 "http.response.status_code": status}))

    def test_reverse_order(self):
        self.assertEqual(len(compare(self.edge, reversed(self.backend))), 16)

    def test_wrong_parent_inside_one_trace(self):
        self.backend[0]["parent_span_id"] = self.backend[2]["parent_span_id"]
        with self.assertRaises(AssertionError):
            compare(self.edge, self.backend)

    def test_duplicate_and_missing(self):
        with self.assertRaises(AssertionError):
            compare(self.edge + self.edge[:1], self.backend)
        with self.assertRaises(AssertionError):
            compare(self.edge, self.backend[:-1])

    def test_reject_wrong_cipher_or_status(self):
        for field, value in [("cipher", "other"), ("status", 404)]:
            with self.assertRaises(AssertionError):
                compare([{**self.edge[0], field: value}] + self.edge[1:], self.backend)
