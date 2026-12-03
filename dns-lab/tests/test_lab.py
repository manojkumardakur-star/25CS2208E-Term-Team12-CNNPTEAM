import json
import struct
import time
import unittest
from urllib.error import HTTPError
from urllib.request import ProxyHandler, Request, build_opener

from server import IPS, TTL, Lab, dns_reply, query


class LabTests(unittest.TestCase):
    def wait_for(self, lab, expected):
        deadline = time.monotonic() + 9
        while time.monotonic() < deadline:
            if [node["status"] for node in lab.state.snapshot()["nodes"]] == expected:
                return
            time.sleep(0.05)
        self.fail(lab.state.snapshot())

    def test_network_and_dashboard(self):
        with Lab(0, 0, 0) as lab:
            base = f"http://127.0.0.1:{lab.web_port}"
            opener = build_opener(ProxyHandler({}))

            def http(path, action=False, origin=None, headers=None):
                request_headers = dict(headers or {})
                if origin:
                    request_headers.update({"Origin": origin, "X-DNS-Lab": "dashboard"})
                req = Request(base + path, headers=request_headers, method="POST" if action else "GET")
                try:
                    result = opener.open(req, timeout=3)
                except HTTPError as error:
                    result = error
                with result:
                    body = result.read()
                    if result.headers.get_content_type() == "application/json":
                        body = json.loads(body)
                    return result.code, result.headers, body

            self.assertIn(b"Origin pool", http("/")[2])
            self.assertEqual(http("/app.css")[0], 200)
            self.assertEqual(http("/app.js")[0], 200)
            self.assertEqual(http("/missing")[0], 404)
            self.assertEqual(http("/", headers={"Host": "invalid.test"})[0], 403)
            self.assertEqual(http("/api/origins/2/pause", True, "http://wrong.test")[0], 403)

            self.wait_for(lab, ["up"] * 3)
            for index, expected in enumerate(IPS * 2):
                answer = query(lab.dns_port, tcp=bool(index % 2))
                self.assertEqual((answer["rcode"], answer["ip"], answer["ttl"]),
                                 ("NOERROR", expected, TTL))
                origin_port = lab.state.origins[IPS.index(expected)][1]
                with opener.open(f"http://{expected}:{origin_port}/", timeout=3) as origin:
                    self.assertEqual(json.load(origin)["origin"], IPS.index(expected) + 1)
            self.assertEqual(query(lab.dns_port, "SERVICE.TEST")["rcode"], "NOERROR")
            self.assertEqual(query(lab.dns_port, "absent.test")["rcode"], "NXDOMAIN")
            self.assertEqual(query(lab.dns_port, "outside.example")["rcode"], "REFUSED")
            no_data = query(lab.dns_port, kind=28)
            self.assertEqual((no_data["rcode"], no_data["ip"]), ("NOERROR", None))
            malformed = struct.pack("!6H", 5, 0, 1, 0, 0, 0) + b"\xc0"
            self.assertEqual(struct.unpack_from("!H", dns_reply(malformed, lab.state), 2)[0] & 15, 1)
            self.assertEqual(http("/api/query/udp", True, base)[2]["transport"], "UDP")
            self.assertEqual(http("/api/query/tcp", True, base)[2]["transport"], "TCP")

            self.assertEqual(http("/api/origins/2/pause", True, base)[0], 202)
            self.wait_for(lab, ["up", "down", "up"])
            self.assertEqual({query(lab.dns_port)["ip"] for _ in range(6)}, {IPS[0], IPS[2]})
            for node in (1, 3):
                self.assertEqual(http(f"/api/origins/{node}/pause", True, base)[0], 202)
            self.wait_for(lab, ["down"] * 3)
            self.assertEqual(query(lab.dns_port)["rcode"], "SERVFAIL")
            for node in (1, 2, 3):
                self.assertEqual(http(f"/api/origins/{node}/restore", True, base)[0], 202)
            self.wait_for(lab, ["up"] * 3)
            self.assertEqual({query(lab.dns_port)["ip"] for _ in range(6)}, set(IPS))

            snapshot = http("/api/status")[2]
            self.assertEqual([node["status"] for node in snapshot["nodes"]], ["up"] * 3)
            self.assertEqual(snapshot["queries"], sum(node["answers"] for node in snapshot["nodes"]) + 1)
            self.assertGreaterEqual(len(snapshot["events"]), 9)

            for _ in range(4):
                self.assertEqual(http("/api/query/udp", True, base)[0], 200)
            status, headers, _ = http("/api/query/udp", True, base)
            self.assertEqual(status, 429)
            self.assertGreater(int(headers["Retry-After"]), 0)

            for _ in range(59):
                self.assertEqual(http("/api/status")[0], 200)
            status, headers, _ = http("/api/status")
            self.assertEqual(status, 429)
            self.assertGreater(int(headers["Retry-After"]), 0)


if __name__ == "__main__":
    unittest.main()
