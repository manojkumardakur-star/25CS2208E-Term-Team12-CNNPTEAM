"""Loopback-only DNS round robin and HTTP availability lab."""
import argparse
import errno
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import math
import os
from pathlib import Path
import socket
import socketserver
import struct
from threading import Event, Lock, Thread
import time
from urllib.request import ProxyHandler, build_opener

HOST = "127.0.0.1"
NAME = "service.test"
IPS = ("127.0.0.2", "127.0.0.3", "127.0.0.4")
TTL = 5
PROBE_INTERVAL = 2
PROBE_TIMEOUT = 0.7
THRESHOLD = 2
API_WINDOW = 60
READ_LIMIT = 60
ACTION_LIMIT = 12
WEB = Path(__file__).resolve().parent / "web"


def timestamp():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class State:
    def __init__(self, origins):
        self.lock = Lock()
        self.origins = origins
        self.nodes = [
            dict(id=i + 1, ip=ip, status="pending", enabled=True, streak=0,
                 last_result=None, latency=None, checked=None, answers=0)
            for i, ip in enumerate(IPS)
        ]
        self.cursor = 0
        self.queries = 0
        self.events = deque(maxlen=30)
        self.rates = {False: deque(), True: deque()}

    def record(self, index, healthy, latency):
        status = "up" if healthy else "down"
        with self.lock:
            node = self.nodes[index]
            node["streak"] = node["streak"] + 1 if node["last_result"] == healthy else 1
            node.update(last_result=healthy, latency=latency, checked=timestamp())
            if node["streak"] >= THRESHOLD and node["status"] != status:
                node["status"] = status
                self.events.appendleft(dict(at=node["checked"], node=node["id"], status=status))

    def choose(self):
        with self.lock:
            self.queries += 1
            for offset in range(len(self.nodes)):
                index = (self.cursor + offset) % len(self.nodes)
                node = self.nodes[index]
                if node["status"] == "up":
                    self.cursor = (index + 1) % len(self.nodes)
                    node["answers"] += 1
                    return node["ip"]
        return None

    def snapshot(self):
        with self.lock:
            return dict(nodes=[{**node, "port": self.origins[i][1]}
                               for i, node in enumerate(self.nodes)],
                        events=list(self.events), queries=self.queries,
                        domain=NAME, ttl=TTL, probeInterval=PROBE_INTERVAL)

    def retry_after(self, action):
        # All dashboard clients are local and share these rolling budgets.
        with self.lock:
            now = time.monotonic()
            queue = self.rates[action]
            while queue and now - queue[0] >= API_WINDOW:
                queue.popleft()
            if len(queue) >= (ACTION_LIMIT if action else READ_LIMIT):
                return max(1, math.ceil(API_WINDOW - (now - queue[0])))
            queue.append(now)
            return 0


def dns_reply(packet, state):
    if len(packet) < 12:
        return b""
    ident, flags, qd, an, ns, _ = struct.unpack_from("!6H", packet)
    if flags & 0x8000:
        return b""
    opcode = flags & 0x7800

    def reply(code, question=b"", answer=b"", authoritative=False):
        response_flags = 0x8000 | opcode | (flags & 0x0100) | code
        if authoritative:
            response_flags |= 0x0400
        return struct.pack("!6H", ident, response_flags, bool(question), bool(answer), 0, 0) + question + answer

    if opcode:
        return reply(4)
    if qd != 1 or an or ns:
        return reply(1)
    pos = 12
    labels = []
    try:
        while True:
            length = packet[pos]
            pos += 1
            if length == 0:
                break
            # This lab accepts a standard, uncompressed single question.
            if length > 63 or pos + length >= len(packet) or pos + length > 266:
                return reply(1)
            labels.append(packet[pos:pos + length].decode("ascii"))
            pos += length
        if pos > 267:
            return reply(1)
        kind, klass = struct.unpack_from("!HH", packet, pos)
    except (IndexError, UnicodeError, struct.error):
        return reply(1)
    question = packet[12:pos + 4]
    if klass != 1 or [label.lower() for label in labels[-1:]] != ["test"]:
        return reply(5, question)
    if ".".join(labels).lower() != NAME:
        return reply(3, question, authoritative=True)
    if kind != 1:
        return reply(0, question, authoritative=True)
    ip = state.choose()
    if not ip:
        return reply(2, question)
    answer = struct.pack("!HHHIH", 0xC00C, 1, 1, TTL, 4) + socket.inet_aton(ip)
    return reply(0, question, answer, authoritative=True)


class UDP(socketserver.BaseRequestHandler):
    def handle(self):
        packet, sock = self.request
        result = dns_reply(packet, self.server.state)
        if result:
            sock.sendto(result, self.client_address)


class TCP(socketserver.StreamRequestHandler):
    def handle(self):
        self.request.settimeout(2)
        try:
            while True:
                header = self.rfile.read(2)
                if len(header) != 2:
                    return
                size = struct.unpack("!H", header)[0]
                packet = self.rfile.read(size)
                if len(packet) != size:
                    return
                result = dns_reply(packet, self.server.state)
                if not result:
                    return
                self.wfile.write(struct.pack("!H", len(result)) + result)
        except (TimeoutError, ConnectionError):
            return


class DNSTCP(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def query(port, name=NAME, kind=1, tcp=False):
    """Send a real local DNS packet and decode this lab's single-A response."""
    labels = [part.encode("ascii") for part in name.rstrip(".").split(".")]
    if any(not 1 <= len(label) <= 63 for label in labels):
        raise ValueError("Invalid DNS label length")
    question = b"".join(bytes([len(label)]) + label for label in labels) + b"\0" + struct.pack("!HH", kind, 1)
    ident = int.from_bytes(os.urandom(2), "big")
    packet = struct.pack("!6H", ident, 0x0100, 1, 0, 0, 0) + question
    if tcp:
        with socket.create_connection((HOST, port), timeout=2) as sock, sock.makefile("rb") as reader:
            sock.sendall(struct.pack("!H", len(packet)) + packet)
            size = struct.unpack("!H", reader.read(2))[0]
            response = reader.read(size)
    else:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(2)
            sock.connect((HOST, port))
            sock.send(packet)
            response = sock.recv(512)
    response_id, flags, qd, answers, _, _ = struct.unpack_from("!6H", response)
    if response_id != ident or flags & 0x8000 == 0 or qd != 1:
        raise ValueError("Mismatched DNS response")
    result = dict(name=name, transport="TCP" if tcp else "UDP",
                  rcode={0: "NOERROR", 2: "SERVFAIL", 3: "NXDOMAIN", 5: "REFUSED"}.get(flags & 15, flags & 15),
                  ip=None, ttl=None)
    if answers:
        _, rrtype, rrclass, ttl, size = struct.unpack_from("!HHHIH", response, 12 + len(question))
        if answers != 1 or (rrtype, rrclass, size) != (1, 1, 4):
            raise ValueError("Unexpected answer")
        result.update(ip=socket.inet_ntoa(response[-4:]), ttl=ttl)
    return result


class Handler(BaseHTTPRequestHandler):
    def setup(self):
        self.request.settimeout(4)
        super().setup()

    def log_message(self, *_):
        pass

    def send(self, status, mime, data, retry=0):
        self.send_response(status)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'; base-uri 'none'")
        if retry:
            self.send_header("Retry-After", str(retry))
        self.end_headers()
        self.wfile.write(data)

    def json(self, status, data, retry=0):
        self.send(status, "application/json", json.dumps(data).encode(), retry)

    def allowed(self, action=False):
        retry = self.server.state.retry_after(action)
        if retry:
            self.json(429, {"error": "Rate limit reached"}, retry)
        return not retry


class Origin(Handler):
    def do_GET(self):
        if self.path not in ("/", "/health"):
            self.json(404, {"error": "Unknown route"})
            return
        with self.server.state.lock:
            node = self.server.state.nodes[self.server.index]
            ready = node["enabled"]
        self.json(200 if ready else 503, {"origin": self.server.index + 1, "ready": ready})


class Dashboard(Handler):
    def valid_host(self):
        if self.headers.get("Host") == self.server.authority:
            return True
        self.json(403, {"error": "Use the dashboard's 127.0.0.1 URL"})
        return False

    def do_GET(self):
        if not self.valid_host():
            return
        if self.path == "/api/status":
            if self.allowed():
                self.json(200, self.server.state.snapshot())
            return
        files = {"/": ("index.html", "text/html"), "/app.css": ("app.css", "text/css"),
                 "/app.js": ("app.js", "text/javascript")}
        if self.path in files:
            name, mime = files[self.path]
            self.send(200, mime + "; charset=utf-8", (WEB / name).read_bytes())
        else:
            self.json(404, {"error": "Unknown route"})

    def do_POST(self):
        if not self.valid_host():
            return
        if (self.headers.get("Origin") != "http://" + self.server.authority or
                self.headers.get("X-DNS-Lab") != "dashboard"):
            self.json(403, {"error": "Local dashboard actions only"})
            return
        if not self.allowed(action=True):
            return
        if self.path in ("/api/query/udp", "/api/query/tcp"):
            try:
                self.json(200, query(self.server.dns_port, tcp=self.path.endswith("tcp")))
            except (OSError, ValueError, struct.error):
                self.json(502, {"error": "DNS listener did not return a usable response"})
            return
        parts = self.path.split("/")
        if len(parts) == 5 and parts[1:3] == ["api", "origins"] and parts[3] in ("1", "2", "3") and parts[4] in ("pause", "restore"):
            with self.server.state.lock:
                self.server.state.nodes[int(parts[3]) - 1]["enabled"] = parts[4] == "restore"
            self.json(202, {"message": "Origin updated. Waiting for two matching probes."})
            return
        self.json(404, {"error": "Unknown route"})


def monitor(state, stop):
    def probe(index, origin):
        begin = time.monotonic()
        ip, port = origin
        try:
            opener = build_opener(ProxyHandler({}))
            with opener.open(f"http://{ip}:{port}/health", timeout=PROBE_TIMEOUT) as reply:
                healthy = reply.status == 200
        except OSError:
            healthy = False
        state.record(index, healthy, round((time.monotonic() - begin) * 1000, 1))

    with ThreadPoolExecutor(max_workers=len(IPS)) as pool:
        while not stop.is_set():
            started = time.monotonic()
            list(pool.map(probe, range(len(IPS)), state.origins))
            stop.wait(max(0, PROBE_INTERVAL - (time.monotonic() - started)))


class Lab:
    def __init__(self, web_port, dns_port, origin_port):
        self.ports = web_port, dns_port, origin_port

    def __enter__(self):
        web_port, dns_port, origin_port = self.ports
        with ExitStack() as stack:
            origins = [stack.enter_context(ThreadingHTTPServer((ip, origin_port), Origin)) for ip in IPS]
            self.dashboard = stack.enter_context(ThreadingHTTPServer((HOST, web_port), Dashboard))
            attempts = 32 if dns_port == 0 else 1
            for attempt in range(attempts):
                with ExitStack() as listeners:
                    tcp = listeners.enter_context(DNSTCP((HOST, dns_port), TCP))
                    self.dns_port = tcp.server_address[1]
                    try:
                        udp = listeners.enter_context(socketserver.UDPServer((HOST, self.dns_port), UDP))
                    except OSError as error:
                        retryable = (
                            error.errno in (errno.EADDRINUSE, errno.EACCES)
                            or getattr(error, "winerror", None) in (10013, 10048)
                        )
                        if not retryable or attempt + 1 == attempts:
                            raise
                        continue
                    stack.enter_context(listeners.pop_all())
                    break
            self.state = State([server.server_address for server in origins])
            self.web_port = self.dashboard.server_address[1]
            self.dashboard.authority = f"{HOST}:{self.web_port}"
            self.dashboard.dns_port = self.dns_port
            for index, server in enumerate(origins):
                server.index = index
            for server in [*origins, self.dashboard, tcp, udp]:
                server.state = self.state
                thread = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)
                thread.start()
                stack.callback(server.shutdown)
            stop = Event()
            observer = Thread(target=monitor, args=(self.state, stop), daemon=True)
            observer.start()

            def stop_monitor():
                stop.set()
                observer.join()

            stack.callback(stop_monitor)
            self.resources = stack.pop_all()
        return self

    def __exit__(self, *exc):
        self.resources.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--web", type=int, default=8080)
    parser.add_argument("--dns", type=int, default=5053)
    parser.add_argument("--origin", type=int, default=8090)
    parser.add_argument("--query", action="store_true")
    parser.add_argument("--tcp", action="store_true")
    parser.add_argument("--name", default=NAME)
    args = parser.parse_args()
    if args.query:
        print(json.dumps(query(args.dns, name=args.name, tcp=args.tcp), indent=2))
        return
    try:
        with Lab(args.web, args.dns, args.origin) as lab:
            print(f"Dashboard http://{HOST}:{lab.web_port} | DNS {HOST}:{lab.dns_port} (UDP/TCP)", flush=True)
            Event().wait()
    except KeyboardInterrupt:
        pass
    except OSError as error:
        parser.exit(1, f"Could not bind loopback listeners: {error}\n")


if __name__ == "__main__":
    main()
