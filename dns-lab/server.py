"""Loopback-only DNS round robin and HTTP availability lab."""
import argparse
import errno
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from datetime import datetime, timezone
import json
import math
import os
from pathlib import Path
import socket
import socketserver
import struct
from threading import Event, Lock, Thread
import time
from urllib.error import HTTPError
from urllib.request import ProxyHandler, build_opener

from dnslib import A, CLASS, QTYPE, RCODE, DNSBuffer, DNSError, DNSHeader, DNSQuestion, DNSRecord, RR
from flask import Flask, Response, request
from werkzeug.serving import WSGIRequestHandler, make_server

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
    header = DNSHeader.parse(DNSBuffer(packet))
    if header.qr:
        return b""

    def reply(code, question=None, authoritative=False, ip=None):
        result = DNSRecord(DNSHeader(id=header.id, qr=1, opcode=header.opcode,
                                     rd=header.rd, ra=0, aa=int(authoritative), rcode=code))
        if question is not None:
            result.add_question(question)
        if ip is not None:
            result.add_answer(RR(question.qname, QTYPE.A, CLASS.IN, TTL, A(ip)))
        return result.pack()

    if header.opcode:
        return reply(RCODE.NOTIMP)
    if header.q != 1 or header.a or header.auth:
        return reply(RCODE.FORMERR)
    try:
        question = DNSRecord.parse(packet).q
    except DNSError:
        return reply(RCODE.FORMERR)
    labels = tuple(label.lower() for label in question.qname.label)
    if question.qclass != CLASS.IN or labels[-1:] != (b"test",):
        return reply(RCODE.REFUSED, question)
    if labels != tuple(label.encode("ascii") for label in NAME.split(".")):
        return reply(RCODE.NXDOMAIN, question, authoritative=True)
    if question.qtype != QTYPE.A:
        return reply(RCODE.NOERROR, question, authoritative=True)
    ip = state.choose()
    if not ip:
        return reply(RCODE.SERVFAIL, question)
    return reply(RCODE.NOERROR, question, authoritative=True, ip=ip)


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
    ident = int.from_bytes(os.urandom(2), "big")
    question = DNSQuestion(name, kind, CLASS.IN)
    packet = DNSRecord(DNSHeader(id=ident, rd=1), q=question).pack()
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
    reply = DNSRecord.parse(response)
    if (reply.header.id != ident or not reply.header.qr or len(reply.questions) != 1
            or reply.q != question):
        raise ValueError("Mismatched DNS response")
    code = reply.header.rcode
    result = dict(name=name, transport="TCP" if tcp else "UDP",
                  rcode={0: "NOERROR", 2: "SERVFAIL", 3: "NXDOMAIN", 5: "REFUSED"}.get(code, code),
                  ip=None, ttl=None)
    if reply.rr:
        answer = reply.rr[0]
        if len(reply.rr) != 1 or (answer.rtype, answer.rclass) != (QTYPE.A, CLASS.IN):
            raise ValueError("Unexpected answer")
        result.update(ip=str(answer.rdata), ttl=answer.ttl)
    return result


class QuietHTTPHandler(WSGIRequestHandler):
    def setup(self):
        self.request.settimeout(4)
        super().setup()

    def log(self, *_):
        pass


def create_http_app(state, origin_index=None, dns_port=None):
    app = Flask(__name__, static_folder=None)

    @app.after_request
    def response_headers(response):
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Content-Security-Policy"] = "default-src 'self'; frame-ancestors 'none'; base-uri 'none'"
        return response

    @app.errorhandler(404)
    def unknown_route(_error):
        return {"error": "Unknown route"}, 404

    if origin_index is not None:
        @app.get("/")
        @app.get("/health")
        def health():
            with state.lock:
                ready = state.nodes[origin_index]["enabled"]
            return {"origin": origin_index + 1, "ready": ready}, 200 if ready else 503

        return app

    @app.before_request
    def dashboard_access():
        authority = app.config["LAB_AUTHORITY"]
        if request.headers.get("Host") != authority:
            return {"error": "Use the dashboard's 127.0.0.1 URL"}, 403
        if request.method == "POST":
            if (request.headers.get("Origin") != "http://" + authority or
                    request.headers.get("X-DNS-Lab") != "dashboard"):
                return {"error": "Local dashboard actions only"}, 403
        if request.method == "POST" or request.path == "/api/status":
            retry = state.retry_after(request.method == "POST")
            if retry:
                return {"error": "Rate limit reached"}, 429, {"Retry-After": str(retry)}

    @app.get("/")
    @app.get("/app.css")
    @app.get("/app.js")
    def dashboard_file():
        name, mime = {
            "/": ("index.html", "text/html"),
            "/app.css": ("app.css", "text/css"),
            "/app.js": ("app.js", "text/javascript"),
        }[request.path]
        return Response((WEB / name).read_bytes(), content_type=mime + "; charset=utf-8")

    @app.get("/api/status")
    def status():
        return state.snapshot()

    @app.post("/api/query/<transport>")
    def lookup(transport):
        if transport not in ("udp", "tcp"):
            return {"error": "Unknown route"}, 404
        try:
            return query(dns_port, tcp=transport == "tcp")
        except (OSError, ValueError, struct.error, DNSError):
            return {"error": "DNS listener did not return a usable response"}, 502

    @app.post("/api/origins/<node>/<action>")
    def update_origin(node, action):
        if node not in ("1", "2", "3") or action not in ("pause", "restore"):
            return {"error": "Unknown route"}, 404
        with state.lock:
            state.nodes[int(node) - 1]["enabled"] = action == "restore"
        return {"message": "Origin updated. Waiting for two matching probes."}, 202

    return app


def monitor(state, stop):
    def probe(index, origin):
        begin = time.monotonic()
        ip, port = origin
        try:
            opener = build_opener(ProxyHandler({}))
            with opener.open(f"http://{ip}:{port}/health", timeout=PROBE_TIMEOUT) as reply:
                healthy = reply.status == 200
        except HTTPError as error:
            error.close()
            healthy = False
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
            self.state = State([])
            origins = []
            for index, ip in enumerate(IPS):
                app = create_http_app(self.state, origin_index=index)
                origin = make_server(ip, origin_port, app, threaded=True, request_handler=QuietHTTPHandler)
                origins.append(stack.enter_context(origin))
            self.state.origins = [server.server_address for server in origins]

            dashboard_app = create_http_app(self.state, dns_port=self.dns_port)
            self.dashboard = stack.enter_context(make_server(
                HOST, web_port, dashboard_app, threaded=True, request_handler=QuietHTTPHandler))
            self.web_port = self.dashboard.server_address[1]
            dashboard_app.config["LAB_AUTHORITY"] = f"{HOST}:{self.web_port}"
            tcp.state = udp.state = self.state
            for server in [*origins, self.dashboard, tcp, udp]:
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
