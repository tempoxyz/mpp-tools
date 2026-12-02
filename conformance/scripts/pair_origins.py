"""Origins the pair runner puts in front of a server adapter.

Server adapters listen on plain HTTP at 127.0.0.1. A scenario whose
`transport` is `http` or `https` reaches its server through a reverse proxy
the runner starts at a non-loopback address of this machine instead:

- http: plain HTTP. The proxy drops Forwarded and X-Forwarded-* request
  headers, so the server sees an unencrypted request to a host that is not
  loopback.
- https: TLS 1.2 or later with a certificate for that address, signed by a
  test CA the runner creates for the run. The proxy terminates TLS and sets
  X-Forwarded-Proto: https, as a TLS-terminating proxy in front of a server
  does. Adapters trust the CA through ca_env().
"""

from __future__ import annotations

import http.client
import http.server
import secrets
import socket
import ssl
import subprocess
import tempfile
import threading
from dataclasses import dataclass
from typing import Any
from pathlib import Path


# Headers a proxy must not pass on, and the forwarding headers it sets itself
# rather than trusting from the client.
HOP_BY_HOP = frozenset(
    {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailer", "transfer-encoding", "upgrade"}
)
FORWARDING = frozenset({"forwarded", "x-forwarded-for", "x-forwarded-host", "x-forwarded-proto", "x-forwarded-port"})


class OriginUnavailable(Exception):
    """This machine cannot serve the origin a scenario needs, such as without a non-loopback IPv4 address."""


def non_loopback_address() -> str:
    """An IPv4 address of this machine outside 127.0.0.0/8 that it can listen on."""
    candidates: list[str] = []
    # Connecting a UDP socket sends nothing; it only picks the outbound interface.
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        try:
            probe.connect(("192.0.2.1", 9))
            candidates.append(probe.getsockname()[0])
        except OSError:
            pass
    try:
        candidates.extend(str(info[4][0]) for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET))
    except OSError:
        pass
    for address in candidates:
        if address.startswith("127.") or address == "0.0.0.0":
            continue
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
            try:
                listener.bind((address, 0))
            except OSError:
                continue
        return address
    raise OriginUnavailable("no non-loopback IPv4 address to serve a plain HTTP or TLS origin on")


@dataclass(frozen=True)
class TestCa:
    """A test CA and a server certificate it signed for one address, as PEM files."""

    ca_file: Path
    cert_file: Path
    key_file: Path


_ca_lock = threading.Lock()
_ca: dict[str, TestCa] = {}


def test_ca(address: str) -> TestCa:
    """The run's test CA and a certificate for address, created with openssl on first use."""
    with _ca_lock:
        if address not in _ca:
            directory = Path(tempfile.mkdtemp(prefix="mpp-pairs-tls-"))
            ca_key, ca_file = directory / "ca.key", directory / "ca.pem"
            key_file, csr, cert_file = directory / "server.key", directory / "server.csr", directory / "server.pem"
            extensions = directory / "server.ext"
            extensions.write_text(
                f"subjectAltName=IP:{address}\nbasicConstraints=CA:FALSE\n"
                "keyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n",
                encoding="utf-8",
            )
            commands: list[list[str | Path]] = [
                ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", ca_key, "-out", ca_file,
                 "-days", "2", "-subj", "/CN=MPP pair conformance test CA",
                 "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign"],
                ["openssl", "req", "-newkey", "rsa:2048", "-nodes", "-keyout", key_file, "-out", csr, "-subj", f"/CN={address}"],
                ["openssl", "x509", "-req", "-in", csr, "-CA", ca_file, "-CAkey", ca_key, "-CAcreateserial",
                 "-out", cert_file, "-days", "2", "-extfile", extensions],
            ]
            for command in commands:
                result = subprocess.run([str(part) for part in command], capture_output=True, text=True)
                if result.returncode != 0:
                    raise OriginUnavailable(f"openssl failed: {result.stderr.strip()}")
            _ca[address] = TestCa(ca_file, cert_file, key_file)
        return _ca[address]


def ca_env(ca: TestCa) -> dict[str, str]:
    """Environment variables that make each adapter's HTTP client trust the test CA.

    Node adds NODE_EXTRA_CA_CERTS to its bundled roots. OpenSSL-based clients
    (Python's ssl, Ruby), Go on Linux and rustls-native-certs read
    SSL_CERT_FILE, and requests-based clients read REQUESTS_CA_BUNDLE.
    """
    path = str(ca.ca_file)
    return {"NODE_EXTRA_CA_CERTS": path, "SSL_CERT_FILE": path, "REQUESTS_CA_BUNDLE": path}


def client_ssl_context(ca: TestCa) -> ssl.SSLContext:
    """An SSL context that trusts only the test CA, for the runner's own requests."""
    return ssl.create_default_context(cafile=str(ca.ca_file))


# How long a connection may take to finish its TLS handshake, or sit idle
# between requests, before the proxy drops it.
CONNECTION_TIMEOUT = 10


class ProxyOrigin:
    """A reverse proxy at a non-loopback address in front of a server adapter on 127.0.0.1.

    It forwards only requests under the URL that begin() returned last, so the
    requests it records for a step are the ones sent to that step's URL, never
    those of another peer that reaches the address.
    """

    def __init__(self, upstream_port: int, address: str, tls: TestCa | None = None):
        origin = self
        # The server adapter's port; a restarted server gets a new one.
        self.upstream_port = upstream_port
        # The current step's path prefix, and each request that arrived under it:
        # its response status (502 until the upstream answers) and request
        # headers, until take().
        self.prefix: str | None = None
        self.requests: list[list[Any]] = []
        self.lock = threading.Lock()
        self.connections: set[socket.socket] = set()

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            timeout = CONNECTION_TIMEOUT

            def log_message(self, format: str, *args: object) -> None:
                return

            def forward(self) -> None:
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length) if length else None
                with origin.lock:
                    prefix = origin.prefix
                if prefix is None or not (self.path == prefix or self.path.startswith(prefix + "/") or self.path.startswith(prefix + "?")):
                    self.send_error(404)
                    return
                path = self.path[len(prefix) :] or "/"
                if not path.startswith("/"):
                    path = "/" + path
                # Recorded on arrival, so a request whose upstream fails still counts.
                entry = origin.record(prefix, dict(self.headers.items()))
                upstream = http.client.HTTPConnection("127.0.0.1", origin.upstream_port, timeout=30)
                try:
                    try:
                        # Host passes through, so the server sees the origin the client used.
                        upstream.putrequest(self.command, path, skip_host=True, skip_accept_encoding=True)
                        for name, value in self.headers.items():
                            lower = name.lower()
                            if lower in HOP_BY_HOP or lower in FORWARDING or lower == "content-length":
                                continue
                            upstream.putheader(name, value)
                        if tls is not None:
                            upstream.putheader("X-Forwarded-Proto", "https")
                        if body is not None:
                            upstream.putheader("Content-Length", str(len(body)))
                        upstream.endheaders(body)
                        response = upstream.getresponse()
                        payload = response.read()
                    except (OSError, http.client.HTTPException):
                        self.send_error(502)
                        return
                    # Set before the client sees the response, so take() after it finds it.
                    with origin.lock:
                        entry[0] = response.status
                    self.send_response_only(response.status, response.reason)
                    for name, value in response.getheaders():
                        if name.lower() in HOP_BY_HOP or name.lower() == "content-length":
                            continue
                        self.send_header(name, value)
                    self.send_header("Content-Length", str(len(payload)))
                    self.end_headers()
                    self.wfile.write(payload)
                finally:
                    upstream.close()

            do_GET = do_POST = do_PUT = do_DELETE = do_PATCH = forward

        context = None
        if tls is not None:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            context.load_cert_chain(str(tls.cert_file), str(tls.key_file))

        class Server(http.server.ThreadingHTTPServer):
            daemon_threads = True

            def finish_request(self, request: socket.socket, client_address: object) -> None:  # type: ignore[override]
                # Runs in the connection's own thread, so a peer that never
                # finishes its handshake holds up only itself, never accept().
                connection = request
                origin.track(connection)
                try:
                    if context is not None:
                        request.settimeout(CONNECTION_TIMEOUT)
                        connection = context.wrap_socket(request, server_side=True, do_handshake_on_connect=False)
                        # Tracked before the handshake, so close() can end one that stalls.
                        origin.track(connection)
                        try:
                            connection.do_handshake()
                        except (OSError, ValueError):
                            return
                    super().finish_request(connection, client_address)  # type: ignore[arg-type]
                finally:
                    origin.untrack(request, connection)
                    if connection is not request:
                        connection.close()

        self.server = Server((address, 0), Handler)
        port = self.server.server_address[1]
        self.url = f"{'https' if tls else 'http'}://{address}:{port}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def begin(self) -> str:
        """Start a step: forget what earlier steps sent, and return the URL only this step uses."""
        prefix = "/" + secrets.token_hex(16)
        with self.lock:
            self.prefix, self.requests = prefix, []
        return self.url + prefix

    def record(self, prefix: str, headers: dict[str, str]) -> list[Any]:
        """Record a request that arrived under prefix, with status 502 until its upstream answers."""
        entry: list[Any] = [502, headers]
        with self.lock:
            if prefix == self.prefix:
                self.requests.append(entry)
        return entry

    def take(self) -> list[tuple[int, dict[str, str]]]:
        """The requests that arrived under the current step's URL since begin() or the last take()."""
        with self.lock:
            requests, self.requests = self.requests, []
            return [(status, headers) for status, headers in requests]

    def track(self, connection: socket.socket) -> None:
        with self.lock:
            self.connections.add(connection)

    def untrack(self, *connections: socket.socket) -> None:
        with self.lock:
            self.connections.difference_update(connections)

    def close(self) -> None:
        """Stop accepting and close every open connection, idle or mid-handshake."""
        self.server.shutdown()
        self.server.server_close()
        with self.lock:
            connections, self.connections = list(self.connections), set()
        for connection in connections:
            try:
                connection.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            connection.close()
