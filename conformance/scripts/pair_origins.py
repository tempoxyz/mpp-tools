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
import socket
import ssl
import subprocess
import tempfile
import threading
from dataclasses import dataclass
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


class ProxyOrigin:
    """A reverse proxy at a non-loopback address in front of a server adapter on 127.0.0.1."""

    def __init__(self, upstream_port: int, address: str, tls: TestCa | None = None):
        origin_tls = tls
        # Each forwarded request's response status and request headers, until take().
        self.requests: list[tuple[int, dict[str, str]]] = []
        self.lock = threading.Lock()
        record = self.record

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: object) -> None:
                return

            def forward(self) -> None:
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length) if length else None
                upstream = http.client.HTTPConnection("127.0.0.1", upstream_port, timeout=30)
                try:
                    # Host passes through, so the server sees the origin the client used.
                    upstream.putrequest(self.command, self.path, skip_host=True, skip_accept_encoding=True)
                    for name, value in self.headers.items():
                        lower = name.lower()
                        if lower in HOP_BY_HOP or lower in FORWARDING or lower == "content-length":
                            continue
                        upstream.putheader(name, value)
                    if origin_tls is not None:
                        upstream.putheader("X-Forwarded-Proto", "https")
                    if body is not None:
                        upstream.putheader("Content-Length", str(len(body)))
                    upstream.endheaders(body)
                    response = upstream.getresponse()
                    payload = response.read()
                    # Recorded before the client sees the response, so take() after it finds it.
                    record(response.status, dict(self.headers.items()))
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

        self.server = http.server.ThreadingHTTPServer((address, 0), Handler)
        self.server.daemon_threads = True
        if tls is not None:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            context.load_cert_chain(str(tls.cert_file), str(tls.key_file))
            self.server.socket = context.wrap_socket(self.server.socket, server_side=True)
        port = self.server.server_address[1]
        self.url = f"{'https' if tls else 'http'}://{address}:{port}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def record(self, status: int, headers: dict[str, str]) -> None:
        with self.lock:
            self.requests.append((status, headers))

    def take(self) -> list[tuple[int, dict[str, str]]]:
        """The requests forwarded since the last call, with their response statuses."""
        with self.lock:
            requests, self.requests = self.requests, []
        return requests

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()
