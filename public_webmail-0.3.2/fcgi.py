"""Single-request FastCGI responder for the local OpenBSD httpd frontend."""
import io
import socketserver
import struct
import time
from urllib.parse import unquote_to_bytes

HEADER = struct.Struct("!BBHHBB")
BEGIN, END, PARAMS, STDIN, STDOUT = 1, 3, 4, 5, 6
from mailwire import MAX_FORM


def decode_params(raw):
    """FastCGI uses one byte for short lengths, four for lengths >= 128."""
    stream = io.BytesIO(raw)

    def length():
        first = stream.read(1)[0]
        if first < 128:
            return first
        tail = stream.read(3)
        if len(tail) != 3:
            raise ValueError("Incomplete parameter length")
        return int.from_bytes(bytes([first & 127]) + tail, "big")

    env = {}
    while stream.tell() < len(raw):
        n, v = length(), length()
        key, value = stream.read(n), stream.read(v)
        if len(value) != v or len(key) != n:
            raise ValueError("Incomplete parameter")
        env[key.decode("ascii")] = value.decode("latin-1")
    return env


class Request(socketserver.StreamRequestHandler):
    timeout = 12

    def read_exact(self, size):
        value = self.rfile.read(size)
        if len(value) != size:
            raise EOFError
        return value

    def record(self):
        version, kind, rid, size, pad, _ = HEADER.unpack(self.read_exact(8))
        if version != 1:
            raise ValueError("Unsupported FastCGI version")
        data = self.read_exact(size)
        self.read_exact(pad)
        return kind, rid, data

    def stream(self, kind, limit):
        data = bytearray()
        while True:
            actual, rid, chunk = self.record()
            if actual != kind or rid != self.rid or len(data) + len(chunk) > limit:
                raise ValueError("Invalid FastCGI stream")
            if not chunk:
                return bytes(data)
            data.extend(chunk)

    def send_record(self, kind, data):
        self.wfile.write(HEADER.pack(1, kind, self.rid, len(data), 0, 0) + data)

    def respond(self):
        kind, self.rid, begin = self.record()
        if kind != BEGIN or not self.rid or len(begin) != 8 or begin[:2] != b"\0\1":
            return
        env = decode_params(self.stream(PARAMS, 65536))
        body = self.stream(STDIN, MAX_FORM)
        # httpd derives PATH_INFO from filesystem-related CGI fields. Route
        # using the original URI so /webmail and query strings survive intact.
        path, _, query = env["REQUEST_URI"].partition("?")
        env["PATH_INFO"] = unquote_to_bytes(path).decode("latin-1")
        env["QUERY_STRING"] = query
        env["CONTENT_LENGTH"] = str(len(body))
        env["wsgi.input"] = io.BytesIO(body)

        def start(status, headers):
            lines = ["Status: " + status] + [k + ": " + v for k, v in headers]
            self.send_record(STDOUT, ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1"))

        for block in self.server.app(env, start):
            for offset in range(0, len(block), 65535):
                self.send_record(STDOUT, block[offset:offset + 65535])
        self.send_record(STDOUT, b"")
        self.send_record(END, bytes(8))

    def handle(self):
        try:
            self.respond()
        except (EOFError, ValueError, IndexError, KeyError, OSError):
            # A partial or aborted request carries no recoverable mail action.
            return


class Server(socketserver.TCPServer):
    allow_reuse_address = True

    def service_actions(self):
        if time.monotonic() >= self.next_cleanup:
            self.app.expire()
            self.next_cleanup = time.monotonic() + 5


def serve(app, port):
    with Server(("127.0.0.1", port), Request) as server:
        server.app = app
        server.next_cleanup = 0
        server.serve_forever()
