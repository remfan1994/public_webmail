"""Drive the existing mail round-trip test over actual loopback FastCGI records."""
import socket
import threading
import unittest
from unittest.mock import patch

import fcgi
import test_webmail
import webmail


def client(port, env, start):
    def frame(kind, data):
        return fcgi.HEADER.pack(1, kind, 1, len(data), 0, 0) + data

    def length(n):
        return bytes([n]) if n < 128 else (0x80000000 | n).to_bytes(4, "big")

    body = env.pop("wsgi.input").read()
    env["REQUEST_URI"] = env.pop("PATH_INFO") + "?" + env["QUERY_STRING"]
    params = bytearray()
    for key, value in env.items():
        k, v = key.encode(), value.encode()
        params += length(len(k)) + length(len(v)) + k + v
    with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
        sock.sendall(frame(fcgi.BEGIN, b"\0\1"+bytes(6)) + frame(fcgi.PARAMS, params) +
                     frame(fcgi.PARAMS, b"") + (frame(fcgi.STDIN, body) if body else b"") +
                     frame(fcgi.STDIN, b""))
        out = bytearray()
        with sock.makefile("rb") as stream:
            while True:
                _, kind, _, size, pad, _ = fcgi.HEADER.unpack(stream.read(8))
                data = stream.read(size)
                stream.read(pad)
                if kind == fcgi.END:
                    break
                out += data
    headers, body = out.split(b"\r\n\r\n", 1)
    status, *pairs = headers.decode().split("\r\n")
    start(status.removeprefix("Status: "), [pair.split(": ",1) for pair in pairs])
    return [body]


class FastCGI(unittest.TestCase):
    def test_path_mail_round_trip(self):
        load = webmail.load
        with fcgi.Server(("127.0.0.1", 0), fcgi.Request) as server:
            server.next_cleanup = float("inf")
            def frontend(path):
                server.app = load(path)
                def request(env, start):
                    return client(server.server_address[1], env, start)
                request.cfg = server.app.cfg
                return request
            thread = threading.Thread(target=server.serve_forever)
            thread.start()
            try:
                with patch.object(webmail, "load", frontend):
                    test_webmail.Flow().round_trip("/webmail")
            finally:
                server.shutdown()
                thread.join()
