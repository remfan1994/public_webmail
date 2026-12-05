"""Exercise the WSGI forms and real mail protocols on disposable loopback ports."""
import base64
from html import unescape
import io
import os
import re
import socketserver
import ssl
import subprocess
import tempfile
import threading
import unittest
from contextlib import ExitStack
from pathlib import Path
from urllib.parse import urlencode
from unittest.mock import patch

import webmail

HEADER = b"From: Friend <friend@example.org>\r\nSubject: Hello <world>\r\nMessage-ID: <original@example.org>\r\n"
MESSAGE = HEADER + b"Content-Type: text/plain\r\n\r\nHello <script>\r\n"


class TLSHandler(socketserver.StreamRequestHandler):
    def finish(self):
        try:
            super().finish()
        finally:
            self.request.close()


class Imap(TLSHandler):
    def setup(self):
        if not self.server.upgrade:
            self.request = self.server.tls.wrap_socket(self.request, server_side=True)
        super().setup()

    def handle(self):
        folder = b"INBOX"
        self.wfile.write(b"* OK ready\r\n")
        while line := self.rfile.readline():
            tag, cmd, *args = line.strip().split()
            cmd = cmd.upper()
            if cmd == b"CAPABILITY":
                capability = b""
                if self.server.upgrade:
                    capability = (b" AUTH=PLAIN LOGINDISABLED" if isinstance(self.request, ssl.SSLSocket)
                                  else b" STARTTLS LOGINDISABLED")
                self.wfile.write(b"* CAPABILITY IMAP4rev1 MOVE UIDPLUS" + capability + b"\r\n")
            elif cmd == b"STARTTLS":
                self.wfile.write(tag + b" OK begin TLS\r\n")
                self.rfile.close()
                self.wfile.close()
                self.request = self.server.tls.wrap_socket(self.request, server_side=True)
                socketserver.StreamRequestHandler.setup(self)
                continue
            elif cmd == b"AUTHENTICATE":
                assert isinstance(self.request, ssl.SSLSocket)
                self.wfile.write(b"+ \r\n")
                if base64.b64decode(self.rfile.readline()) != b"\0localuser\0test":
                    self.wfile.write(tag + b" NO credentials refused\r\n")
                    continue
            elif cmd == b"LOGIN" and args[-1] != b'"test"':
                self.wfile.write(tag + b" NO bad password\r\n")
                continue
            elif cmd == b"CREATE":
                self.server.folders[b" ".join(args).strip(b'"')] = {}
            elif cmd == b"LIST":
                for name in self.server.folders:
                    flags = b"(\\Trash)" if name == b"Bin" else b"()"
                    self.wfile.write(b"* LIST " + flags + b' "/" "' + name + b'"\r\n')
            elif cmd in (b"EXAMINE", b"SELECT"):
                folder = b" ".join(args).strip(b'"')
                count = len(self.server.folders[folder])
                self.wfile.write(b"* %d EXISTS\r\n* OK [UIDVALIDITY 42] epoch\r\n" % count)
            elif cmd == b"UID" and args[0].upper() == b"MOVE":
                target = b" ".join(args[2:]).strip(b'"')
                for uid in map(int, args[1].split(b",")):
                    if uid in self.server.folders[folder]:
                        new_uid = max([30, *self.server.folders[target]]) + 1
                        self.server.folders[target][new_uid] = self.server.folders[folder].pop(uid)
            elif cmd == b"UID" and args[0].upper() == b"STORE":
                for uid in map(int, args[1].split(b",")):
                    self.server.deleted.add((folder, uid))
            elif cmd == b"UID" and args[0].upper() == b"EXPUNGE":
                for uid in map(int, args[1].split(b",")):
                    if (folder, uid) in self.server.deleted:
                        self.server.folders[folder].pop(uid, None)
            elif cmd in (b"FETCH", b"UID"):
                for sequence, (uid, full) in enumerate(self.server.folders[folder].items(), 1):
                    if cmd == b"FETCH":
                        low, high = map(int, args[0].split(b":"))
                        if not low <= sequence <= high:
                            continue
                    if cmd == b"UID" and uid != int(args[1]):
                        continue
                    raw = HEADER if cmd == b"FETCH" else full
                    self.wfile.write(b"* 1 FETCH (BODY[]<0> {%d}\r\n" % len(raw) +
                                     raw + b" UID %d)\r\n" % uid)
            elif cmd == b"LOGOUT":
                self.wfile.write(b"* BYE done\r\n")
            self.wfile.write(tag + b" OK done\r\n")
            if cmd == b"LOGOUT":
                return


class Smtp(TLSHandler):
    def handle(self):
        self.wfile.write(b"220 test\r\n")
        encrypted = False
        while line := self.rfile.readline():
            cmd = line.split()[0].upper()
            if cmd == b"EHLO":
                ext = b"AUTH PLAIN" if encrypted else b"STARTTLS"
                self.wfile.write(b"250-localhost\r\n250 " + ext + b"\r\n")
            elif cmd == b"STARTTLS":
                self.wfile.write(b"220 go ahead\r\n")
                self.rfile.close()
                self.wfile.close()
                self.request = self.server.tls.wrap_socket(self.request, server_side=True)
                self.setup()
                encrypted = True
            elif cmd == b"AUTH" and encrypted:
                self.wfile.write(b"235 authenticated\r\n")
            elif cmd == b"DATA" and encrypted:
                self.wfile.write(b"354 send\r\n")
                self.server.messages.append(b"".join(iter(self.rfile.readline, b".\r\n")))
                self.wfile.write(b"250 accepted\r\n")
            elif cmd in (b"MAIL", b"RCPT") and encrypted:
                self.wfile.write(b"250 ok\r\n")
            else:
                self.wfile.write(b"500 unexpected\r\n")


class Flow(unittest.TestCase):
    def test_dedicated_host(self):
        self.round_trip("")

    def test_path_mount(self):
        self.round_trip("/webmail")

    def test_starttls_short_login(self):
        self.round_trip("/webmail", upgrade=True)

    def round_trip(self, prefix, upgrade=False):
        with ExitStack() as stack:
            tmp = Path(stack.enter_context(tempfile.TemporaryDirectory()))
            cert, key = tmp/"cert", tmp/"key"
            subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048",
                "-nodes", "-days", "1", "-subj", "/CN=localhost", "-addext",
                "subjectAltName=DNS:mail.example.org", "-keyout", str(key), "-out", str(cert)],
                check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            stack.enter_context(patch.dict(os.environ, SSL_CERT_FILE=str(cert)))
            tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            tls.load_cert_chain(cert, key)
            def serve(handler):
                server = stack.enter_context(socketserver.TCPServer(("127.0.0.1", 0), handler))
                server.tls = tls
                server.upgrade = upgrade
                threading.Thread(target=server.serve_forever, daemon=True).start()
                stack.callback(server.shutdown)
                return server
            imap, smtp = serve(Imap), serve(Smtp)
            imap.folders = {b"INBOX": {7: MESSAGE}, b"Saved Mail": {7: MESSAGE}, b"Bin": {8: MESSAGE}}
            imap.deleted = {(b"Bin", 8)}
            smtp.messages = []
            (tmp/"config").write_text("[mail]\nsite_url=https://webmail.example.org" + prefix)
            app = webmail.load(tmp/"config")
            cookie = ""
            def request(path, data=None, origin=None):
                raw = urlencode(data or {}).encode()
                route, _, query = path.partition("?")
                env = dict(PATH_INFO=prefix + route, QUERY_STRING=query, REQUEST_METHOD="POST" if data else "GET",
                           CONTENT_TYPE="application/x-www-form-urlencoded", CONTENT_LENGTH=str(len(raw)),
                           HTTP_ORIGIN=origin or app.cfg["origin"], HTTP_COOKIE=cookie)
                env["wsgi.input"] = io.BytesIO(raw)
                result = []
                body = b"".join(app(env, lambda code, headers: result.extend([code, dict(headers)]))).decode()
                return result[0], result[1], body
            if prefix:
                self.assertEqual(request("")[1]["Location"], prefix + "/")
            login = dict(user="a@example.org", password="test")
            if upgrade:
                login["login_name"] = "localuser"
            self.assertIn("Bloodguilt Curse Warning", request("/")[2])
            self.assertEqual(request("/login", login, "https://other.invalid")[0][:3], "403")
            _, headers, server_form = request("/")
            self.assertEqual(headers["Referrer-Policy"], "same-origin")
            self.assertNotIn('name="password"', server_form)
            self.assertEqual(request("/check", {"imap_host": "example.org"}, "null")[0][:3], "403")
            self.assertEqual(request("/login", login)[0][:3], "403")
            servers = dict(imap_host="mail.example.org", imap_port=imap.server_address[1],
                           smtp_host="mail.example.org", smtp_port=smtp.server_address[1], smtp_tls="starttls")
            if upgrade:
                servers["imap_tls"] = "starttls"
            self.assertIn("IMAP check failed", request("/check", dict(servers, imap_host="127.0.0.1"))[2])
            # Only the fixture bypasses public DNS. TLS still verifies the name.
            with patch("net_policy.resolve", return_value="127.0.0.1"):
                code, hdr, body = request("/check", servers)
            self.assertEqual(code[:3], "200")
            cookie = hdr["Set-Cookie"].split(";")[0]
            login["approval"] = re.search('name="approval" value="([^"]+)"', body)[1]
            self.assertEqual(request("/login", dict(login, approval="old-tab"))[0][:3], "403")
            self.assertEqual(request("/login", dict(login,password="wrong"))[0][:3], "401")
            status, headers, _ = request("/login", login)
            self.assertEqual(headers["Location"], prefix + "/inbox")
            cookie = headers["Set-Cookie"].split(";")[0]
            self.assertIn("epoch=42&amp;uid=7", request("/inbox")[2])
            self.assertIn("Hello &lt;script&gt;", request("/read?epoch=42&uid=7")[2])
            self.assertEqual(request("/read?epoch=41&uid=7")[0][:3], "409")
            form = dict(re.findall('type="hidden" name="([^"]+)" value="([^"]+)"', request("/compose")[2]))
            data = dict(form, to="friend@example.org", subject="Hello", body="Test body")
            self.assertEqual(request("/send", data)[1]["Location"], prefix + "/submitted")
            self.assertEqual(request("/send", data)[0][:3], "409")
            self.assertEqual(len(smtp.messages), 1)
            self.assertIn(b"Test body", smtp.messages[0])
            self.assertIn(b"From: a@example.org", smtp.messages[0])
            created = request("/create", dict(name="Drafts & notes", csrf=form["csrf"]))
            self.assertEqual(created[0][:3], "303")
            self.assertIn("Drafts &amp; notes", request("/inbox")[2])
            ref = dict(folder="INBOX", epoch=42, uid=7)
            quoted = request("/reply?" + urlencode(ref))[2]
            self.assertIn("> Hello <script>", unescape(quoted.split("<textarea")[1]))
            self.assertIn("friend@example.org", quoted)
            reply_fields = dict(re.findall('type="hidden" name="([^"]+)" value="([^"]+)"', quoted))
            request("/compose")  # A second tab must not invalidate the reply.
            sent = request("/send", dict(reply_fields, to="friend@example.org", subject="Re: Hello", body="Reply"))
            self.assertEqual(sent[0][:3], "303")
            self.assertIn(b"In-Reply-To: <original@example.org>", smtp.messages[-1])
            move = dict(ref, csrf=form["csrf"], destination="Saved Mail")
            self.assertEqual(request("/move", dict(move, epoch=41))[0][:3], "409")
            self.assertIn("Saved Mail", request("/move?" + urlencode(ref))[2])
            self.assertEqual(request("/move", move)[0][:3], "303")
            self.assertNotIn(7, imap.folders[b"INBOX"])
            self.assertIn(7, imap.folders[b"Saved Mail"])
            self.assertIn("uid=31", request("/inbox?folder=Saved+Mail")[2])
            deletion = dict(folder="Saved Mail", epoch=42, uid=31, csrf=form["csrf"])
            self.assertIn("Move to Trash", request("/delete?" + urlencode(deletion))[2])
            self.assertEqual(request("/delete", dict(deletion, trash="Bin"))[0][:3], "303")
            deletion["folder"] = "Bin"
            self.assertIn("Permanently delete", request("/delete?" + urlencode(deletion))[2])
            self.assertEqual(request("/delete", deletion)[0][:3], "303")
            self.assertEqual(set(imap.folders[b"Bin"]), {8})
            # Review and commit the actual hidden fields rendered by the UI.
            def controls(html, endpoint):
                markup = html.split('action="./' + endpoint + '">', 1)[1].split("</form>", 1)[0]
                return dict(re.findall('type="hidden" name="([^"]+)" value="([^"]*)"', markup))
            imap.folders[b"Saved Mail"].update({44: MESSAGE, 48: MESSAGE})
            listing = request("/inbox?folder=Saved+Mail")[2]
            selection = controls(listing, "review-delete")
            self.assertIn('name="pick_44"', listing)
            self.assertEqual(request("/review-delete", selection)[0][:3], "409")
            selection.update(pick_44="on", pick_48="on")
            reviewed = request("/review-delete", selection)[2]
            self.assertIn("Move 2 messages to Trash", reviewed)
            commit = controls(reviewed, "bulk-delete")
            self.assertEqual(request("/bulk-delete", dict(commit, csrf="bad"))[0][:3], "403")
            self.assertEqual(request("/bulk-delete", dict(commit, epoch=41))[0][:3], "409")
            self.assertEqual(set(imap.folders[b"Saved Mail"]), {7, 44, 48})
            self.assertEqual(request("/bulk-delete", commit)[0][:3], "303")
            self.assertEqual(set(imap.folders[b"Saved Mail"]), {7})

            listing = request("/inbox?folder=Bin")[2]
            self.assertIn('formaction="./review-move">Move selected', listing)
            self.assertNotIn("Delete all on this page", listing)
            selection = controls(listing, "review-delete")
            self.assertEqual(request("/review-move", selection)[0][:3], "409")
            marked = sorted(set(imap.folders[b"Bin"]) - {8})
            selection.update({"pick_" + str(uid): "on" for uid in marked})
            reviewed = request("/review-move", selection)[2]
            self.assertIn("Move 2 messages", reviewed)
            self.assertIn('value="Saved Mail"', reviewed)
            commit = dict(controls(reviewed, "bulk-move"), destination="Saved Mail")
            self.assertEqual(request("/bulk-move", dict(commit, epoch=1))[0][:3], "409")
            self.assertEqual(request("/bulk-move", dict(commit, destination="Bin"))[0][:3], "409")
            imap.folders[b"Bin"][42] = MESSAGE
            self.assertEqual(request("/bulk-move", commit)[0][:3], "303")
            self.assertEqual(set(imap.folders[b"Bin"]), {8, 42})
            self.assertEqual(len(imap.folders[b"Saved Mail"]), 3)

            imap.folders[b"Bin"].update({i: MESSAGE for i in range(100, 124)})
            selection = controls(request("/inbox?folder=Bin")[2], "review-delete")
            self.assertEqual(request("/review-delete", dict(selection, scope="page", uids="8"))[0][:3], "409")
            selection.update({"pick_" + str(i): "on" for i in range(104, 124)})
            reviewed = request("/review-delete", selection)[2]
            self.assertIn("Permanently delete 20 messages", reviewed)
            commit = controls(reviewed, "bulk-delete")
            picked = set(map(int, commit["uids"].split(",")))
            self.assertEqual(len(picked), 20)
            imap.folders[b"Bin"][125] = MESSAGE
            keep = set(imap.folders[b"Bin"]) - picked
            self.assertEqual(request("/bulk-delete", dict(commit, uids="1:*"))[0][:3], "400")
            self.assertEqual(request("/bulk-delete", commit)[0][:3], "303")
            self.assertEqual(set(imap.folders[b"Bin"]), keep)
            self.assertTrue({8, 125} <= keep)
            self.assertEqual(request("/logout", dict(csrf=form["csrf"]))[1]["Location"], prefix + "/")
            self.assertEqual(request("/inbox")[1]["Location"], prefix + "/")


if __name__ == "__main__":
    unittest.main()
