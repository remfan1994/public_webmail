"""Small IMAP and SMTP transactions. All connections end with the request."""
import base64
import imaplib
import re
import smtplib
import ssl
import socket
import net_policy
from contextlib import contextmanager
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
from email.utils import formatdate, make_msgid

PAGE = 20
MAX_MESSAGE = 1024 * 1024
# Allow percent encoding, quoted lines and UTF-8 replacement characters.
MAX_FORM = 16 * MAX_MESSAGE


class MailError(Exception):
    """A message suitable for display. Server replies can contain private data."""


def mailbox_address(value):
    # Accept one ordinary ASCII mailbox, with no display name or header syntax.
    local, sep, domain = value.partition("@")
    atom = r"[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+"
    label = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    return (len(value) <= 254 and len(local) <= 64 and sep and
            re.fullmatch(atom + r"(?:\." + atom + ")*", local) and
            re.fullmatch(label + r"(?:\." + label + ")*", domain))


class OversizedMessage(MailError):
    pass


class AuthenticationError(MailError):
    pass


class PinnedIMAP(imaplib.IMAP4):
    def __init__(self, cfg):
        self.address = cfg["imap_ip"]
        self.implicit = cfg["imap_tls"] == "implicit"
        self.context = ssl.create_default_context()
        super().__init__(cfg["imap_host"], cfg["imap_port"], timeout=8)
        if not self.implicit:
            # Never continue in cleartext if STARTTLS is unavailable or fails.
            # imaplib refreshes capabilities after the verified handshake.
            try:
                if "STARTTLS" not in self.capabilities:
                    raise MailError("The IMAP server did not advertise STARTTLS before login.")
                self.starttls(self.context)
            except Exception:
                self.shutdown()
                raise

    def _create_socket(self, timeout):
        raw = socket.create_connection((self.address, self.port), timeout)
        if self.implicit:
            return self.context.wrap_socket(raw, server_hostname=self.host)
        return raw


class PinnedSMTP(smtplib.SMTP):
    def __init__(self, cfg):
        self.address = cfg["smtp_ip"]
        self.implicit = cfg["smtp_tls"] == "implicit"
        super().__init__(cfg["smtp_host"], cfg["smtp_port"], timeout=8)

    def _get_socket(self, host, port, timeout):
        raw = socket.create_connection((self.address, port), timeout)
        if self.implicit:
            return ssl.create_default_context().wrap_socket(raw, server_hostname=host)
        return raw


def open_smtp(cfg):
    client = PinnedSMTP(cfg)
    try:
        if cfg["smtp_tls"] == "starttls":
            client.starttls(context=ssl.create_default_context())
        code, _ = client.ehlo()
        if code != 250 or not client.has_extn("auth"):
            raise MailError("SMTP authentication is unavailable.")
        return client
    except Exception:
        client.close()
        raise


def check_servers(form):
    # Keep the approved addresses server-side. TLS still verifies the host
    # name entered by the user on the probe and every later connection.
    cfg = {}
    for service in ("imap", "smtp"):
        try:
            host = net_policy.hostname(form.get(service+"_host", ""))
            port = net_policy.port_number(form.get(service+"_port", ""))
            cfg[service+"_host"], cfg[service+"_port"] = host, port
            cfg[service+"_ip"] = net_policy.resolve(host, port)
            mode = form.get(service+"_tls", "implicit")
            if service == "imap" and mode == "auto":
                mode = "starttls" if port == 143 else "implicit"
            if mode not in ("implicit", "starttls"):
                raise ValueError("Unknown TLS mode")
            cfg[service+"_tls"] = mode
            if service == "smtp":
                open_smtp(cfg).close()
            else:
                client = PinnedIMAP(cfg)
                try:
                    if client.state != "NONAUTH" or ("LOGINDISABLED" in client.capabilities
                            and "AUTH=PLAIN" not in client.capabilities):
                        raise MailError("IMAP does not offer a supported password login over TLS.")
                finally:
                    client.logout()
        except ssl.SSLCertVerificationError as exc:
            raise MailError(f"{service.upper()}: TLS certificate verification failed for {host}.") from exc
        except ssl.SSLError as exc:
            raise MailError(f"{service.upper()}: TLS negotiation failed. Check the selected mode.") from exc
        except TimeoutError as exc:
            raise MailError(f"{service.upper()}: connection or handshake timed out.") from exc
        except (OSError, ValueError, imaplib.IMAP4.error, smtplib.SMTPException) as exc:
            raise MailError(f"{service.upper()} check failed. Verify its hostname, port and TLS mode.") from exc
    return cfg


@contextmanager
def inbox(cfg, user, password, folder="INBOX", writable=False, folder_actions=False):
    client = PinnedIMAP(cfg)
    try:
        try:
            if "AUTH=PLAIN" in client.capabilities:
                # SASL PLAIN runs only inside the verified TLS session.
                reply = ("\0" + user + "\0" + password).encode("utf-8")
                client.authenticate("PLAIN", lambda _: reply)
            else:
                client.login(client._quote(user), password)
        except imaplib.IMAP4.abort:
            raise
        except imaplib.IMAP4.error as exc:
            raise AuthenticationError("IMAP sign-in was refused. Check the mail login name and password.") from exc
        if writable or folder_actions:
            # Some servers advertise MOVE and UIDPLUS only after authentication.
            status, lines = client.capability()
            if status != "OK" or not lines or not isinstance(lines[-1], bytes):
                raise MailError("Could not check the server's folder capabilities.")
            client.capabilities = tuple(lines[-1].decode("ascii").upper().split())
        status, count = client.select(folder_arg(folder), readonly=not writable)
        if status != "OK":
            raise MailError("The server could not open the selected folder.")
        epoch = client.response("UIDVALIDITY")[1][0]
        if not epoch or not epoch.isdigit():
            raise MailError("The mailbox did not supply a valid UIDVALIDITY.")
        yield client, int(count[0]), int(epoch)
    finally:
        try:
            client.logout()
        except (OSError, imaplib.IMAP4.error):
            pass


def folder_arg(name):
    # Mailbox names come from LIST in their wire spelling, including modified
    # UTF-7. A submitted form still needs to be checked before quoting it.
    if not name or not name.isascii() or not name.isprintable():
        raise MailError("Invalid folder name.")
    return '"' + name.replace('\\', '\\\\').replace('"', '\\"') + '"'


def folder_label(name):
    def decode(match):
        value = match[1]
        if not value:
            return "&"
        try:
            return base64.b64decode(value.replace(",", "/") + "=" * (-len(value) % 4),
                                    validate=True).decode("utf-16-be")
        except (ValueError, UnicodeError):
            return match[0]
    return re.sub(r"&([A-Za-z0-9+,]*)-", decode, name)


def create_folder(client, name):
    if not name.strip() or len(name) > 240 or any(not c.isprintable() for c in name):
        raise MailError("Enter a printable folder name (up to 240 characters).")
    # IMAP4rev1 transmits runs of non-ASCII characters in modified UTF-7.
    def encode(match):
        raw = match[0].encode("utf-16-be")
        return "&" + base64.b64encode(raw).decode().rstrip("=").replace("/", ",") + "-"
    wire = re.sub(r"[^ -~]+", encode, name.replace("&", "&-"))
    if client.create(folder_arg(wire))[0] != "OK":
        raise MailError("The server could not create the folder. Check its name and permissions.")
    return wire


def folders(client):
    status, entries = client.list('""', '*')
    if status != "OK":
        raise MailError("The server could not list folders.")
    result = {"INBOX": set()}
    for item in entries:
        if not item:
            continue
        line = item[0] if isinstance(item, tuple) else item
        match = re.fullmatch(rb'\(([^)]*)\) (?:NIL|"(?:[^"\\]|\\.)*") (.+)', line, re.I)
        if not match:
            continue
        flags = set(match[1].lower().split())
        if b'\\noselect' in flags or b'\\nonexistent' in flags:
            continue
        raw = item[1] if isinstance(item, tuple) else match[2]
        if not isinstance(item, tuple) and raw.startswith(b'"') and raw.endswith(b'"'):
            raw = re.sub(rb'\\(.)', rb'\1', raw[1:-1])
        if raw and raw.isascii() and raw.decode().isprintable():
            name = raw.decode()
            result["INBOX" if name.upper() == "INBOX" else name] = flags
    return result


def move_message(client, uid, source, target, available):
    if target not in available or target == source:
        raise MailError("Choose a different destination folder.")
    if "MOVE" not in client.capabilities:
        raise MailError("This server does not advertise IMAP MOVE.")
    if client.uid("MOVE", str(uid), folder_arg(target))[0] != "OK":
        raise MailError("Move failed. Refresh both folders before trying again.")


def delete_message(client, uid):
    # A plain EXPUNGE could remove messages flagged by another mail client.
    if "UIDPLUS" not in client.capabilities:
        raise MailError("This server does not support UID-specific expunge.")
    if client.uid("STORE", str(uid), "+FLAGS.SILENT", r"(\Deleted)")[0] != "OK":
        raise MailError("The server could not mark the selection for deletion.")
    if client.uid("EXPUNGE", str(uid))[0] != "OK":
        raise MailError("Selection marked for deletion, but expunge failed. Refresh this folder.")


def summaries(client, count, page):
    # Sequence numbers are short-lived. Links use UID plus UIDVALIDITY so a
    # mailbox rebuild cannot silently redirect a bookmark to different mail.
    high = count - PAGE * (page - 1)
    if high < 1:
        return []
    low = max(1, high - PAGE + 1)
    status, data = client.fetch(f"{low}:{high}", "(UID BODY.PEEK[HEADER.FIELDS (FROM SUBJECT DATE)]<0.8192>)")
    if status != "OK":
        raise MailError("The server could not list this page.")
    rows = []
    for index, item in enumerate(data):
        if isinstance(item, tuple):
            meta, raw = item
            # Servers can put UID after the header literal. imaplib returns
            # those trailing FETCH attributes as a separate bytes entry.
            if index + 1 < len(data) and isinstance(data[index + 1], bytes):
                meta += b" " + data[index + 1]
            uid = re.search(rb"\bUID (\d+)", meta, re.I)
            if uid:
                msg = BytesParser(policy=policy.default).parsebytes(raw)
                rows.append((int(uid[1]), msg))
    return sorted(rows, key=lambda row: row[0], reverse=True)


def read_message(client, uid):
    # Fetch one extra octet to detect truncation without downloading large mail.
    status, data = client.uid("fetch", str(uid), f"(BODY.PEEK[]<0.{MAX_MESSAGE + 1}>)")
    raw = next((p[1] for p in data if isinstance(p, tuple)), None)
    if status != "OK" or raw is None:
        raise MailError("This message is no longer available.")
    if len(raw) > MAX_MESSAGE:
        raise OversizedMessage("This message exceeds the 1 MiB reading limit.")
    return BytesParser(policy=policy.default).parsebytes(raw)


def submit(cfg, user, password, sender, recipient, subject, body, parent=""):
    msg = EmailMessage()
    msg["From"], msg["To"], msg["Subject"] = sender, recipient, subject
    msg["Date"], msg["Message-ID"] = formatdate(localtime=True), make_msgid()
    if parent:
        msg["In-Reply-To"] = parent
        msg["References"] = parent
    msg.set_content(body)
    client = open_smtp(cfg)
    try:
        client.login(user, password)
        client.send_message(msg)
    finally:
        # DATA acceptance is the outcome. A lost QUIT reply after acceptance
        # must not make the browser suggest resending a delivered message.
        client.close()
