"""public_webmail 0.3.2. One process owns the short-lived login sessions."""
import argparse
import configparser
import imaplib
import re
import secrets
import smtplib
import threading
import time
from email.utils import parseaddr
from html import escape
from html.parser import HTMLParser
from http.cookies import CookieError, SimpleCookie
from pathlib import Path
from urllib.parse import parse_qsl, urlencode, urlsplit
from wsgiref.simple_server import WSGIRequestHandler, make_server

import mailwire
from mailwire import MAX_FORM

ROOT = Path(__file__).resolve().parent
STYLE = (ROOT / "style.css").read_text()
WARNING = (ROOT / "warning.html").read_text()
COOKIE = "__Host-public_webmail"
LOGIN_ERRORS = (OSError, imaplib.IMAP4.error, smtplib.SMTPException, UnicodeError, ValueError)
IDLE = 900
LIMIT = 256


def e(value):
    return escape(str(value))


def hidden(name, value):
    return f'<input type="hidden" name="{name}" value="{e(value)}">'


def fields(raw):
    pairs = parse_qsl(raw, keep_blank_values=True, max_num_fields=mailwire.PAGE + 8,
                      encoding="utf-8", errors="strict")
    if len(pairs) != len(dict(pairs)):
        raise ValueError("duplicate field")
    return dict(pairs)


def page(title, body, login=False):
    view = "login-view" if login else "mail-view"
    # A normal checkbox changes the CSS palette. A tiny optional script
    # remembers the setting; sign-in and every mail action work without it.
    return f'''<!doctype html><html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{e(title)} - public_webmail</title><link rel="stylesheet" href="./style.css">
<body><main id="{view}">{WARNING if login else ""}
<label><input id="day" type="checkbox"> Day / Night</label>
<script src="./theme.js" defer></script>{body}</main></body></html>'''


def servers_page(values, note=""):
    boxes = []
    for service, title, default in (("imap", "Incoming IMAP", 993), ("smtp", "Outgoing SMTP", 587)):
        host, port = service + "_host", service + "_port"
        boxes.append(f'<fieldset><legend>{title}</legend>'
                     f'<label>Server hostname<input name="{host}" value="{e(values.get(host,""))}" required></label>'
                     f'<label>Port<input type="number" name="{port}" min="1" max="65535" value="{e(values.get(port,default))}" required></label></fieldset>')
    upgrade = " selected" if values.get("imap_tls") == "starttls" else ""
    implicit = " selected" if values.get("imap_tls") == "implicit" else ""
    boxes.insert(1, '<label>IMAP encryption <select name="imap_tls">'
                 '<option value="auto">Use port default (143 STARTTLS, otherwise implicit TLS)</option>'
                 f'<option value="implicit"{implicit}>Implicit TLS (usually 993)</option>'
                 f'<option value="starttls"{upgrade}>STARTTLS (usually 143)</option></select></label>')
    selected = " selected" if values.get("smtp_tls") == "implicit" else ""
    return page("Mail servers", f'<h1>Mail servers</h1><p>{e(note)}</p><form method="post" action="./check">'
                + "".join(boxes) + f'<label>SMTP encryption <select name="smtp_tls">'
                f'<option value="starttls">STARTTLS (usually 587)</option><option value="implicit"{selected}>'
                'Implicit TLS (usually 465)</option></select></label>'
                '<button>Check servers</button></form>', True)


def login_page(check, note=""):
    route = check["route"]
    return page("Sign in", f'''<h1>Webmail</h1><p>{e(note) or "Sign in with your mail account."}</p>
<p>Checked incoming: {e(route["imap_host"])}:{route["imap_port"]} ({e(route["imap_tls"])})<br>
Checked outgoing: {e(route["smtp_host"])}:{route["smtp_port"]} ({e(route["smtp_tls"])})</p>
<p>Both servers will receive your mail credentials. Confirm these are your provider's servers.</p>
<a href="./">Change servers</a><form method="post" action="./login">{hidden("approval", check["approval"])}
<label>Email address<input name="user" type="email" autocomplete="email" required></label>
<label>Mail login name (if different from email)<input name="login_name" autocomplete="username" maxlength="254"></label>
<label>Password<input name="password" type="password" autocomplete="current-password" required></label>
<button>Sign in</button></form><p class="small">Use a gateway you trust.
This gateway handles your password and mail while you are signed in.</p>''', True)


class App:
    def __init__(self, cfg):
        self.cfg = cfg
        self.prefix = cfg.get("base_path", "")
        self.cookie = "__Secure-public_webmail" if self.prefix else COOKIE
        self.cookie_path = self.prefix + "/"
        self.sessions = {}
        self.checks = {}
        self.probes = []
        self.attempts = {}
        self.lock = threading.Lock()

    def expire(self):
        now = time.monotonic()
        with self.lock:
            for table in (self.sessions, self.attempts, self.checks):
                for key, item in list(table.items()):
                    if item["until"] <= now:
                        del table[key]

    def __call__(self, env, start):
        response = []
        def reply(status, body="", kind="text/html; charset=utf-8"):
            raw = body.encode()
            # Browser form POSTs need their same-site Origin for the exact
            # origin check below. no-referrer makes Chromium send Origin: null.
            headers = [("Content-Type", kind), ("Content-Length", str(len(raw))),
                       ("Cache-Control", "no-store"), ("Referrer-Policy", "same-origin"),
                       ("X-Content-Type-Options", "nosniff"),
                       ("Content-Security-Policy", "default-src 'none'; style-src 'self'; script-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")]
            start(status, headers + response)
            return [raw]

        def redirect(path):
            response.append(("Location", self.prefix + path))
            return reply("303 See Other")

        path, method = env["PATH_INFO"], env["REQUEST_METHOD"]
        if self.prefix:
            if path == self.prefix and method == "GET":
                return redirect("/")
            if not path.startswith(self.cookie_path):
                return reply("404 Not Found")
            path = path[len(self.prefix):]
        if method == "GET" and path == "/style.css":
            return reply("200 OK", STYLE, "text/css")
        if method == "GET" and path == "/theme.js":
            return reply("200 OK", THEME, "text/javascript")
        if method not in ("GET", "POST"):
            response.append(("Allow", "GET, POST"))
            return reply("405 Method Not Allowed")
        try:
            if method == "POST":
                if env.get("HTTP_ORIGIN") != self.cfg["origin"]:
                    return reply("403 Forbidden")
                if env.get("CONTENT_TYPE", "").split(";")[0] != "application/x-www-form-urlencoded":
                    return reply("415 Unsupported Media Type")
                length = int(env.get("CONTENT_LENGTH") or 0)
                if not 0 < length <= MAX_FORM:
                    return reply("413 Content Too Large")
                form = fields(env["wsgi.input"].read(length).decode())
            else:
                form = fields(env.get("QUERY_STRING", ""))
            cookies = SimpleCookie()
            cookies.load(env.get("HTTP_COOKIE", ""))
            key = cookies[self.cookie].value if self.cookie in cookies else ""
        except (CookieError, ValueError):
            return reply("400 Bad Request")
        self.expire()
        with self.lock:
            session = self.sessions.get(key)
            if session:
                session["until"] = time.monotonic() + IDLE

        if method == "POST" and path == "/check" and not session:
            with self.lock:
                self.checks.pop(key, None)
                now = time.monotonic()
                self.probes = [stamp for stamp in self.probes if stamp > now - 60]
                if len(self.probes) >= 30 or len(self.checks) >= LIMIT:
                    return reply("429 Too Many Requests", servers_page(form, "Please try again later."))
                self.probes.append(now)
            try:
                route = mailwire.check_servers(form)
            except mailwire.MailError as exc:
                return reply("400 Bad Request", servers_page(form, str(exc)))
            key = secrets.token_urlsafe(32)
            check = dict(route=route, until=time.monotonic()+300, approval=secrets.token_hex(24))
            with self.lock:
                self.checks[key] = check
            response.append(("Set-Cookie", f"{self.cookie}={key}; Secure; HttpOnly; SameSite=Strict; Path={self.cookie_path}"))
            return reply("200 OK", login_page(check))

        if method == "POST" and path == "/login":
            check = self.checks.get(key)
            if not check or check["approval"] != form.get("approval"):
                return reply("403 Forbidden", servers_page({}, "Check your mail servers first."))
            route = check["route"]
            user, password = form.get("user", ""), form.get("password", "")
            account = form.get("login_name") or user
            # IMAP LOGIN uses a quoted protocol string. Control characters
            # cannot be represented there, even when the form encoded them.
            if (not mailwire.mailbox_address(user) or not password or len(account) > 254
                    or not account.isascii() or not account.isprintable()
                    or len(password) > 1024 or any(ord(c) < 32 or ord(c) == 127 for c in password)):
                return reply("400 Bad Request", login_page(check, "Enter an email address and password."))
            with self.lock:
                attempt = self.attempts.get((route["imap_host"], account.lower()))
                if attempt is None:
                    if len(self.attempts) >= LIMIT:
                        return reply("429 Too Many Requests", login_page(check, "Please try again later."))
                    attempt = self.attempts[(route["imap_host"], account.lower())] = dict(count=0, until=time.monotonic()+300)
                if attempt["count"] >= 5 or len(self.sessions) >= LIMIT:
                    return reply("429 Too Many Requests", login_page(check, "Please try again later."))
                attempt["count"] += 1
            try:
                with mailwire.inbox(route, account, password):
                    pass
            except mailwire.AuthenticationError as exc:
                return reply("401 Unauthorized", login_page(check, str(exc)))
            except mailwire.MailError as exc:
                return reply("502 Bad Gateway", login_page(check, str(exc)))
            except LOGIN_ERRORS:
                return reply("502 Bad Gateway", login_page(check, "The IMAP session failed while signing in or opening INBOX."))
            with self.lock:
                self.checks.pop(key, None)
                self.attempts.pop((route["imap_host"], account.lower()), None)
                key = secrets.token_urlsafe(32)
                self.sessions[key] = dict(route=route, account=account, user=user, password=password, csrf=secrets.token_hex(24),
                                          drafts={}, until=time.monotonic()+IDLE)
            response.append(("Set-Cookie", f"{self.cookie}={key}; Secure; HttpOnly; SameSite=Strict; Path={self.cookie_path}"))
            return redirect("/inbox")

        if not session:
            if method == "GET" and path == "/":
                self.checks.pop(key, None)
                return reply("200 OK", servers_page(self.cfg))
            return redirect("/")
        user, password = session["user"], session["password"]
        token = hidden("csrf", session["csrf"])
        nav = (f'<nav><a href="./inbox">Inbox</a> <a href="./compose">Compose</a>'
               f' <form action="./logout" method="post">{token}<button>Sign out</button></form></nav>')
        if method == "POST":
            if form.get("csrf") != session["csrf"]:
                return reply("403 Forbidden")
            if path == "/logout":
                with self.lock:
                    self.sessions.pop(key, None)
                response.append(("Set-Cookie", f"{self.cookie}=; Max-Age=0; Secure; HttpOnly; SameSite=Strict; Path={self.cookie_path}"))
                return redirect("/")
        try:
            if method == "GET" and path == "/":
                return redirect("/inbox")
            if method == "GET" and path == "/compose":
                return reply("200 OK", self.compose(session, nav, form))
            if method == "POST" and path == "/send":
                to, subject, body = (form.get(k, "") for k in ("to", "subject", "body"))
                ticket = form.get("draft", "")
                with self.lock:
                    if ticket not in session["drafts"]:
                        return reply("409 Conflict", page("Compose", nav+"<p>This form has expired or was submitted already.</p>"))
                    parent = session["drafts"].pop(ticket)
                if not mailwire.mailbox_address(to) or any(ord(c)<32 for c in subject) or not body.strip():
                    return reply("400 Bad Request", self.compose(session, nav, form,
                        "Enter one recipient, a single-line subject, and a message.", parent))
                try:
                    mailwire.submit(session["route"], session["account"], password, user,
                                    to, subject, body, parent)
                except LOGIN_ERRORS + (mailwire.MailError,):
                    return reply("502 Bad Gateway", self.compose(session, nav, form,
                        "Submission could not be confirmed. Check before sending again.", parent))
                return redirect("/submitted")
            if method == "GET" and path == "/submitted":
                return reply("200 OK", page("Submitted", nav+"<p>Your mail server accepted the message.</p>"))
            if method == "POST" and path == "/create":
                with mailwire.inbox(session["route"], session["account"], password) as (client, _, _):
                    folder = mailwire.create_folder(client, form["name"])
                return redirect("/inbox?" + urlencode(dict(folder=folder)))
            if method == "POST" and path in ("/review-delete", "/bulk-delete", "/review-move", "/bulk-move"):
                folder = form["folder"]
                number = max(1, int(form.get("page", 1)))
                commit = path in ("/bulk-delete", "/bulk-move")
                moving = path in ("/review-move", "/bulk-move")
                if commit:
                    selected = form["uids"].split(",")
                else:
                    selected = [k[5:] for k in form if k.startswith("pick_")]
                if not selected:
                    raise mailwire.MailError("Select at least one message.")
                # Never accept IMAP ranges or '*'. Only the UIDs captured on
                # the displayed page can be expanded into a protocol command.
                if (len(selected) > mailwire.PAGE or len(set(selected)) != len(selected)
                        or any(not re.fullmatch(r"[1-9][0-9]{0,9}", n)
                               or int(n) > 4294967295 for n in selected)):
                    raise ValueError("Invalid UID selection")
                uid_set = ",".join(selected)
                with mailwire.inbox(session["route"], session["account"], password, folder,
                                    writable=commit, folder_actions=True) as (client, _, epoch):
                    if int(form["epoch"]) != epoch:
                        raise mailwire.MailError("The folder has changed. Select the messages again.")
                    available = mailwire.folders(client)
                    back = "/inbox?" + urlencode(dict(folder=folder, page=number))
                    controls = dict(folder=folder, epoch=epoch, uids=uid_set, page=number)
                    size = len(selected)
                    noun = "message" if size == 1 else "messages"
                    picker = ""
                    if moving:
                        if "MOVE" not in client.capabilities:
                            raise mailwire.MailError("This server does not advertise IMAP MOVE.")
                        if commit:
                            mailwire.move_message(client, uid_set, folder, form["destination"], available)
                            return redirect(back)
                        options = folder_options(available, exclude=folder)
                        if not options:
                            raise mailwire.MailError("Create a destination folder first.")
                        picker = ('<label>Destination folder<select name="destination" required>'
                                  '<option value="">Choose a folder</option>' + options + '</select></label>')
                        action = f"Move {size} {noun}"
                        endpoint = "./bulk-move"
                    else:
                        trash = trash_destination(client, folder, available)
                        if not trash and "UIDPLUS" not in client.capabilities:
                            raise mailwire.MailError("This server cannot permanently delete just the selected messages.")
                        if commit:
                            if form["trash"] != trash:
                                raise mailwire.MailError("The Trash destination changed. Review the selection again.")
                            if trash:
                                mailwire.move_message(client, uid_set, folder, trash, available)
                            else:
                                mailwire.delete_message(client, uid_set)
                            return redirect(back)
                        controls["trash"] = trash
                        action = f"Move {size} {noun} to Trash" if trash else f"Permanently delete {size} {noun}"
                        endpoint = "./bulk-delete"
                    body = (nav + f'<h1>{action}?</h1><p>From folder: {e(mailwire.folder_label(folder))}</p>'
                            + f'<form method="post" action="{endpoint}">' + token + picker
                            + "".join(hidden(k, v) for k, v in controls.items())
                            + f'<button>{action}</button></form><a href=".{e(back)}">Cancel</a>')
                    return reply("200 OK", page(action, body))
            browsing = method == "GET" and path in ("/inbox", "/read", "/reply", "/move", "/delete")
            changing = method == "POST" and path in ("/move", "/delete")
            if browsing or changing:
                folder = form.get("folder", "INBOX")
                with mailwire.inbox(session["route"], session["account"], password,
                                    folder, writable=changing, folder_actions=path in ("/move", "/delete")) as (client, count, epoch):
                    listing = "./inbox?" + urlencode({"folder": folder})
                    if path == "/inbox":
                        return reply("200 OK", folder_page(nav, client, folder, count, epoch, form, token))
                    if int(form["epoch"]) != epoch:
                        raise mailwire.MailError("The folder has changed. Open it again.")
                    uid = int(form["uid"])
                    if not 0 < uid <= 4294967295:
                        raise ValueError()
                    ref = dict(epoch=epoch, uid=uid, folder=folder)
                    query = e(urlencode(ref))
                    back = f'<a href="{e(listing)}">{e(mailwire.folder_label(folder))}</a>'
                    if path in ("/reply", "/read"):
                        controls = (f'<nav><a href="./reply?{query}">Reply</a> '
                                    f'<a href="./delete?{query}">Delete</a> '
                                    f'<a href="./move?{query}">Move</a></nav>')
                        try:
                            msg = mailwire.read_message(client, uid)
                        except mailwire.OversizedMessage as exc:
                            if path == "/reply":
                                raise
                            return reply("200 OK", page("Message", nav + back + controls + f"<p>{e(exc)}</p>"))
                        sender = str(msg.get("From", ""))
                        address = parseaddr(str(msg.get("Reply-To") or sender))[1]
                        subject = str(msg.get("Subject") or "(no subject)")
                        body = message_body(msg)
                        if path == "/reply":
                            subject = subject if subject.lower().startswith("re:") else "Re: " + subject
                            quoted = "\n".join("> " + line for line in body.splitlines())
                            draft = dict(to=address, subject=subject, body=f"\n\n{sender} wrote:\n{quoted}")
                            return reply("200 OK", self.compose(session, nav, draft, parent=str(msg.get("Message-ID", ""))))
                        content = (f'{back}<h1>{e(subject)}</h1><p>From: {e(sender)}<br>'
                                   f'To: {e(msg.get("To",""))}<br>Date: {e(msg.get("Date",""))}</p>')
                        return reply("200 OK", page("Message", nav + content + controls + f"<pre>{e(body)}</pre>"))
                    available = mailwire.folders(client)
                    if changing:
                        if path == "/move":
                            mailwire.move_message(client, uid, folder, form["destination"], available)
                        elif form.get("trash"):
                            trash = form["trash"]
                            if b"\\trash" not in available.get(trash, set()):
                                raise mailwire.MailError("The Trash folder changed. Reopen the message.")
                            mailwire.move_message(client, uid, folder, trash, available)
                        else:
                            mailwire.delete_message(client, uid)
                        return redirect(listing[1:])
                    controls = token + "".join(hidden(k, v) for k, v in ref.items())
                    if path == "/move":
                        options = folder_options(available, exclude=folder)
                        controls += f'<label>Destination folder<select name="destination" required>{options}</select></label>'
                        action = "Move message"
                    else:
                        trash = trash_destination(client, folder, available)
                        if trash:
                            controls += hidden("trash", trash)
                            action = "Move to Trash"
                        else:
                            action = "Permanently delete message"
                    return reply("200 OK", page(action, nav + f'<h1>{action}</h1>'
                                + f'<form method="post">{controls}<button>{action}</button></form>'
                                + f'<a href="./read?{query}">Cancel</a>'))
        except mailwire.MailError as exc:
            return reply("409 Conflict", page("Mail", nav+f"<p>{e(exc)}</p>"))
        except (KeyError, ValueError, OverflowError):
            return reply("400 Bad Request", page("Mail", nav+"<p>Invalid mailbox request.</p>"))
        except (OSError, imaplib.IMAP4.error):
            return reply("502 Bad Gateway", page("Mail", nav+"<p>The mail server is unavailable.</p>"))
        return reply("404 Not Found")

    def compose(self, session, nav, form, note="", parent=""):
        # Keep one-use send tokens independent across tabs. Only the reply
        # message ID lives on the gateway; unsent text stays in the browser.
        draft = secrets.token_hex(24)
        with self.lock:
            tickets = session["drafts"]
            if len(tickets) >= 16:
                del tickets[next(iter(tickets))]
            tickets[draft] = parent if re.fullmatch(r"<[!-;=?-~]{1,240}>", parent) else ""
        return page("Compose", nav+f'''<h1>Compose</h1><p>{e(note)}</p>
<form method="post" action="./send">{hidden("csrf", session["csrf"])}{hidden("draft", draft)}
<label>To<input type="email" name="to" value="{e(form.get("to",""))}" required></label>
<label>Subject<input name="subject" value="{e(form.get("subject",""))}"></label>
<label>Message<textarea name="body" rows="12" required>{e(form.get("body",""))}</textarea></label>
<button>Send message</button></form>''')


def trash_destination(client, folder, available):
    if "MOVE" not in client.capabilities or b"\\trash" in available.get(folder, set()):
        return ""
    return next((name for name, flags in available.items() if b"\\trash" in flags), "")


def folder_options(names, current=None, exclude=None):
    return "".join(f'<option value="{e(name)}"{" selected" if name == current else ""}>'
                   f'{e(mailwire.folder_label(name))}</option>' for name in names if name != exclude)


def folder_page(nav, client, folder, count, epoch, form, token):
    label = mailwire.folder_label(folder)
    options = folder_options(mailwire.folders(client), current=folder)
    pages = max(1, (count + mailwire.PAGE - 1) // mailwire.PAGE)
    number = max(1, min(int(form.get("page", 1)), pages))
    out = [nav, f'<h1>{e(label)}</h1><form action="./inbox"><label>Folder '
           f'<select name="folder">{options}</select></label> <button>Open</button></form>'
           f'<details><summary>Create folder</summary><form action="./create" method="post">{token}'
           f'<label>New folder name<input name="name" maxlength="240" required></label>'
           f'<button>Create</button></form></details><p>{count} messages</p>']
    rows = mailwire.summaries(client, count, number)
    if rows:
        out.append('<form method="post" action="./review-delete">' + token + hidden("folder", folder)
                   + hidden("epoch", epoch) + hidden("page", number) + "<ul>")
    for uid, msg in rows:
        query = urlencode(dict(epoch=epoch, uid=uid, folder=folder))
        subject = e(msg.get("Subject") or "(no subject)")
        out.append(f'<li><input type="checkbox" name="pick_{uid}" aria-label="Select {subject}"> '
                   f'<a href="./read?{e(query)}">{subject}</a>'
                   f'<br>{e(msg.get("From",""))} | {e(msg.get("Date",""))}</li>')
    if rows:
        out.append('</ul><button type="submit">Delete selected</button> '
                   '<button type="submit" formaction="./review-move">Move selected</button></form>')
    for destination, name in ((number-1, "Newer"), (number+1, "Older")):
        if 1 <= destination <= pages:
            query = urlencode(dict(folder=folder, page=destination))
            out.append(f'<a href="./inbox?{e(query)}">{name}</a> ')
    return page(label, "".join(out))


class TextFromHTML(HTMLParser):
    """Extract visible text for the reader and replies without loading external media."""
    def __init__(self):
        super().__init__()
        self.lines = []
        self.hidden = 0

    def handle_starttag(self, tag, attrs):
        if tag in ("style", "script", "head"):
            self.hidden += 1
        if not self.hidden and tag in ("br", "p", "div", "li", "tr", "blockquote"):
            self.lines.append("\n")

    def handle_endtag(self, tag):
        if tag in ("style", "script", "head") and self.hidden:
            self.hidden -= 1
        if not self.hidden and tag in ("p", "div", "li", "tr", "blockquote"):
            self.lines.append("\n")

    def handle_data(self, data):
        if not self.hidden:
            self.lines.append(data)


def message_body(msg):
    part = msg.get_body(preferencelist=("plain", "html"))
    if part is None:
        return "[This message has no text body.]"
    raw = part.get_payload(decode=True) or b""
    try:
        body = raw.decode(part.get_content_charset() or "ascii", "replace")
    except LookupError:
        body = raw.decode("utf-8", "replace")
    if part.get_content_type() == "text/html":
        parser = TextFromHTML()
        try:
            parser.feed(body)
            parser.close()
            body = "".join(parser.lines).strip()
        except (ValueError, AssertionError):
            # Damaged markup: the caller still HTML-escapes the plain source.
            pass
    return body


THEME = """const day = document.querySelector('#day');
day.checked = localStorage.getItem('public_webmail_day') === 'yes';
day.onchange = () => localStorage.setItem('public_webmail_day', day.checked ? 'yes' : 'no');"""


def site_settings(address):
    url = urlsplit(address)
    prefix = url.path.rstrip("/")
    if (url.scheme != "https" or not url.hostname or url.username or url.password
            or url.query or url.fragment or not re.fullmatch(r"(?:/[a-zA-Z0-9_-]+)*", prefix)
            or not re.fullmatch(r"[A-Za-z0-9.:-]+", url.netloc)):
        raise ValueError("Enter a public HTTPS address, optionally followed by /webmail")
    return {"origin": "https://" + url.netloc, "base_path": prefix}


def load(path):
    conf = configparser.ConfigParser(interpolation=None)
    with open(path) as stream:
        conf.read_file(stream)
    cfg = conf["mail"]
    # Earlier releases recorded the site URL as origin. Mail server entries
    # from those releases are ignored; each visitor chooses both endpoints.
    cfg = site_settings(cfg.get("site_url") or cfg["origin"])
    return App(cfg)


class PrivateHandler(WSGIRequestHandler):
    def log_request(self, code="-", size="-"):
        # Reply links contain mail metadata. Keep request URLs out of logs.
        self.log_message("HTTP %s, %s bytes", code, size)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("config")
    parser.add_argument("--port", type=int, default=8025)
    parser.add_argument("--fastcgi", action="store_true", help="serve local OpenBSD httpd via FastCGI")
    args = parser.parse_args()
    app = load(args.config)
    if args.fastcgi:
        import fcgi
        fcgi.serve(app, args.port)
        raise SystemExit
    with make_server("127.0.0.1", args.port, app, handler_class=PrivateHandler) as server:
        server.timeout = 5
        while True:
            server.handle_request()
            app.expire()
