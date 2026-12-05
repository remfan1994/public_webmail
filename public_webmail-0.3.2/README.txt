public_webmail 0.3.2
Published by ThatIAm.vip
OpenBSD install: start with INSTALL-OpenBSD.txt in this directory.
Pass the chosen public HTTPS URL to install-openbsd.sh. For removal,
see section 5 of INSTALL-OpenBSD.txt and run uninstall-openbsd.sh.


Use an existing mailbox from a web browser. Sign in, browse IMAP folders,
read plain-text messages, compose, reply, and sign out. Opening a message
leaves its IMAP read flag alone. The login layout, publisher notice, and
IALA v3 license come from remfan1994/public_ssh 0.7.5, commit 7a29c39.

Run on OpenBSD or Linux
-----------------------
Requires Python 3.10 or later with SSL and a working CA certificate store.
Run as an unprivileged user. The built-in server is a single-request-at-a-
time backend for a small installation. A slow connection delays other users.

  cp webmail.ini.example webmail.ini
  vi webmail.ini
  python3 webmail.py webmail.ini --port 8025

The only site setting is site_url, for example https://example.org/webmail.
On OpenBSD the installer writes it. The HTTPS frontend forwards the
configured hostname or path to localhost:8025 in HTTP mode. OpenBSD httpd
can instead connect over FastCGI as described in INSTALL-OpenBSD.txt. Users enter and check both
mail servers on the first screen, then enter credentials on the second.
The gateway permits public Internet destinations and validates TLS
certificates against each entered hostname on every connection.

Enter the sender email address. If the mail service uses a different login
name, enter it in the optional Mail login name field. Both mail
services must accept that address and password. IMAP supports implicit TLS (993) and mandatory STARTTLS (143).
SMTP uses mandatory STARTTLS on 587 or implicit TLS on 465. Configure the
submission service to authorize the account's From address. SMTP acceptance
is shown after submission. Sent-folder filing depends on the provider.

Folders and messages
--------------------
Use the folder selector to browse existing folders or Create folder to add
one. Each page lists up to 20 messages. The reader accepts messages up to
1 MiB. HTML-only messages are displayed as escaped text. Reply puts the
original text in the editor with a > prefix on every line. Up to sixteen
compose forms can be active in one session. Unsent text stays in the tab.

From a message, Move chooses a destination and requires server support for
IMAP MOVE. Delete opens a confirmation page. If the server advertises a
Trash folder and MOVE, Delete offers to move the message there. Inside
Trash, or without that option, the confirmation explicitly offers permanent
deletion. This requires UIDPLUS and expunges only the selected UID. The
folder view has checkboxes with Delete selected and Move selected below
the list. Check the messages you want, then review the count. For a move,
choose a destination folder. Only the checked UIDs are submitted, even
if new mail arrives before you confirm. Cancel returns to the folder without changing any messages. The
client never runs mailbox-wide EXPUNGE. Every action includes the source
folder and its UIDVALIDITY, so a mailbox rebuild invalidates old links.

The default incoming mode uses STARTTLS on 143 and implicit TLS on other
ports. Both modes verify the certificate. Explicit modes support custom
ports. Attachment transfers and OAuth are outside this release.

The gateway handles passwords in process memory so each request can open
a fresh authenticated connection. Sessions expire after 15 idle minutes.
Restarting the process signs everyone out. Protect the host, backups, core
dumps and swap accordingly. The application writes neither mail nor
passwords to disk. Five login attempts per account in five minutes are
allowed; a successful sign-in resets that account's count. The backend
keeps at most 256 active sessions and 256 login counters.

Source guide
------------
webmail.py      HTTP forms, cookies, session lifetime, and page rendering
mailwire.py     IMAP reads, MIME parsing and SMTP submission
warning.html    Publisher's login notice
style.css       Day/night palettes and responsive form styles
test_webmail.py Local TLS IMAP and SMTP fixtures and a full WSGI form flow
LICENSE.txt     Insha-Allah License Agreement, version 3

  python3 -m unittest -v

The test requires an openssl command supporting req -addext. It generates
a temporary certificate and exchanges test mail only over loopback.
