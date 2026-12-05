"""Protocol edge cases that need no live mailbox."""
import unittest
from email.message import EmailMessage
from unittest.mock import Mock, patch

import mailwire
import webmail


class Folders(unittest.TestCase):
    def test_list_names(self):
        client = Mock()
        client.list.return_value = ("OK", [
            b'(\\Noselect) "/" parent', b'(\\Trash) "/" "Other\\"Bin"',
            (b'() "/" {4}', b'A &-'), b')', b'() "/" &ZeVnLA-',
        ])
        names = mailwire.folders(client)
        self.assertNotIn("parent", names)
        self.assertIn(b"\\trash", names['Other"Bin'])
        self.assertIn("A &-", names)
        self.assertEqual(mailwire.folder_label("&ZeVnLA-"), "\u65e5\u672c")

    def test_html_reply_text(self):
        msg = EmailMessage()
        msg.set_content("<p>First &amp; last</p><script>hidden</script>", subtype="html")
        self.assertEqual(webmail.message_body(msg), "First & last")

    def test_no_global_expunge_or_copy_fallback(self):
        client = Mock(capabilities=())
        with self.assertRaises(mailwire.MailError):
            mailwire.delete_message(client, 2)
        with self.assertRaises(mailwire.MailError):
            mailwire.move_message(client, 2, "INBOX", "work", {"work"})
        client.uid.assert_not_called()

    def test_port_defaults(self):
        form = dict(imap_host="mail.example.org", imap_tls="auto", smtp_port="587",
                    smtp_host="mail.example.org", smtp_tls="starttls")
        client = Mock(state="NONAUTH", capabilities=())
        with patch("net_policy.resolve", return_value="127.0.0.1"), patch.object(
                mailwire, "PinnedIMAP", return_value=client), patch.object(mailwire, "open_smtp"):
            for port, mode in ((143, "starttls"), (993, "implicit")):
                self.assertEqual(mailwire.check_servers(dict(form, imap_port=str(port)))["imap_tls"], mode)
