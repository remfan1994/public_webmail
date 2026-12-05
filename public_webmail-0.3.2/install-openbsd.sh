#!/bin/sh
# Install the program and rc.d service. Keep the live proxy and site config
# under the administrator's control, including on subsequent installs.
set -eu
cd "$(dirname "$0")"
[ "$(uname -s)" = OpenBSD ] && [ "$(id -u)" = 0 ] || {
    echo "Run this installer as root on OpenBSD." >&2
    exit 1
}
py=$(python3 -c 'import os, ssl, sys; assert sys.version_info >= (3, 10); print(os.path.realpath(sys.executable))') || {
    echo "Install Python 3.10 or newer with pkg_add python3 first." >&2
    exit 1
}
if [ "$#" -ne 1 ]; then
    echo "Usage: sh install-openbsd.sh https://your.site/webmail" >&2
    exit 1
fi
"$py" -E -s -B -c 'import sys, webmail; webmail.site_settings(sys.argv[1])' "$1"
if ! id _webmail >/dev/null 2>&1; then
    useradd -c "public_webmail service" -d /var/empty -s /sbin/nologin _webmail
fi
[ "$(id -u _webmail)" != 0 ] || exit 1
app=/usr/local/share/public_webmail
docs=/usr/local/share/doc/public_webmail
conf=/etc/public_webmail.ini
install -d -o root -g wheel -m 755 "$app" "$docs"
install -o root -g wheel -m 644 webmail.py mailwire.py fcgi.py net_policy.py style.css warning.html "$app/"
install -o root -g wheel -m 644 README.txt INSTALL-OpenBSD.txt LICENSE.txt webmail.ini.example "$docs/"
install -o root -g wheel -m 555 uninstall-openbsd.sh "$docs/"
tmp=$(mktemp /etc/public_webmail.install.XXXXXXXX)
trap 'rm -f "$tmp"' EXIT
printf '[mail]\nsite_url = %s\n' "$1" > "$tmp"
if [ -e "$conf" ]; then
    cp -p "$conf" "$conf.bak.$(date +%Y%m%d%H%M%S)"
fi
chmod 644 "$tmp"
mv "$tmp" "$conf"
tmp=$(mktemp /tmp/public_webmail.rc.XXXXXXXX)
sed "s|@PYTHON@|$py|" public_webmail.rc > "$tmp"
install -o root -g wheel -m 555 "$tmp" /etc/rc.d/public_webmail
echo "Installed for $1. Follow $docs/INSTALL-OpenBSD.txt."
