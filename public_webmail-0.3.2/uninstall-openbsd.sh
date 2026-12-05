#!/bin/sh
# Use the installer's file list. Unknown files might belong to the operator.
set -eu

main() {
    if [ "$#" -ne 0 ]; then
        echo "Usage: sh uninstall-openbsd.sh" >&2
        return 2
    fi
    if [ "$(uname -s)" != OpenBSD ] || [ "$(id -u)" != 0 ]; then
        echo "Run as root on OpenBSD." >&2
        return 1
    fi

    if [ -f /etc/rc.d/public_webmail ]; then
        # Stop while rcctl still has the site's flags and the rc.d script.
        # An error stopping the process must leave its files available.
        if rcctl -q -f check public_webmail; then
            rcctl -f stop public_webmail
        fi
        rcctl disable public_webmail
        rm -f /etc/rc.d/public_webmail
    fi

    app=/usr/local/share/public_webmail
    docs=/usr/local/share/doc/public_webmail
    for name in webmail.py mailwire.py fcgi.py net_policy.py style.css warning.html; do
        rm -f "$app/$name"
    done
    for name in README.txt INSTALL-OpenBSD.txt LICENSE.txt webmail.ini.example uninstall-openbsd.sh; do
        rm -f "$docs/$name"
    done
    for dir in "$app" "$docs"; do
        if [ -d "$dir" ]; then
            rmdir "$dir" || echo "Directory retained: $dir"
        fi
    done
    echo "public_webmail removed. Site settings, backups and the _webmail account are retained."
}

main "$@"
