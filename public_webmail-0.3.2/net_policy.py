"""Resolve once, reject non-public destinations, and connect to that exact IP."""
import ipaddress
import re
import socket


def hostname(value):
    if not isinstance(value, str) or len(value) > 253:
        raise ValueError("Enter a hostname or IP address, without a URL or path")
    value = value.strip().lower().rstrip(".")
    if value.startswith("[") and value.endswith("]"):
        value = value[1:-1]
    if "%" in value:
        raise ValueError("IPv6 zone identifiers are not supported")
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        pass
    try:
        value = value.encode("idna").decode("ascii")
    except UnicodeError:
        raise ValueError("Invalid hostname") from None
    if len(value) > 253 or "." not in value or not all(
            re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", p) for p in value.split(".")):
        raise ValueError("Enter a fully qualified hostname or IP address")
    if value.endswith((".localhost", ".local", ".internal", ".onion")):
        raise ValueError("This gateway connects to public Internet mail servers only")
    return value


def port_number(value):
    if isinstance(value, bool) or not re.fullmatch(r"[0-9]{1,5}", str(value)):
        raise ValueError("Port must be a number from 1 to 65535")
    number = int(value)
    if not 1 <= number <= 65535:
        raise ValueError("Port must be from 1 to 65535")
    return number


def public_address(value, denied=()):
    ip = ipaddress.ip_address(value)
    # Mapped addresses, 6to4, Teredo, NAT64 and local-use translation can
    # conceal a non-public IPv4 destination. Do not offer translation here.
    excluded = ("64:ff9b::/96", "64:ff9b:1::/48", "2001::/32", "2002::/16")
    if (not ip.is_global or ip.is_multicast or ip.is_unspecified or ip.is_reserved
            or ip.is_loopback or ip.is_link_local
            or (ip.version == 6 and (ip.ipv4_mapped or any(ip in ipaddress.ip_network(n) for n in excluded)))
            or any(ip in network for network in denied)):
        raise ValueError("This destination is not allowed by the gateway's public-network policy")
    return str(ip)


def resolve(host, port):
    """Check every DNS answer before choosing one for this login session."""
    answers = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    addresses = list(dict.fromkeys(answer[4][0] for answer in answers))
    if not addresses or len(addresses) > 32:
        raise ValueError("Invalid address list")
    return [public_address(address) for address in addresses][0]
