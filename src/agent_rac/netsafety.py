"""Shared, fail-closed host and URL parsing for resource derivation and egress checks.

Every function here treats input it does not fully understand as unsafe. The rules
follow how real clients (WHATWG URL parsers, ``inet_aton``) interpret hosts, so that
the host a policy check sees is the host a request would actually reach:

* IPv4 hosts use ``inet_aton`` semantics: 1 to 4 parts, each decimal, octal (leading
  ``0``) or hex (``0x``), the last part filling the remaining bytes. Any host whose
  last label is numeric is parsed as IPv4 and rejected if malformed.
* IPv6 hosts (bracketed) are parsed with :mod:`ipaddress`; zone ids are rejected and
  embedded IPv4 addresses (mapped, compatible, 6to4, Teredo, NAT64) are checked too.
* DNS names must be ASCII, use only ``a-z0-9-.``, labels 1 to 63, total <= 253.
* Wildcard DNS services (``nip.io`` and friends) are always rejected; internal-only
  suffixes (``.local``, ``.svc``, ...) and non-global IPs are rejected unless the caller
  explicitly allows internal hosts.
* URLs containing backslashes, userinfo, whitespace or control characters,
  percent-encoded hosts, bad ports or a non-http(s) scheme are rejected.
"""

from __future__ import annotations

import ipaddress
import re
import socket
import unicodedata
from urllib.parse import unquote

__all__ = [
    "INTERNAL_SUFFIXES",
    "WILDCARD_DNS_SUFFIXES",
    "UnsafeHostError",
    "UnsafeUrlError",
    "check_host",
    "file_uri_to_path",
    "is_global_ip",
    "is_public_egress_host",
    "is_unc_or_device_path",
    "looks_like_network_uri",
    "parse_http_url",
    "parse_inet_aton",
]


class UnsafeHostError(ValueError):
    """Raised when a host is malformed, obfuscated or not safe to reach."""


class UnsafeUrlError(ValueError):
    """Raised when a URL cannot be parsed unambiguously and safely."""


# Public wildcard DNS services that resolve ``<ip>.<service>`` to ``<ip>`` (or always to
# loopback). Matched on label boundaries.
WILDCARD_DNS_SUFFIXES: frozenset[str] = frozenset(
    {
        "nip.io",
        "xip.io",
        "sslip.io",
        "nip.direct",
        "localtest.me",
        "lvh.me",
        "vcap.me",
        "lacolhost.com",
        "traefik.me",
        "local.gd",
        "localhost.direct",
        "1u.ms",
        "rbndr.us",
        "fuf.me",
        "yoogle.com",
    }
)

# Suffixes that only resolve inside private networks. Matched on label boundaries.
INTERNAL_SUFFIXES: frozenset[str] = frozenset(
    {
        "localhost",
        "localdomain",
        "local",
        "internal",
        "intranet",
        "lan",
        "corp",
        "home",
        "private",
        "svc",
        "cluster.local",
        "home.arpa",
        "in-addr.arpa",
        "ip6.arpa",
    }
)

_DNS_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_NUMERIC_PART_RE = re.compile(r"^(?:0x[0-9a-f]*|[0-9]+)$")
_SCHEME_RE = re.compile(r"^([A-Za-z][A-Za-z0-9+.-]*):")

# URI schemes that reach the network but are not http(s); never treated as opaque docs.
NETWORK_SCHEMES: frozenset[str] = frozenset(
    {
        "http",
        "https",
        "ws",
        "wss",
        "ftp",
        "ftps",
        "sftp",
        "ssh",
        "scp",
        "gopher",
        "telnet",
        "ldap",
        "ldaps",
        "dict",
        "smb",
        "cifs",
        "nfs",
        "tftp",
        "jar",
        "netdoc",
        "rtsp",
        "irc",
        "redis",
        "mongodb",
        "postgres",
        "postgresql",
        "mysql",
    }
)

_NAT64_NETS = (
    ipaddress.IPv6Network("64:ff9b::/96"),
    ipaddress.IPv6Network("64:ff9b:1::/48"),
)
_CGNAT = ipaddress.IPv4Network("100.64.0.0/10")


# ── Character checks ─────────────────────────────────────────────────────────


def _has_unsafe_chars(text: str) -> bool:
    """True if *text* contains control, whitespace, separator or format characters."""
    for ch in text:
        if ch in " \t\r\n\x0b\x0c" or ord(ch) < 0x20 or ord(ch) == 0x7F:
            return True
        cat = unicodedata.category(ch)
        if cat[0] in ("C", "Z"):
            return True
    return False


# ── IP parsing ───────────────────────────────────────────────────────────────


def _parse_numeric_part(part: str) -> int:
    if not _NUMERIC_PART_RE.match(part):
        msg = f"Invalid numeric IPv4 part: {part!r}"
        raise UnsafeHostError(msg)
    if part.startswith("0x"):
        return int(part[2:] or "0", 16)
    if len(part) > 1 and part.startswith("0"):
        if any(c not in "01234567" for c in part):
            msg = f"Invalid octal IPv4 part: {part!r}"
            raise UnsafeHostError(msg)
        return int(part, 8)
    return int(part, 10)


def parse_inet_aton(host: str) -> ipaddress.IPv4Address:
    """Parse *host* with ``inet_aton`` semantics (strict: raises on anything malformed)."""
    h = host.strip().lower()
    h = h.removesuffix(".")
    parts = h.split(".")
    if not parts or len(parts) > 4 or any(p == "" for p in parts):
        msg = f"Invalid IPv4 host: {host!r}"
        raise UnsafeHostError(msg)
    values = [_parse_numeric_part(p) for p in parts]
    for v in values[:-1]:
        if v > 255:
            msg = f"IPv4 part out of range: {host!r}"
            raise UnsafeHostError(msg)
    last_bytes = 5 - len(values)
    if values[-1] >= 256**last_bytes:
        msg = f"IPv4 part out of range: {host!r}"
        raise UnsafeHostError(msg)
    num = 0
    for v in values[:-1]:
        num = (num << 8) | v
    num = (num << (8 * last_bytes)) | values[-1]
    return ipaddress.IPv4Address(num)


def _looks_numeric_ipv4(host: str) -> bool:
    """WHATWG 'ends in a number': a host whose last label is numeric is an IPv4 host."""
    h = host.lower()
    h = h.removesuffix(".")
    if not h:
        return False
    labels = h.split(".")
    return bool(_NUMERIC_PART_RE.match(labels[-1]))


def _embedded_ipv4(ip: ipaddress.IPv6Address) -> list[ipaddress.IPv4Address]:
    out: list[ipaddress.IPv4Address] = []
    if ip.ipv4_mapped is not None:
        out.append(ip.ipv4_mapped)
    if ip.sixtofour is not None:
        out.append(ip.sixtofour)
    if ip.teredo is not None:
        out.extend(ip.teredo)
    packed = ip.packed
    # IPv4-compatible (deprecated) ::a.b.c.d
    if packed[:12] == b"\x00" * 12 and packed[12:] != b"\x00\x00\x00\x00":
        out.append(ipaddress.IPv4Address(packed[12:]))
    if any(ip in net for net in _NAT64_NETS):
        out.append(ipaddress.IPv4Address(packed[12:]))
    return out


def _never_routable(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Addresses that are never a legitimate destination, even for internal hosts."""
    if ip.is_unspecified or ip.is_multicast or ip.is_reserved:
        return True
    return isinstance(ip, ipaddress.IPv4Address) and (
        ip == ipaddress.IPv4Address("255.255.255.255") or ip in ipaddress.IPv4Network("0.0.0.0/8")
    )


def is_global_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """True only for globally routable unicast addresses (including embedded IPv4)."""
    if (
        not ip.is_global
        or ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    ):
        return False
    if isinstance(ip, ipaddress.IPv4Address):
        return not (ip in _CGNAT or ip == ipaddress.IPv4Address("255.255.255.255"))
    if ip.is_site_local or ip.scope_id:
        return False
    for v4 in _embedded_ipv4(ip):
        if not is_global_ip(v4):
            return False
    if any(ip in net for net in _NAT64_NETS) or ip.ipv4_mapped is not None:
        # Translation / mapped forms are aliases for IPv4 hosts: never a canonical public host.
        return False
    # IPv4-compatible / unspecified-prefix forms (::a.b.c.d) are never canonical public hosts
    return ip.packed[:12] != b"\x00" * 12


# ── Host checks ──────────────────────────────────────────────────────────────


def _suffix_match(host: str, suffixes: frozenset[str]) -> str | None:
    labels = host.split(".")
    for i in range(len(labels)):
        cand = ".".join(labels[i:])
        if cand in suffixes:
            return cand
    return None


def _resolve_all_global(host: str) -> bool:
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except (OSError, UnicodeError):
        return False
    if not infos:
        return False
    for info in infos:
        addr = str(info[4][0]).split("%", 1)[0]
        try:
            ip = ipaddress.ip_address(addr)
        except ValueError:
            return False
        if not is_global_ip(ip):
            return False
    return True


def check_host(
    host: str,
    *,
    allow_internal: bool = False,
    allow_ip_literals: bool = True,
    allow_trailing_dot: bool = True,
    resolve: bool = False,
) -> str:
    """Validate and canonicalise *host*; raise :class:`UnsafeHostError` if unsafe.

    Returns the canonical lowercase host (IPv4 dotted quad, IPv6 compressed in brackets,
    or an ASCII DNS name without trailing dot).

    * IP literals must already be in canonical form (``127.1`` or ``0x7f.1`` are rejected
      as obfuscated encodings) and must be global unless *allow_internal* is set.
    * Wildcard DNS services are always rejected; internal suffixes and single-label
      names are rejected unless *allow_internal* is set.
    * With *resolve*, the name is resolved and every address must be global.
    """
    if not isinstance(host, str) or not host:
        msg = "Empty host (fail-closed)"
        raise UnsafeHostError(msg)
    if not host.isascii():
        msg = f"Non-ASCII host not allowed (fail-closed): {host!r}"
        raise UnsafeHostError(msg)
    if _has_unsafe_chars(host) or "%" in host or "\\" in host or "@" in host or "/" in host:
        msg = f"Host contains forbidden characters (fail-closed): {host!r}"
        raise UnsafeHostError(msg)
    h = host.lower()

    # IPv6 literal
    if h.startswith("[") or ":" in h:
        if not (h.startswith("[") and h.endswith("]")) or not allow_ip_literals:
            msg = f"IPv6 host not allowed here: {host!r}"
            raise UnsafeHostError(msg)
        inner = h[1:-1]
        try:
            ip6 = ipaddress.IPv6Address(inner)
        except ValueError:
            msg = f"Invalid IPv6 host: {host!r}"
            raise UnsafeHostError(msg) from None
        if ip6.scope_id:
            msg = f"IPv6 zone ids not allowed: {host!r}"
            raise UnsafeHostError(msg)
        if not allow_internal and not is_global_ip(ip6):
            msg = f"Non-global IP host not allowed (fail-closed): {host!r}"
            raise UnsafeHostError(msg)
        if _never_routable(ip6):
            msg = f"Unspecified / multicast / reserved IP host not allowed: {host!r}"
            raise UnsafeHostError(msg)
        if allow_internal and (ip6.ipv4_mapped is not None or _embedded_ipv4(ip6)):
            # Mapped / translated forms are aliases; require the plain IPv4 form instead.
            msg = f"IPv6 form embedding IPv4 not allowed: {host!r}"
            raise UnsafeHostError(msg)
        return f"[{ip6.compressed}]"

    if h.endswith("."):
        if not allow_trailing_dot:
            msg = f"Trailing dot in host not allowed: {host!r}"
            raise UnsafeHostError(msg)
        h = h[:-1]
    if not h or h.startswith(".") or ".." in h:
        msg = f"Empty label in host: {host!r}"
        raise UnsafeHostError(msg)

    # IPv4 in any inet_aton encoding
    if _looks_numeric_ipv4(h):
        ip4 = parse_inet_aton(h)
        if not allow_ip_literals:
            msg = f"IP literal host not allowed: {host!r}"
            raise UnsafeHostError(msg)
        if str(ip4) != host.lower():
            msg = f"Obfuscated IP host encoding not allowed: {host!r} (= {ip4})"
            raise UnsafeHostError(msg)
        if _never_routable(ip4):
            msg = f"Unspecified / multicast / reserved / broadcast IP host not allowed: {host!r}"
            raise UnsafeHostError(msg)
        if not allow_internal and not is_global_ip(ip4):
            msg = f"Non-global IP host not allowed (fail-closed): {host!r}"
            raise UnsafeHostError(msg)
        return str(ip4)

    # DNS name
    if len(h) > 253:
        msg = f"Host name too long: {host!r}"
        raise UnsafeHostError(msg)
    labels = h.split(".")
    for lbl in labels:
        if not _DNS_LABEL_RE.match(lbl):
            msg = f"Invalid DNS label in host: {host!r}"
            raise UnsafeHostError(msg)
    try:
        h.encode("idna")
    except UnicodeError:
        msg = f"Invalid IDNA host: {host!r}"
        raise UnsafeHostError(msg) from None
    wildcard = _suffix_match(h, WILDCARD_DNS_SUFFIXES)
    if wildcard is not None:
        msg = f"Wildcard DNS service host not allowed: {host!r} ({wildcard})"
        raise UnsafeHostError(msg)
    if not allow_internal:
        internal = _suffix_match(h, INTERNAL_SUFFIXES)
        if internal is not None:
            msg = f"Internal host suffix not allowed: {host!r} (.{internal})"
            raise UnsafeHostError(msg)
        if len(labels) < 2:
            msg = f"Single-label (internal) host not allowed: {host!r}"
            raise UnsafeHostError(msg)
    if resolve and not _resolve_all_global(h):
        msg = f"Host does not resolve exclusively to global addresses: {host!r}"
        raise UnsafeHostError(msg)
    return h


def is_public_egress_host(host: str, *, resolve: bool = False) -> bool:
    """True if *host* is a strict public DNS name suitable for an egress allowlist.

    IP literals of any kind, trailing dots, internal suffixes and wildcard DNS services
    are rejected. With *resolve*, every resolved address must also be global.
    """
    try:
        canon = check_host(
            host,
            allow_internal=False,
            allow_ip_literals=False,
            allow_trailing_dot=False,
            resolve=resolve,
        )
    except UnsafeHostError:
        return False
    return canon == host


# ── URL parsing ──────────────────────────────────────────────────────────────

_INVISIBLE_LEADING = "\ufeff\u200b\u200c\u200d\u2060"


def parse_http_url(
    raw: str,
    *,
    allow_scheme_less: bool = True,
    allow_internal: bool = False,
    resolve: bool = False,
) -> tuple[str, str, int | None]:
    """Strictly parse an http(s) URL and return ``(scheme, canonical_host, port)``.

    Raises :class:`UnsafeUrlError` / :class:`UnsafeHostError` for anything ambiguous:
    backslashes, userinfo, whitespace or control characters (outside leading/trailing
    whitespace, which WHATWG strips), percent-encoded hosts, empty hosts, non-http(s)
    schemes and ports outside 1 to 65535.
    """
    if not isinstance(raw, str):
        msg = "URL must be a string"
        raise UnsafeUrlError(msg)
    cleaned = raw.lstrip(_INVISIBLE_LEADING).strip()
    if not cleaned:
        msg = "Empty URL"
        raise UnsafeUrlError(msg)
    if "\\" in cleaned:
        msg = f"Backslash in URL not allowed (fail-closed): {raw!r}"
        raise UnsafeUrlError(msg)
    if _has_unsafe_chars(cleaned):
        msg = f"Whitespace or control characters in URL not allowed (fail-closed): {raw!r}"
        raise UnsafeUrlError(msg)

    if "://" in cleaned:
        scheme, rest = cleaned.split("://", 1)
        scheme = scheme.lower()
        if scheme not in ("http", "https"):
            msg = f"URL scheme not allowed (only http/https): {raw!r}"
            raise UnsafeUrlError(msg)
    elif cleaned.startswith("//"):
        scheme, rest = "https", cleaned[2:]
    else:
        m = _SCHEME_RE.match(cleaned)
        if m and m.group(1).lower() in NETWORK_SCHEMES:
            # e.g. 'http:evil.com' which WHATWG treats as 'http://evil.com'
            msg = f"Ambiguous URL without '//' after scheme: {raw!r}"
            raise UnsafeUrlError(msg)
        if not allow_scheme_less:
            msg = f"URL must use an http(s) scheme: {raw!r}"
            raise UnsafeUrlError(msg)
        scheme, rest = "https", cleaned

    end = len(rest)
    for sep in "/?#":
        idx = rest.find(sep)
        if idx != -1 and idx < end:
            end = idx
    authority = rest[:end]
    if not authority:
        msg = f"URL has no host: {raw!r}"
        raise UnsafeUrlError(msg)
    if "@" in authority:
        msg = f"Userinfo in URL authority not allowed (fail-closed): {raw!r}"
        raise UnsafeUrlError(msg)
    if "%" in authority:
        msg = f"Percent-encoded host not allowed (fail-closed): {raw!r}"
        raise UnsafeUrlError(msg)

    port_str: str | None = None
    if authority.startswith("["):
        close = authority.find("]")
        if close == -1:
            msg = f"Unterminated IPv6 host: {raw!r}"
            raise UnsafeUrlError(msg)
        host = authority[: close + 1]
        tail = authority[close + 1 :]
        if tail:
            if not tail.startswith(":"):
                msg = f"Malformed authority: {raw!r}"
                raise UnsafeUrlError(msg)
            port_str = tail[1:]
    else:
        if authority.count(":") > 1:
            msg = f"Malformed authority: {raw!r}"
            raise UnsafeUrlError(msg)
        host, _, port_part = authority.partition(":")
        if ":" in authority:
            port_str = port_part

    port: int | None = None
    if port_str is not None:
        if not port_str.isascii() or not port_str.isdigit() or len(port_str) > 5:
            msg = f"Invalid port in URL: {raw!r}"
            raise UnsafeUrlError(msg)
        port = int(port_str)
        if not 1 <= port <= 65535:
            msg = f"Port out of range in URL: {raw!r}"
            raise UnsafeUrlError(msg)

    if not host:
        msg = f"URL has no host: {raw!r}"
        raise UnsafeUrlError(msg)
    canon = check_host(host, allow_internal=allow_internal, resolve=resolve)
    return scheme, canon, port


# ── File paths and file:// URIs ─────────────────────────────────────────────


def is_unc_or_device_path(path: str) -> bool:
    """True for UNC (``\\\\server\\share``, ``//server/share``) and Windows device paths."""
    p = path.replace("\\", "/")
    return p.startswith("//")


def file_uri_to_path(uri: str) -> str:
    """Convert a ``file:`` URI to a local path, rejecting remote hosts and UNC forms.

    Only an empty authority or ``localhost`` is accepted. Backslashes are treated as
    path separators (as WHATWG does for ``file:``). Raises :class:`UnsafeUrlError`.
    """
    cleaned = uri.lstrip(_INVISIBLE_LEADING).strip()
    if not cleaned.lower().startswith("file:"):
        msg = f"Not a file URI: {uri!r}"
        raise UnsafeUrlError(msg)
    if "\x00" in cleaned or _has_unsafe_chars(cleaned):
        msg = f"Control characters in file URI not allowed: {uri!r}"
        raise UnsafeUrlError(msg)
    rest = cleaned[5:].replace("\\", "/")
    if ".." in rest.split("/"):
        # A tool that takes this as a plain path resolves ``..`` differently from a URI.
        msg = f"'..' in file URI not allowed (fail-closed): {uri!r}"
        raise UnsafeUrlError(msg)
    # Drop query / fragment
    for sep in "?#":
        idx = rest.find(sep)
        if idx != -1:
            rest = rest[:idx]
    if rest.startswith("//"):
        after = rest[2:]
        slash = after.find("/")
        authority = after if slash == -1 else after[:slash]
        path = "" if slash == -1 else after[slash:]
        if authority.lower() not in ("", "localhost"):
            msg = f"file URI with remote host not allowed (fail-closed): {uri!r}"
            raise UnsafeUrlError(msg)
    else:
        path = rest
    decoded = unquote(path)
    if "\x00" in decoded:
        msg = f"NUL byte in file URI not allowed: {uri!r}"
        raise UnsafeUrlError(msg)
    if is_unc_or_device_path(decoded):
        msg = f"UNC / device path in file URI not allowed (fail-closed): {uri!r}"
        raise UnsafeUrlError(msg)
    return decoded


def looks_like_network_uri(value: str) -> bool:
    """True if *value* names a network location (URL scheme, ``//host`` or UNC)."""
    v = value.lstrip(_INVISIBLE_LEADING).strip()
    if is_unc_or_device_path(v):
        return True
    m = _SCHEME_RE.match(v)
    return bool(m and m.group(1).lower() in NETWORK_SCHEMES)
