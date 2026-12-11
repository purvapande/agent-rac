"""Round 4 regression tests: host / URL parsing (E9, F2, C12, E13, F4)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from agent_rac.compiler import _is_valid_egress_host, compile_egress_allowlist
from agent_rac.guard import extract_file_resource, extract_http_resource
from agent_rac.mcp_proxy import derive_argument_resources, map_resource_uri

# ── Shared corpora ────────────────────────────────────────────────────────────

# Alternative / short-form IP encodings of non-global addresses (E9 / F2 / C12).
OBFUSCATED_IP_HOSTS = [
    "127.1",
    "127.0.1",
    "0.0.0.0",
    "0",
    "10.1",
    "0xa9.0xfe.0xa9.0xfe",
    "0XA9.0XFE.0XA9.0XFE",
    "169.254.43518",
    "0251.0376.0251.0376",
    "2130706433",
    "0x7f000001",
    "0x7f.1",
    "017700000001",
    "127.0.0.1.",
    "[::ffff:127.0.0.1]",
    "[::ffff:7f00:1]",
    "[::ffff:169.254.169.254]",
    "[::127.0.0.1]",
    "[64:ff9b::a9fe:a9fe]",
    "[64:ff9b::127.0.0.1]",
    "[2002:7f00:1::]",
    "[2002:a9fe:a9fe::1]",
    "[::1]",
    "[::]",
    "[fe80::1]",
    "[fe80::1%25eth0]",
    "[fc00::1]",
    "[fd00:ec2::254]",
]

# Canonical-form non-global IPv4 addresses that must also be rejected.
NON_GLOBAL_CANONICAL = [
    "127.0.0.1",
    "10.0.0.1",
    "172.16.0.1",
    "192.168.1.1",
    "169.254.169.254",
    "100.64.0.1",
    "100.127.255.254",
    "0.0.0.0",
    "255.255.255.255",
    "224.0.0.1",
    "239.255.255.250",
    "240.0.0.1",
    "192.0.2.1",
    "198.51.100.7",
    "203.0.113.9",
    "198.18.0.1",
]

WILDCARD_DNS_HOSTS = [
    "nip.io",
    "x.nip.io",
    "10.0.0.1.nip.io",
    "127.0.0.1.NIP.IO",
    "NIP.IO.",
    "app.127.0.0.1.nip.io",
    "169.254.169.254.xip.io",
    "a.sslip.io",
    "10-0-0-1.sslip.io",
    "localtest.me",
    "foo.localtest.me",
    "lvh.me",
    "API.LVH.ME.",
]

INTERNAL_SUFFIX_HOSTS = [
    "printer.lan",
    "wiki.corp",
    "db.default.svc",
    "api.default.svc.cluster.local",
    "host.local",
    "metadata.google.internal",
    "app.localhost",
    "localhost",
    "LOCALHOST.",
    "router.home.arpa",
    "portal.intranet",
    "HOST.LOCAL.",
    "singlelabel",
]

# Lookalikes that only share a substring, not a label boundary, must still be allowed.
LABEL_BOUNDARY_OK = ["notnip.io", "mylan.com", "corporate.com", "localhost-docs.com"]


def _http(url: str, **kw: Any) -> tuple[str, str]:
    return extract_http_resource("url", action="read", **kw)((), {"url": url})


# ── E9 / F2: guard.extract_http_resource ─────────────────────────────────────


@pytest.mark.parametrize("host", OBFUSCATED_IP_HOSTS + NON_GLOBAL_CANONICAL)
@pytest.mark.parametrize("fmt", ["http://{h}/", "https://{h}:8080/x", "//{h}/x", "{h}/x"])
def test_guard_rejects_non_global_and_obfuscated_ip_hosts(host: str, fmt: str) -> None:
    with pytest.raises(ValueError):
        _http(fmt.format(h=host))


ALWAYS_BAD_IP_HOSTS = [
    h
    for h in OBFUSCATED_IP_HOSTS
    if h not in ("[::1]", "[fe80::1]", "[fc00::1]", "[fd00:ec2::254]")
] + ["0.0.0.0", "255.255.255.255", "224.0.0.1", "240.0.0.1", "[::]", "[ff02::1]"]


@pytest.mark.parametrize("host", ALWAYS_BAD_IP_HOSTS)
def test_guard_rejects_obfuscated_ips_even_when_internal_allowed(host: str) -> None:
    with pytest.raises(ValueError):
        _http(f"http://{host}/", allow_internal_hosts=True)


@pytest.mark.parametrize("host", WILDCARD_DNS_HOSTS)
def test_guard_rejects_wildcard_dns_always(host: str) -> None:
    with pytest.raises(ValueError):
        _http(f"https://{host}/x")
    with pytest.raises(ValueError):
        _http(f"https://{host}/x", allow_internal_hosts=True)


@pytest.mark.parametrize("host", INTERNAL_SUFFIX_HOSTS)
def test_guard_rejects_internal_suffixes_by_default(host: str) -> None:
    with pytest.raises(ValueError):
        _http(f"http://{host}:8080/health")


def test_guard_internal_hosts_opt_in_returns_canonical_key() -> None:
    assert _http("http://internal.svc:8080/health", allow_internal_hosts=True) == (
        "read",
        "api/internal.svc",
    )
    assert _http("http://10.0.0.5/x", allow_internal_hosts=True) == ("read", "api/10.0.0.5")
    assert _http("http://HOST.LOCAL./x", allow_internal_hosts=True) == ("read", "api/host.local")


@pytest.mark.parametrize("host", LABEL_BOUNDARY_OK)
def test_guard_suffix_lists_match_on_label_boundaries(host: str) -> None:
    assert _http(f"https://{host}/x") == ("read", f"api/{host}")


def test_guard_public_hosts_normalised() -> None:
    assert _http("https://API.GitHub.com./repos") == ("read", "api/api.github.com")
    assert _http("https://8.8.8.8/dns") == ("read", "api/8.8.8.8")
    assert _http("https://[2606:4700:4700::1111]/") == ("read", "api/[2606:4700:4700::1111]")
    assert _http("api.github.com/repos/org/repo") == ("read", "api/api.github.com")


@pytest.mark.parametrize(
    "host",
    [
        "under_score.com",
        "-lead.com",
        "trail-.com",
        "a..b.com",
        ".lead.com",
        ("a" * 64) + ".com",
        ".".join(["abcdefghi"] * 26) + ".com",
        "ex%61mple.com",
        "xn--.com",
    ],
)
def test_guard_rejects_invalid_dns_names(host: str) -> None:
    with pytest.raises(ValueError):
        _http(f"https://{host}/")


# ── E13: URL parsing differentials ───────────────────────────────────────────

E13_BAD_URLS = [
    "http://evil.com\\@good.com/",
    "http://evil.com\\@good.com",
    "HTTP://EVIL.COM\\@GOOD.COM/",
    "http://good.com\\evil.com/",
    "http:\\\\evil.com\\x",
    "https://good.com/path\\..\\x",
    "http://user@good.com/",
    "http://user:pass@good.com/",
    "http://good.com@evil.com/",
    "http://good.com:443@evil.com/",
    "http://@good.com/",
    "//user@good.com/x",
    "user@good.com/x",
    "http://go\tod.com/",
    "http://go\nod.com/",
    "http://good.com\r\n.evil.com/",
    "http://good .com/",
    "http://good.com/\x00",
    "http://good.com/a b",
    "http://good\u00a0.com/",
    "http://good\u2028.com/",
    "http://%67ood.com/",
    "http://good%2ecom/",
    "http://good.com%00.evil.com/",
    "http:///path",
    "http://",
    "http://:80/",
    "http://?x",
    "ftp://good.com/x",
    "ws://good.com/x",
    "wss://good.com/x",
    "gopher://good.com/x",
    "javascript:alert(1)",
    "file://good.com/x",
    "http:good.com",
    "https:good.com/x",
    "http://good.com:0/",
    "http://good.com:65536/",
    "http://good.com:99999/",
    "http://good.com:-1/",
    "http://good.com:/",
    "http://good.com:8o/",
    "http://good.com:80:80/",
    "http://[2606:4700::1111/",
    "http://[2606:4700::1111]x/",
]


@pytest.mark.parametrize("url", E13_BAD_URLS)
def test_guard_rejects_ambiguous_urls(url: str) -> None:
    with pytest.raises(ValueError):
        _http(url)


@pytest.mark.parametrize("url", E13_BAD_URLS)
def test_mcp_url_args_reject_ambiguous_urls(url: str) -> None:
    with pytest.raises(ValueError):
        derive_argument_resources("http_get", {"url": url})


def test_e13_exact_repro_does_not_map_to_good_host() -> None:
    with pytest.raises(ValueError, match="(?i)backslash"):
        _http("http://evil.com\\@good.com/")
    with pytest.raises(ValueError):
        map_resource_uri("http://evil.com\\@good.com/")
    with pytest.raises(ValueError):
        derive_argument_resources("fetch", {"uri": "http://evil.com\\@good.com/"})


def test_url_fragments_and_queries_do_not_confuse_host() -> None:
    assert _http("https://evil.com#@good.com") == ("read", "api/evil.com")
    assert _http("https://evil.com?@good.com") == ("read", "api/evil.com")
    assert _http("https://evil.com/@good.com") == ("read", "api/evil.com")
    assert _http("  https://good.com/x  ") == ("read", "api/good.com")
    assert _http("https://good.com:65535/") == ("read", "api/good.com")
    assert _http("https://good.com:1/") == ("read", "api/good.com")


# ── E9 / F2: mcp_proxy.map_resource_uri and derive_argument_resources ────────


@pytest.mark.parametrize(
    "host", OBFUSCATED_IP_HOSTS + NON_GLOBAL_CANONICAL + WILDCARD_DNS_HOSTS + INTERNAL_SUFFIX_HOSTS
)
def test_map_resource_uri_rejects_unsafe_hosts(host: str) -> None:
    with pytest.raises(ValueError):
        map_resource_uri(f"http://{host}/x")
    with pytest.raises(ValueError):
        map_resource_uri(f"HTTPS://{host}:8443/x")


@pytest.mark.parametrize(
    "host", OBFUSCATED_IP_HOSTS + NON_GLOBAL_CANONICAL + WILDCARD_DNS_HOSTS + INTERNAL_SUFFIX_HOSTS
)
@pytest.mark.parametrize("key", ["url", "URL", "endpoint", "href", "uri", "file_uri"])
def test_derive_argument_resources_rejects_unsafe_hosts(host: str, key: str) -> None:
    with pytest.raises(ValueError):
        derive_argument_resources("fetch", {key: f"http://{host}/x"})
    with pytest.raises(ValueError):
        derive_argument_resources("fetch", {"opts": {key: [f"//{host}/x"]}})


@pytest.mark.parametrize(
    "uri",
    ["ftp://good.com/x", "ws://good.com/x", "gopher://127.0.0.1:70/", "http:evil.com"],
)
def test_map_resource_uri_rejects_other_network_schemes(uri: str) -> None:
    with pytest.raises(ValueError):
        map_resource_uri(uri)
    with pytest.raises(ValueError):
        derive_argument_resources("fetch", {"uri": uri})


def test_map_resource_uri_public_and_opaque_still_work() -> None:
    assert map_resource_uri("https://API.Stripe.com./v1/charges") == "api/api.stripe.com"
    assert map_resource_uri("notion://page/123") == "doc/notion://page/123"
    assert derive_argument_resources("fetch", {"uri": "notion://page/123"}) == []


# ── C12 / E9: compiler egress validation ─────────────────────────────────────


@pytest.mark.parametrize(
    "host",
    [h for h in OBFUSCATED_IP_HOSTS if not h.startswith("[")]
    + NON_GLOBAL_CANONICAL
    + WILDCARD_DNS_HOSTS
    + INTERNAL_SUFFIX_HOSTS
    + [
        "8.8.8.8",
        "[2606:4700:4700::1111]",
        "[::ffff:127.0.0.1]",
        "evil.com.",
        "evil.com:443",
        "user@evil.com",
        "evil.com\\@good.com",
        "evil.*.com",
        "under_score.com",
        "ex%61mple.com",
        "\u0430pi.github.com",
        "",
    ],
)
def test_egress_host_validation_rejects(host: str) -> None:
    assert _is_valid_egress_host(host) is False


@pytest.mark.parametrize("host", ["api.github.com", "API.Stripe.com", *LABEL_BOUNDARY_OK])
def test_egress_host_validation_accepts_public_names(host: str) -> None:
    assert _is_valid_egress_host(host) is True


def test_egress_host_resolve_flag(monkeypatch: pytest.MonkeyPatch) -> None:
    import socket

    from agent_rac import netsafety

    answers: dict[str, list[str]] = {
        "rebind.example.com": ["93.184.216.34", "127.0.0.1"],
        "public.example.com": ["93.184.216.34", "2606:2800:220:1::1"],
        "mapped.example.com": ["::ffff:10.0.0.1"],
    }

    def fake_getaddrinfo(host: str, *_a: Any, **_k: Any) -> list[Any]:
        if host not in answers:
            raise socket.gaierror("nx")
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (a, 0)) for a in answers[host]]

    monkeypatch.setattr(netsafety.socket, "getaddrinfo", fake_getaddrinfo)
    # Default: no resolution (offline)
    assert _is_valid_egress_host("rebind.example.com") is True
    assert _is_valid_egress_host("rebind.example.com", resolve=True) is False
    assert _is_valid_egress_host("mapped.example.com", resolve=True) is False
    assert _is_valid_egress_host("nxdomain.example.com", resolve=True) is False
    assert _is_valid_egress_host("public.example.com", resolve=True) is True


def test_compile_egress_allowlist_rejects_alt_encodings(oxigraph_tmp_path: Path) -> None:
    from agent_rac import PermissionGraph

    pg = PermissionGraph()

    def _approve(subject: str, action: str, resource: str) -> None:
        p = pg.propose_grant(subject, action, resource, proposed_by="test")
        pg.approve_grant(p.grant_id, "human:alice", execution_mode="standing")

    for bad in (
        "api/127.1",
        "api/0.0.0.0",
        "api/10.1",
        "api/0xa9.0xfe.0xa9.0xfe",
        "api/169.254.43518",
        "api/2130706433",
        "api/10.0.0.1.nip.io",
        "api/x.sslip.io",
        "api/lvh.me",
        "api/db.default.svc",
        "api/svc.cluster.local",
        "api/router.home.arpa",
        "api/wiki.corp",
        "api/printer.lan",
        "http/portal.intranet",
        "endpoint/metadata.google.internal",
    ):
        _approve("agent:net", "read", bad)
    _approve("agent:net", "read", "api/api.github.com")
    egress = compile_egress_allowlist(pg, "agent:net")
    assert [h["host"] for h in egress["allowed_hosts"]] == ["api.github.com"]
    assert compile_egress_allowlist(pg, "agent:net", resolve=False) == egress


# ── F4: file:// with remote hosts and UNC / device paths ─────────────────────

F4_BAD_FILE_URIS = [
    "file://evil.example/x",
    "FILE://EVIL.EXAMPLE/x",
    "file://evil.example",
    "file://127.0.0.1/etc/passwd",
    "file://user@localhost/x",
    "file://localhost:80/x",
    "file://%6cocalhost/x",
    "file:////server/share/x",
    "file://///server/share/x",
    "file:///%2F%2Fserver/share",
    "file://\\\\server\\share\\x",
    "file:\\\\server\\share\\x",
    "file://localhost//server/share",
]

F4_BAD_PATHS = [
    "\\\\server\\share\\x",
    "//server/share/x",
    "\\\\?\\C:\\x",
    "\\\\.\\pipe\\x",
    "\\\\?\\UNC\\server\\share",
    "/\\server\\share",
    "\\/server/share",
]


@pytest.mark.parametrize("uri", F4_BAD_FILE_URIS)
def test_file_uri_remote_host_rejected_everywhere(uri: str) -> None:
    with pytest.raises(ValueError):
        map_resource_uri(uri)
    with pytest.raises(ValueError):
        extract_file_resource("path", action="read")((), {"path": uri})
    for key in ("uri", "url", "path", "file_uri"):
        with pytest.raises(ValueError):
            derive_argument_resources("read_file", {key: uri})


@pytest.mark.parametrize("path", F4_BAD_PATHS)
def test_unc_and_device_paths_rejected_everywhere(path: str) -> None:
    with pytest.raises(ValueError):
        extract_file_resource("path", action="read")((), {"path": path})
    with pytest.raises(ValueError):
        map_resource_uri(path)
    for key in ("path", "paths", "source", "dest", "uri"):
        with pytest.raises(ValueError):
            derive_argument_resources("read_file", {key: path})


def test_local_file_uris_still_map() -> None:
    assert map_resource_uri("file:///workspace/src/main.py") == "code/@abs/workspace/src/main.py"
    assert map_resource_uri("file://localhost/workspace/a.py") == "code/@abs/workspace/a.py"
    assert map_resource_uri("FILE://LOCALHOST/workspace/a.py") == "code/@abs/workspace/a.py"
    ext = extract_file_resource("path", action="read")
    assert ext((), {"path": "file:///etc/shadow"}) == ("read", "code/@abs/etc/shadow")
    assert ext((), {"path": "file://localhost/etc/shadow"}) == ("read", "code/@abs/etc/shadow")
    assert ext((), {"path": "src\\main.py"}) == ("read", "code/src/main.py")
