"""Non-canonical IP-literal hosts must not pass the OIDC URL allow-check."""

import pytest
from pydantic import ValidationError

from agent_rac.identity import OidcLoginConfig, _is_allowed_url

BAD = [
    "https://2852039166",
    "https://0xa9fea9fe",
    "https://169.254.43518",
    "https://012.0.0.1",
    "https://127.1",
    "https://0",
    "https://[::ffff:169.254.169.254]",
    "https://169.254.169.254",
    "https://1.2.3.256.9",
    "https://1.2.3.4.5",
    "https://1.2.3.08",
]
GOOD = [
    "https://8.8.8.8",
    "https://idp.example.com",
    "https://login.internal",
    "https://idp.example.com/realms/x",
]


@pytest.mark.parametrize("url", BAD)
def test_bad_hosts_rejected(url):
    assert _is_allowed_url(url) is False


@pytest.mark.parametrize("url", GOOD)
def test_good_hosts_allowed(url):
    assert _is_allowed_url(url) is True


@pytest.mark.parametrize("issuer", ["https://2852039166", "https://0xa9fea9fe", "https://127.1"])
def test_config_rejects_noncanonical_issuer(issuer):
    with pytest.raises(ValidationError):
        OidcLoginConfig(issuer=issuer, audience="aud")
