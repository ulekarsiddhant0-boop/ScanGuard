import pytest

from scanguard.exceptions import ConfigError
from scanguard.recon import normalize_recon_target


def test_normalize_recon_target_accepts_https_url() -> None:
    target = normalize_recon_target("https://college-site.example:8443")

    assert target.host == "college-site.example"
    assert target.web_url == "https://college-site.example:8443"


def test_normalize_recon_target_accepts_bare_host_with_port() -> None:
    target = normalize_recon_target("college-site.example:8080", default_scheme="http")

    assert target.host == "college-site.example"
    assert target.web_url == "http://college-site.example:8080"


def test_normalize_recon_target_blocks_spaces() -> None:
    with pytest.raises(ConfigError):
        normalize_recon_target("college-site.example ; whoami")
