"""Test Shortlink & Redirect Chain Unroller (Feature 5)."""

import pytest
from httpx import ASGITransport, AsyncClient
from app.main import app
from app.services.redirect_unroller import (
    is_shortener_domain,
    is_safe_target_url,
    extract_parameter_redirect,
    unroll_redirect_chain,
    _unroll_cache
)


def test_shortener_domain_detection():
    assert is_shortener_domain("bit.ly") is True
    assert is_shortener_domain("tinyurl.com") is True
    assert is_shortener_domain("t.co") is True
    assert is_shortener_domain("is.gd") is True
    assert is_shortener_domain("cutt.ly") is True
    assert is_shortener_domain("sub.bit.ly") is True

    assert is_shortener_domain("google.com") is False
    assert is_shortener_domain("paypal.com") is False
    assert is_shortener_domain("github.com") is False


def test_ssrf_safety_checks():
    # Loopback and internal hosts
    assert is_safe_target_url("http://127.0.0.1/admin") is False
    assert is_safe_target_url("http://localhost:8080") is False
    assert is_safe_target_url("http://10.0.0.1/private") is False
    assert is_safe_target_url("http://192.168.1.1/router") is False
    assert is_safe_target_url("http://169.254.169.254/latest/meta-data/") is False
    assert is_safe_target_url("http://server.local/internal") is False

    # Invalid schemes
    assert is_safe_target_url("file:///etc/passwd") is False
    assert is_safe_target_url("gopher://127.0.0.1") is False

    # Valid public targets
    assert is_safe_target_url("https://example.com/login") is True
    assert is_safe_target_url("https://bit.ly/sample") is True


def test_extract_parameter_redirect():
    url = "https://www.google.com/url?q=https://phishing-site.com/auth&sa=D"
    extracted = extract_parameter_redirect(url)
    assert extracted == "https://phishing-site.com/auth"

    clean = "https://example.com/home"
    assert extract_parameter_redirect(clean) is None


@pytest.mark.asyncio
async def test_unroll_redirect_chain_parameter_offline():
    _unroll_cache.clear()
    chained = "https://www.google.com/url?q=https%3A%2F%2Fevilsite.com%2Fphish"
    res = await unroll_redirect_chain(chained)

    assert res["is_redirect"] is True
    assert res["final_url"] == "https://evilsite.com/phish"
    assert len(res["hops"]) >= 2
    assert res["is_ssrf_blocked"] is False


@pytest.mark.asyncio
async def test_unroll_cache_speed_and_hit():
    _unroll_cache.clear()
    test_url = "https://bit.ly/test-cache-entry"
    dummy_data = {
        "initial_url": test_url,
        "final_url": "https://landing-destination.org",
        "is_shortlink": True,
        "is_redirect": True,
        "hops": [test_url, "https://landing-destination.org"],
        "hop_count": 2,
        "is_ssrf_blocked": False,
        "error": None
    }
    _unroll_cache.set(test_url, dummy_data)

    cached_res = await unroll_redirect_chain(test_url)
    assert cached_res["final_url"] == "https://landing-destination.org"
    assert cached_res["is_shortlink"] is True


@pytest.mark.asyncio
async def test_api_scan_url_returns_unrolled_redirect_chain():
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        # Scan URL with redirect wrapper
        target = "https://www.google.com/url?q=https%3A%2F%2Fpaypa1.com%2Flogin"
        resp = await client.post("/api/v1/scan/url", json={"url": target})
        assert resp.status_code == 200
        data = resp.json()

        assert "redirect_chain" in data
        assert "final_url" in data
        assert data["final_url"] == "https://paypa1.com/login"
        assert len(data["redirect_chain"]) >= 2
        # Final URL paypa1.com is a typosquatting brand lookalike -> elevated risk
        assert data["riskScore"] >= 0.5
        assert any(f["signal"] == "redirectChain" for f in data["findings"])


@pytest.mark.asyncio
async def test_api_scan_email_unrolls_embedded_shortlinks():
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        shortlink = "https://www.google.com/url?q=https%3A%2F%2Fsecure-login-chase.com%2Fauth"
        payload = {
            "sender": "Chase Support <support@chase.com>",
            "subject": "Account Notice",
            "body": f"Please verify your credentials here: {shortlink}",
            "urls": [shortlink]
        }
        resp = await client.post("/api/v1/scan/email", json=payload)
        assert resp.status_code == 200
        data = resp.json()

        assert len(data["urls_analyzed"]) == 1
        analyzed = data["urls_analyzed"][0]
        assert "final_url" in analyzed
        assert analyzed["final_url"] == "https://secure-login-chase.com/auth"
        assert "redirect_chain" in analyzed
        assert len(analyzed["redirect_chain"]) >= 2
