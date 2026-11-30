"""Safe URL heuristics, bounded redirect checks, and optional Web Risk lookup."""

from __future__ import annotations

import http.client
import ipaddress
import json
import socket
import ssl
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urljoin, urlsplit, urlunsplit
from urllib.request import Request, urlopen


class UnsafeTarget(ValueError):
    """Raised when a URL targets a local or non-public network address."""


def _public_addresses(host: str, port: int) -> list[str]:
    try:
        parsed_ip = ipaddress.ip_address(host)
        addresses = [str(parsed_ip)]
    except ValueError:
        try:
            addresses = list({
                item[4][0] for item in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
            })
        except OSError as exc:
            raise OSError("The host could not be resolved.") from exc
    if not addresses or any(not ipaddress.ip_address(address).is_global for address in addresses):
        raise UnsafeTarget("Private and non-public network targets are not fetched.")
    return addresses


class _PinnedHTTPConnection(http.client.HTTPConnection):
    def __init__(self, host: str, port: int, address: str, timeout: float):
        super().__init__(host, port, timeout=timeout)
        self.address = address

    def connect(self) -> None:
        self.sock = socket.create_connection((self.address, self.port), self.timeout)


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, host: str, port: int, address: str, timeout: float):
        super().__init__(host, port, timeout=timeout, context=ssl.create_default_context())
        self.address = address

    def connect(self) -> None:
        raw = socket.create_connection((self.address, self.port), self.timeout)
        self.sock = self._context.wrap_socket(raw, server_hostname=self.host)


def _safe_head(url: str, timeout: float = 2.5) -> tuple[int, str | None]:
    parsed = urlsplit(url)
    host = parsed.hostname or ""
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    addresses = _public_addresses(host, port)
    connection_type = _PinnedHTTPSConnection if parsed.scheme == "https" else _PinnedHTTPConnection
    connection = connection_type(host, port, addresses[0], timeout)
    try:
        path = urlunsplit(("", "", parsed.path or "/", parsed.query, ""))
        connection.request("HEAD", path, headers={"User-Agent": "SentinelWebsiteAssessment/1.0", "Accept": "*/*"})
        response = connection.getresponse()
        return response.status, response.getheader("Location")
    finally:
        connection.close()


def _redirect_check(url: str, max_redirects: int = 3) -> dict[str, Any]:
    current = url
    chain: list[str] = []
    try:
        for _ in range(max_redirects + 1):
            parsed = urlsplit(current)
            if parsed.scheme not in {"http", "https"} or not parsed.hostname:
                return {"status": "invalid_redirect", "redirect_count": len(chain), "chain": chain}
            code, target = _safe_head(current)
            chain.append(f"{parsed.scheme}://{parsed.netloc}{parsed.path or '/'}")
            if code not in {301, 302, 303, 307, 308} or not target:
                return {"status": "checked", "http_status": code, "redirect_count": len(chain) - 1, "chain": chain}
            if len(chain) > max_redirects:
                return {"status": "redirect_limit", "redirect_count": len(chain) - 1, "chain": chain}
            current = urljoin(current, target)
        return {"status": "redirect_limit", "redirect_count": len(chain), "chain": chain}
    except UnsafeTarget:
        return {"status": "blocked_private_target", "redirect_count": len(chain), "chain": chain}
    except (OSError, ssl.SSLError, http.client.HTTPException, ValueError):
        return {"status": "unavailable", "redirect_count": len(chain), "chain": chain}


def _web_risk_lookup(url: str, api_key: str | None) -> dict[str, Any]:
    if not api_key:
        return {"available": False, "source": None, "threat_match": None, "status": "not_configured"}
    query = urlencode({
        "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
        "uri": url,
        "key": api_key,
    }, doseq=True)
    request = Request(
        "https://webrisk.googleapis.com/v1/uris:search?" + query,
        headers={"Accept": "application/json", "User-Agent": "SentinelWebsiteAssessment/1.0"},
    )
    try:
        with urlopen(request, timeout=4) as response:
            payload = json.loads(response.read(32_768))
        match = bool(payload.get("threat"))
        return {"available": True, "source": "Google Web Risk", "threat_match": match, "status": "match" if match else "no_match"}
    except (HTTPError, URLError, TimeoutError, OSError, ValueError, json.JSONDecodeError):
        return {"available": False, "source": "Google Web Risk", "threat_match": None, "status": "unavailable"}


def analyze_url(raw_url: Any, reputation_api_key: str | None = None) -> dict[str, Any]:
    if not isinstance(raw_url, str) or not raw_url.strip() or len(raw_url.strip()) > 2048:
        raise ValueError("Enter a URL between 1 and 2,048 characters.")
    value = raw_url.strip()
    try:
        parsed = urlsplit(value)
        # Access parsed.port here to reject malformed port syntax.
        port = parsed.port
    except ValueError as exc:
        raise ValueError("Enter a valid HTTP or HTTPS URL.") from exc
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
        raise ValueError("Only complete HTTP or HTTPS URLs can be analyzed.")
    host = parsed.hostname.encode("idna").decode("ascii").lower().rstrip(".")
    if not host:
        raise ValueError("The URL must include a valid domain or public IP address.")
    normalized = urlunsplit((parsed.scheme.lower(), parsed.netloc, parsed.path or "/", parsed.query, ""))
    try:
        is_ip = ipaddress.ip_address(host) is not None
    except ValueError:
        is_ip = False
    labels = host.split(".")
    flags: list[dict[str, str]] = []
    if parsed.scheme.lower() != "https":
        flags.append({"code": "http_only", "label": "The URL does not use HTTPS."})
    if parsed.username or parsed.password:
        flags.append({"code": "userinfo", "label": "The URL contains embedded username or password text."})
    if is_ip:
        flags.append({"code": "ip_host", "label": "The URL uses an IP address instead of a domain name."})
    if "xn--" in host:
        flags.append({"code": "punycode", "label": "The domain contains an internationalized/punycode label; verify its spelling."})
    if len(labels) >= 5:
        flags.append({"code": "many_subdomains", "label": "The hostname uses several nested subdomains."})
    suspicious_terms = ("secure-login", "verify-account", "account-update", "wallet-connect", "password-reset", "payment-confirm")
    if any(term in (host + parsed.path).lower() for term in suspicious_terms):
        flags.append({"code": "credential_bait_pattern", "label": "The URL contains a credential or payment verification phrase often used in lures."})
    shorteners = {"bit.ly", "t.co", "tinyurl.com", "is.gd", "t.ly", "shorturl.at"}
    if host in shorteners:
        flags.append({"code": "shortener", "label": "The URL uses a link-shortening domain, so its destination needs review."})

    redirect = _redirect_check(normalized) if not (parsed.username or parsed.password) else {
        "status": "not_checked_userinfo", "redirect_count": 0, "chain": []
    }
    if redirect["status"] == "blocked_private_target":
        flags.append({"code": "private_target_blocked", "label": "Network checking was blocked because the host resolves to a private or non-public address."})
    chain = redirect.get("chain", [])
    if any(item.startswith("https://") for item in chain) and any(item.startswith("http://") for item in chain):
        flags.append({"code": "https_downgrade", "label": "The redirect chain changes between HTTPS and HTTP."})
    if redirect.get("redirect_count", 0) >= 3:
        flags.append({"code": "long_redirect_chain", "label": "The URL passes through multiple redirects."})

    safe_host = f"[{host}]" if ":" in host else host
    if port is not None:
        safe_host = f"{safe_host}:{port}"
    # Domain-level lookup only: never send URL credentials, query parameters,
    # fragments, or potentially sensitive path segments to the reputation API.
    reputation_uri = urlunsplit((parsed.scheme.lower(), safe_host, "/", "", ""))
    reputation = (
        {"available": False, "source": "Google Web Risk", "threat_match": None, "status": "skipped_sensitive_url"}
        if (parsed.username or parsed.password) else _web_risk_lookup(reputation_uri, reputation_api_key)
    )
    score = min(100, sum({
        "http_only": 22, "userinfo": 60, "ip_host": 28, "punycode": 30,
        "many_subdomains": 12, "credential_bait_pattern": 35, "shortener": 15,
        "private_target_blocked": 50, "https_downgrade": 35, "long_redirect_chain": 15,
    }.get(flag["code"], 0) for flag in flags))
    if reputation["threat_match"]:
        score = 100
    verdict = "High Risk" if score >= 65 else "Suspicious" if score >= 25 else "Low Risk"
    return {
        "hostname": host,
        "scheme": parsed.scheme.lower(),
        "verdict": verdict,
        "heuristic_score": score,
        "heuristic_indicators": flags,
        "redirect_check": redirect,
        "threat_intelligence": reputation,
        "interpretation": (
            "Threat-intelligence match returned by Google Web Risk; review the reported match."
            if reputation["threat_match"] else
            "Heuristic and redirect observations only. A low-risk result or no threat-list match is not proof that a site is safe."
        ),
        "checked_at_source": "Sentinel local URL heuristic and bounded HTTP HEAD checks",
    }
