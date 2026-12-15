"""A small, bounded HTTP client for passive checks.

ronda never follows redirects to other hosts, never reads more than a few
kilobytes of a body and sends one request per path. Everything goes through
``Probe``, which caches responses so checks can share them.
"""

from __future__ import annotations

import http.client
import socket
import ssl
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlsplit

from ronda import __version__

USER_AGENT = f"ronda/{__version__} (+https://github.com/victorbarrera1/ronda)"


class FetchError(Exception):
    """The request could not be completed (DNS, connection, TLS, timeout)."""


class CertificateError(FetchError):
    """The server answered, but its certificate is not trusted for this host."""


@dataclass
class Response:
    url: str
    status: int
    headers: list[tuple[str, str]]
    body: bytes = b""

    def header(self, name: str) -> str | None:
        name = name.lower()
        for key, value in self.headers:
            if key == name:
                return value
        return None

    def header_all(self, name: str) -> list[str]:
        name = name.lower()
        return [value for key, value in self.headers if key == name]

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", errors="replace")


def tls_context(ca_file: str | None = None, verify: bool = True) -> ssl.SSLContext:
    ctx = ssl.create_default_context(cafile=ca_file)
    if not verify:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return ctx


def fetch(
    url: str,
    *,
    timeout: float = 10.0,
    ca_file: str | None = None,
    verify: bool = True,
    max_bytes: int = 4096,
) -> Response:
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise FetchError(f"not an http(s) URL: {url}")
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    if parts.scheme == "https":
        conn: http.client.HTTPConnection = http.client.HTTPSConnection(
            parts.hostname, parts.port or 443, timeout=timeout, context=tls_context(ca_file, verify)
        )
    else:
        conn = http.client.HTTPConnection(parts.hostname, parts.port or 80, timeout=timeout)
    try:
        conn.request("GET", path, headers={"User-Agent": USER_AGENT, "Accept": "*/*"})
        resp = conn.getresponse()
        body = resp.read(max_bytes) if max_bytes > 0 else b""
        headers = [(k.lower(), v) for k, v in resp.getheaders()]
        return Response(url=url, status=resp.status, headers=headers, body=body)
    except ssl.SSLCertVerificationError as exc:
        raise CertificateError(exc.verify_message or str(exc)) from exc
    except (OSError, http.client.HTTPException, ssl.SSLError) as exc:
        raise FetchError(_describe(exc)) from exc
    finally:
        conn.close()


def _describe(exc: BaseException) -> str:
    if isinstance(exc, socket.timeout | TimeoutError):
        return "timed out"
    if isinstance(exc, ConnectionRefusedError):
        return "connection refused"
    if isinstance(exc, socket.gaierror):
        return "host name not found"
    return str(exc) or exc.__class__.__name__


@dataclass
class Target:
    """One site to check, as written in ronda.toml."""

    name: str
    url: str
    http_url: str | None = None
    domain: str | None = None
    ca_file: str | None = None
    client: str | None = None
    checks: tuple[str, ...] = ("https", "tls", "headers", "cookies", "exposure", "email")

    @property
    def host(self) -> str:
        return urlsplit(self.url).hostname or ""

    @property
    def port(self) -> int:
        parts = urlsplit(self.url)
        return parts.port or (443 if parts.scheme == "https" else 80)

    @property
    def https_url(self) -> str:
        parts = urlsplit(self.url)
        if parts.scheme == "https":
            return f"https://{parts.netloc}"
        return f"https://{parts.hostname}"

    @property
    def plain_url(self) -> str:
        if self.http_url:
            return self.http_url.rstrip("/")
        return f"http://{self.host}"

    @property
    def mail_domain(self) -> str:
        if self.domain:
            return self.domain
        host = self.host
        return host[4:] if host.startswith("www.") else host


@dataclass
class Probe:
    """Shared, cached access to one site for all checks."""

    target: Target
    timeout: float = 10.0
    insecure: bool = False
    cert_error: str | None = None
    errors: list[str] = field(default_factory=list)
    _cache: dict[tuple[str, int], Response | None] = field(default_factory=dict)

    def get(self, path: str, *, max_bytes: int = 4096) -> Response | None:
        """GET ``path`` over HTTPS. Returns None when the site can't be reached."""
        key = (path, max_bytes)
        if key in self._cache:
            return self._cache[key]
        url = urljoin(self.target.https_url + "/", path.lstrip("/"))
        result = self._fetch(url, max_bytes)
        self._cache[key] = result
        return result

    def _fetch(self, url: str, max_bytes: int) -> Response | None:
        try:
            return fetch(
                url,
                timeout=self.timeout,
                ca_file=self.target.ca_file,
                verify=not self.insecure,
                max_bytes=max_bytes,
            )
        except CertificateError as exc:
            # Keep checking the rest of the site; the TLS check reports the certificate.
            self.cert_error = str(exc)
            self.insecure = True
            return self._fetch(url, max_bytes)
        except FetchError as exc:
            self.errors.append(f"{url}: {exc}")
            return None

    def page(self) -> Response | None:
        """The home page over HTTPS, following redirects on the same host (at most 5)."""
        url = self.target.https_url + "/"
        for _ in range(6):
            parts = urlsplit(url)
            path = (parts.path or "/") + ("?" + parts.query if parts.query else "")
            resp = self.get(path, max_bytes=65536)
            if resp is None or resp.status not in (301, 302, 303, 307, 308):
                return resp
            location = resp.header("location")
            if not location:
                return resp
            nxt = urljoin(url, location)
            if urlsplit(nxt).scheme != "https" or urlsplit(nxt).hostname != self.target.host:
                return resp
            url = nxt
        return resp

    def plain(self) -> Response | None:
        """GET the plain-HTTP home page, without following redirects."""
        try:
            return fetch(self.target.plain_url + "/", timeout=self.timeout, max_bytes=0)
        except FetchError:
            return None
