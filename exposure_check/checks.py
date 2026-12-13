"""Checks of what your own domain and repositories expose to the internet.

Each check returns a list of Finding objects. Network access goes through small injectable
functions (resolve_txt, fetch_ct, tls_info, http_head) so every check is testable offline.
"""

from __future__ import annotations

import datetime as dt
import json
import math
import re
import socket
import ssl
import subprocess
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Iterable

SEVERITIES = ("info", "low", "medium", "high")


@dataclass
class Finding:
    check: str
    severity: str
    title: str
    detail: str = ""
    fix: str = ""

    def to_dict(self) -> dict:
        return {"check": self.check, "severity": self.severity, "title": self.title, "detail": self.detail, "fix": self.fix}


# ----------------------------------------------------------------------------- network helpers
def resolve_txt(name: str) -> list[str]:
    import dns.exception
    import dns.resolver

    try:
        answers = dns.resolver.resolve(name, "TXT", lifetime=8)
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers):
        return []
    except dns.exception.Timeout:
        raise RuntimeError(f"DNS timeout for {name}")
    return [b"".join(r.strings).decode("utf-8", "replace") for r in answers]


def fetch_ct(domain: str) -> list[dict]:
    """Certificates logged for the domain and its subdomains (crt.sh JSON API)."""
    url = f"https://crt.sh/?q=%25.{domain}&output=json"
    req = urllib.request.Request(url, headers={"User-Agent": "exposure-check"})
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.loads(r.read().decode())


def tls_info(host: str, port: int = 443) -> dict:
    ctx = ssl.create_default_context()
    with socket.create_connection((host, port), timeout=10) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as tls:
            cert = tls.getpeercert()
            return {"version": tls.version(), "not_after": cert["notAfter"], "subject": dict(x[0] for x in cert["subject"])}


def http_head(url: str) -> dict[str, str]:
    req = urllib.request.Request(url, method="GET", headers={"User-Agent": "exposure-check"})
    with urllib.request.urlopen(req, timeout=15) as r:
        return {k.lower(): v for k, v in r.headers.items()}


# ----------------------------------------------------------------------------- e-mail authentication
def check_email(domain: str, resolve: Callable[[str], list[str]] = resolve_txt,
                dkim_selectors: Iterable[str] = ("default", "google", "selector1", "selector2", "k1", "mail")) -> list[Finding]:
    out: list[Finding] = []
    spf = [r for r in resolve(domain) if r.lower().startswith("v=spf1")]
    if not spf:
        out.append(Finding("email", "high", "No SPF record", f"{domain} publishes no v=spf1 TXT record, so anyone can send mail claiming to be from it.",
                           f'Add a TXT record on {domain}: "v=spf1 include:<your mail provider> -all".'))
    elif len(spf) > 1:
        out.append(Finding("email", "high", "Several SPF records", "Receivers treat more than one v=spf1 record as a permanent error.", "Merge them into one record."))
    else:
        rec = spf[0].lower()
        if rec.rstrip().endswith("+all") or " +all" in rec:
            out.append(Finding("email", "high", "SPF allows every sender (+all)", spf[0], "End the record with -all or ~all."))
        elif "?all" in rec or not re.search(r"[-~]all\b", rec):
            out.append(Finding("email", "medium", "SPF does not reject unlisted senders", spf[0], "End the record with -all (or ~all while testing)."))
        lookups = len(re.findall(r"\b(include:|a\b|a:|mx\b|mx:|ptr|exists:|redirect=)", rec))
        if lookups > 10:
            out.append(Finding("email", "medium", "SPF needs more than 10 DNS lookups", f"{lookups} mechanisms that cause lookups", "Flatten includes you do not need."))

    dmarc = [r for r in resolve(f"_dmarc.{domain}") if r.lower().startswith("v=dmarc1")]
    if not dmarc:
        out.append(Finding("email", "high", "No DMARC record", f"_dmarc.{domain} has no v=DMARC1 record, so receivers have no policy for spoofed mail.",
                           f'Start with TXT _dmarc.{domain} "v=DMARC1; p=none; rua=mailto:dmarc@{domain}", then move to p=quarantine or p=reject.'))
    else:
        tags = dict(t.strip().split("=", 1) for t in dmarc[0].split(";") if "=" in t)
        tags = {k.strip().lower(): v.strip().lower() for k, v in tags.items()}
        policy = tags.get("p", "none")
        if policy == "none":
            out.append(Finding("email", "medium", "DMARC policy is p=none (monitoring only)", dmarc[0], "Move to p=quarantine, then p=reject, once reports show legitimate mail passes."))
        if "rua" not in tags:
            out.append(Finding("email", "low", "DMARC has no aggregate report address (rua)", dmarc[0], "Add rua=mailto:... to see who sends mail as your domain."))
        if tags.get("pct", "100") != "100" and policy != "none":
            out.append(Finding("email", "low", f"DMARC applies to only {tags['pct']}% of mail", dmarc[0], "Raise pct to 100."))

    found = [s for s in dkim_selectors if any("p=" in r.lower() for r in resolve(f"{s}._domainkey.{domain}"))]
    if found:
        out.append(Finding("email", "info", "DKIM keys found", "selectors: " + ", ".join(found)))
    else:
        out.append(Finding("email", "low", "No DKIM key under common selectors",
                           "Checked: " + ", ".join(dkim_selectors) + ". Your provider may use another selector.",
                           "Look up the selector in a message header (DKIM-Signature: s=...) and pass it with --dkim-selector."))
    return out


# ----------------------------------------------------------------------------- certificate transparency
RISKY_NAMES = re.compile(r"(^|[.-])(dev|test|staging|stage|uat|qa|admin|internal|vpn|jenkins|gitlab|git|grafana|kibana|old|backup|beta|preprod)([.-]|$)")


def check_ct(domain: str, fetch: Callable[[str], list[dict]] = fetch_ct) -> list[Finding]:
    entries = fetch(domain)
    names: set[str] = set()
    for e in entries:
        for n in str(e.get("name_value", "")).split("\n"):
            n = n.strip().lower().lstrip("*.")
            if n == domain or n.endswith("." + domain):
                names.add(n)
    out = [Finding("ct", "info", f"{len(names)} names in public certificate logs",
                   ", ".join(sorted(names)[:50]) + (" ..." if len(names) > 50 else ""),
                   "Every name on a public certificate is visible to everyone; keep the list to what should be public.")]
    risky = sorted(n for n in names if RISKY_NAMES.search(n[: -len(domain) - 1] if n != domain else ""))
    if risky:
        out.append(Finding("ct", "medium", "Development or admin hosts appear in certificate logs", ", ".join(risky),
                           "Make sure these hosts need to be reachable from the internet; otherwise restrict them by VPN or IP allow list."))
    return out


# ----------------------------------------------------------------------------- TLS and HTTP headers
REQUIRED_HEADERS = {
    "strict-transport-security": ("medium", "Add Strict-Transport-Security: max-age=31536000; includeSubDomains"),
    "content-security-policy": ("medium", "Define a Content-Security-Policy; start from default-src 'self'"),
    "x-content-type-options": ("low", "Add X-Content-Type-Options: nosniff"),
    "referrer-policy": ("low", "Add Referrer-Policy: strict-origin-when-cross-origin"),
}


def check_web(host: str, tls: Callable[[str], dict] = tls_info, head: Callable[[str], dict] = http_head,
              now: dt.datetime | None = None) -> list[Finding]:
    out: list[Finding] = []
    now = now or dt.datetime.now(dt.timezone.utc)
    try:
        info = tls(host)
    except (OSError, ssl.SSLError) as e:
        return [Finding("web", "high", f"TLS connection to {host}:443 failed", str(e), "Check the certificate chain and that the host serves HTTPS.")]
    expires = dt.datetime.strptime(info["not_after"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=dt.timezone.utc)
    days = (expires - now).days
    if days < 0:
        out.append(Finding("web", "high", "Certificate expired", f"expired {-days} days ago ({info['not_after']})", "Renew it and automate renewal."))
    elif days < 14:
        out.append(Finding("web", "medium", f"Certificate expires in {days} days", info["not_after"], "Check that automatic renewal works."))
    else:
        out.append(Finding("web", "info", f"Certificate valid for {days} more days", info["not_after"]))
    if info["version"] in ("TLSv1", "TLSv1.1", "SSLv3"):
        out.append(Finding("web", "high", f"Server negotiated {info['version']}", "", "Disable TLS 1.0 and 1.1."))

    try:
        headers = head(f"https://{host}/")
    except OSError as e:
        out.append(Finding("web", "low", "Could not fetch the home page", str(e)))
        return out
    for name, (sev, fix) in REQUIRED_HEADERS.items():
        if name not in headers:
            out.append(Finding("web", sev, f"Missing {name} header", f"https://{host}/", fix))
    for leak in ("server", "x-powered-by", "x-aspnet-version"):
        value = headers.get(leak, "")
        if re.search(r"\d", value):
            out.append(Finding("web", "low", f"{leak} header reveals a version", f"{leak}: {value}", "Remove version numbers from response headers."))
    return out


# ----------------------------------------------------------------------------- secrets in git history
SECRET_PATTERNS = [
    ("AWS access key", re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("GitHub token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")),
    ("Slack token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("Stripe secret key", re.compile(r"\b(sk|rk)_live_[0-9A-Za-z]{20,}\b")),
    ("Telegram bot token", re.compile(r"\b\d{8,10}:AA[0-9A-Za-z_\-]{33}\b")),
    # the header alone (in a detection rule, say) is not a key: require a base64 body after it
    ("Private key", re.compile(r"-----BEGIN (RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----\s*(?:[A-Za-z0-9+/=]{40,}\s*){3,}")),
    ("Password in a URL", re.compile(r"\b[a-z][a-z0-9+.-]*://[^/\s:@]+:([^/\s:@]{6,})@(?!localhost\b|127\.0\.0\.1\b|\[::1\])[^\s/]+")),
]
GENERIC = re.compile(r"""(?i)\b(api[_-]?key|secret|token|passw(or)?d)\b\s*[:=]\s*["']([^"'\s]{16,})["']""")
PLACEHOLDER = re.compile(r"(?i)(example|changeme|change-me|your[_-]|xxxx|dummy|placeholder|test|<|\$\{|\{\{)")


def entropy(s: str) -> float:
    counts = {c: s.count(c) for c in set(s)}
    return -sum(n / len(s) * math.log2(n / len(s)) for n in counts.values())


def mask(s: str) -> str:
    return s[:4] + "…" + s[-2:] if len(s) > 8 else "…"


TEST_PATH = re.compile(r"(^|/)(tests?|spec|__tests__|fixtures?|testdata)/|(^|/)test_[^/]*$|\.test\.[a-z]+$|_test\.[a-z]+$")


def scan_text(text: str, where: str) -> list[Finding]:
    """Findings in test files are kept but marked low: test vectors and fixtures look like secrets."""
    found = _scan(text, where)
    if TEST_PATH.search(where.split(" @ ")[0]):
        for f in found:
            f.severity = "low"
            f.title += " (in a test file)"
            f.fix = "Check that this is a test value and not a real credential; " + f.fix[0].lower() + f.fix[1:]
    return found


def _scan(text: str, where: str) -> list[Finding]:
    out = []
    for name, rx in SECRET_PATTERNS:
        for m in rx.finditer(text):
            value = m.group(1) if name == "Password in a URL" else m.group(0)
            if PLACEHOLDER.search(value):
                continue
            out.append(Finding("secrets", "high", f"{name} committed", f"{where}: {mask(value)}",
                               "Revoke and rotate it first, then remove it from history (git filter-repo) and force-push."))
    for m in GENERIC.finditer(text):
        value = m.group(3)
        if PLACEHOLDER.search(value) or entropy(value) < 3.5:
            continue
        out.append(Finding("secrets", "medium", f"Possible hard-coded {m.group(1).lower()}", f"{where}: {mask(value)}",
                           "Move it to an environment variable or a secret store, and rotate it if it was real."))
    return out


def check_repo(path: Path, max_commits: int = 2000) -> list[Finding]:
    """Scans every blob that ever existed in the repository's history (up to max_commits)."""
    def git(*args: str) -> str:
        return subprocess.run(["git", "-C", str(path), *args], capture_output=True, text=True, check=True).stdout

    seen: set[str] = set()
    out: list[Finding] = []
    for commit in git("rev-list", "--all", f"--max-count={max_commits}").split():
        for line in git("ls-tree", "-r", "-l", commit).splitlines():
            meta, name = line.split("\t", 1)
            _, kind, sha, size = meta.split()
            if kind != "blob" or sha in seen or size == "-" or int(size) > 2_000_000:
                continue
            seen.add(sha)
            data = subprocess.run(["git", "-C", str(path), "cat-file", "blob", sha], capture_output=True, check=True).stdout
            if b"\0" in data[:8000]:
                continue
            out += scan_text(data.decode("utf-8", "replace"), f"{name} @ {commit[:8]}")
    # one finding per secret value and file is enough
    unique = {(f.title, f.detail.split(" @ ")[0], f.detail.rsplit(": ", 1)[-1]): f for f in out}
    return list(unique.values())
