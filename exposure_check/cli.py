"""exposure-check [--domain D] [--host H] [--repo PATH] [--json]

Checks only what you point it at. Run it on domains, hosts and repositories you own or are
authorized to assess.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .checks import SEVERITIES, Finding, check_ct, check_email, check_repo, check_web

COLORS = {"high": "\033[1;31m", "medium": "\033[1;33m", "low": "\033[36m", "info": "\033[2m"}


def run(args: argparse.Namespace) -> list[Finding]:
    findings: list[Finding] = []

    def guard(name: str, fn):
        try:
            findings.extend(fn())
        except Exception as e:   # one failing check must not hide the others
            findings.append(Finding(name, "low", f"{name} check could not run", str(e)))

    for domain in args.domain:
        selectors = tuple(args.dkim_selector) or ("default", "google", "selector1", "selector2", "k1", "mail")
        guard("email", lambda: check_email(domain, dkim_selectors=selectors))
        if not args.no_ct:
            guard("ct", lambda: check_ct(domain))
    for host in args.host:
        guard("web", lambda: check_web(host))
    for repo in args.repo:
        guard("secrets", lambda: check_repo(Path(repo)))
    return findings


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="exposure-check", description=__doc__.split("\n\n")[0])
    ap.add_argument("--domain", action="append", default=[], help="e-mail authentication (SPF, DMARC, DKIM) and certificate transparency")
    ap.add_argument("--host", action="append", default=[], help="TLS certificate and HTTP security headers of https://HOST/")
    ap.add_argument("--repo", action="append", default=[], help="secrets anywhere in a local git repository's history")
    ap.add_argument("--dkim-selector", action="append", default=[], help="DKIM selector to look up (repeatable)")
    ap.add_argument("--no-ct", action="store_true", help="skip the certificate transparency lookup")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--version", action="version", version=__version__)
    args = ap.parse_args(argv)
    if not (args.domain or args.host or args.repo):
        ap.error("give at least one --domain, --host or --repo")

    findings = sorted(run(args), key=lambda f: -SEVERITIES.index(f.severity))
    if args.json:
        print(json.dumps([f.to_dict() for f in findings], indent=2))
    else:
        color = sys.stdout.isatty()
        for f in findings:
            tag = f"{COLORS[f.severity] if color else ''}{f.severity.upper():<6}{chr(27) + '[0m' if color else ''}"
            print(f"{tag} [{f.check}] {f.title}")
            if f.detail:
                print(f"       {f.detail}")
            if f.fix:
                print(f"       fix: {f.fix}")
        counts = {s: sum(f.severity == s for f in findings) for s in SEVERITIES}
        print(f"\n{counts['high']} high, {counts['medium']} medium, {counts['low']} low, {counts['info']} info")
    worst = max((SEVERITIES.index(f.severity) for f in findings), default=0)
    return 2 if worst == 3 else 1 if worst == 2 else 0


if __name__ == "__main__":
    sys.exit(main())
