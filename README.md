<div align="center">

# exposure-check

**What your own domain and repositories reveal to the internet, in one command.**

[![CI](https://github.com/aitanibadova-commits/exposure-check/actions/workflows/ci.yml/badge.svg)](https://github.com/aitanibadova-commits/exposure-check/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.10%E2%80%933.13-3776AB?logo=python&logoColor=white)
![license](https://img.shields.io/badge/license-MIT-blue)

</div>

---

Attackers start with what is public: mail records that allow spoofing, forgotten staging hosts
listed in certificate logs, missing security headers, and keys pushed to a repository years ago.
exposure-check looks at the same things for **assets you own**, and says how to fix each finding.

| Check | Option | What it finds |
|---|---|---|
| **E-mail authentication** | `--domain` | Missing or several SPF records, `+all` / `?all`, more than 10 SPF lookups; missing DMARC, `p=none`, no `rua`, `pct` below 100; DKIM keys under common or given selectors |
| **Certificate transparency** | `--domain` | Every host name that appears on a public certificate for the domain; development and admin hosts (`staging`, `jenkins`, `vpn`, `grafana`, …) |
| **TLS and HTTP** | `--host` | Expired or soon-expiring certificate, TLS 1.0/1.1, missing HSTS / CSP / `nosniff` / `Referrer-Policy`, version numbers in `Server` or `X-Powered-By` |
| **Secrets in git** | `--repo` | AWS, GitHub, Slack, Google, Stripe and Telegram tokens, private keys, passwords in URLs and high-entropy hard-coded secrets, in **every blob of the history**, not only the current files |

```console
$ exposure-check --domain example.org --host www.example.org --repo ~/src/app
HIGH   [email] No DMARC record
       _dmarc.example.org has no v=DMARC1 record, so receivers have no policy for spoofed mail.
       fix: Start with TXT _dmarc.example.org "v=DMARC1; p=none; rua=mailto:dmarc@example.org", then move to p=quarantine or p=reject.
HIGH   [secrets] AWS access key committed
       config/settings.py @ 3f9c21ab: AKIA…5Q
       fix: Revoke and rotate it first, then remove it from history (git filter-repo) and force-push.
MEDIUM [ct] Development or admin hosts appear in certificate logs
       jenkins.example.org, staging.example.org
...
```

The exit status is 2 when there is a high finding, 1 for medium and 0 otherwise, so it works as a
CI gate. `--json` prints machine-readable findings.

## Install

```sh
pip install git+https://github.com/aitanibadova-commits/exposure-check
exposure-check --domain example.org --dkim-selector s1 --host example.org
```

## Design notes

- **Secrets are masked.** A report shows `AKIA…5Q`, never the value, so the report itself does not
  leak what it found.
- **False positives are handled on purpose.**
  - A private-key header without a key body is not reported, so detection rules that mention
    `BEGIN RSA PRIVATE KEY` pass.
  - Passwords in `localhost` URLs (CI service containers) are ignored.
  - Placeholders (`your-api-key`, `changeme`, `${VAR}`) are skipped.
  - Findings in test files are reported as low.
- **Every check is offline-testable.** DNS, certificate-log, TLS and HTTP access go through small
  functions that the tests replace, so the suite runs without network.
- **The CI scans this repository's own history** on every push.

Running it over all 20 repositories of this account found nothing above low. The low findings are
four RFC test vectors in unit tests.

## Scope

Use it on domains, hosts and repositories that you own or are authorized to assess. It looks only
at what you point it at. It does not collect information about people, and it never sends
anything except standard DNS, HTTPS and certificate-log queries.

## License

MIT
