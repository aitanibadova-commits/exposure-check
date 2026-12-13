from __future__ import annotations

import datetime as dt
import subprocess

from exposure_check import cli
from exposure_check.checks import check_ct, check_email, check_repo, check_web, scan_text


def dns(records: dict[str, list[str]]):
    return lambda name: records.get(name, [])


def titles(findings):
    return {f.title for f in findings}


def test_missing_spf_and_dmarc():
    t = titles(check_email("example.org", dns({})))
    assert "No SPF record" in t and "No DMARC record" in t


def test_good_mail_setup_is_quiet():
    f = check_email("example.org", dns({
        "example.org": ["v=spf1 include:_spf.example.net -all"],
        "_dmarc.example.org": ["v=DMARC1; p=reject; rua=mailto:d@example.org"],
        "selector1._domainkey.example.org": ["v=DKIM1; k=rsa; p=MIIBIjANBgkq"],
    }))
    assert [x.severity for x in f] == ["info"]
    assert "selector1" in f[0].detail


def test_weak_mail_setup():
    t = titles(check_email("example.org", dns({
        "example.org": ["v=spf1 +all"],
        "_dmarc.example.org": ["v=DMARC1; p=none"],
    })))
    assert "SPF allows every sender (+all)" in t
    assert "DMARC policy is p=none (monitoring only)" in t
    assert "DMARC has no aggregate report address (rua)" in t
    assert "No DKIM key under common selectors" in t


def test_two_spf_records():
    t = titles(check_email("example.org", dns({"example.org": ["v=spf1 -all", "v=spf1 mx -all"]})))
    assert "Several SPF records" in t


def test_ct_names_and_risky_hosts():
    entries = [{"name_value": "example.org\nwww.example.org"}, {"name_value": "*.staging.example.org"},
               {"name_value": "jenkins.example.org"}, {"name_value": "evil-example.org"}]
    f = check_ct("example.org", lambda d: entries)
    assert f[0].title == "4 names in public certificate logs"
    assert "evil-example.org" not in f[0].detail
    assert f[1].detail == "jenkins.example.org, staging.example.org"


def test_web_expired_cert_and_missing_headers():
    now = dt.datetime(2026, 12, 13, tzinfo=dt.timezone.utc)
    f = check_web("example.org", tls=lambda h: {"version": "TLSv1.3", "not_after": "Dec  1 00:00:00 2026 GMT", "subject": {}},
                  head=lambda u: {"server": "nginx/1.18.0", "x-content-type-options": "nosniff"}, now=now)
    t = titles(f)
    assert "Certificate expired" in t
    assert "Missing strict-transport-security header" in t and "Missing content-security-policy header" in t
    assert "Missing x-content-type-options header" not in t
    assert "server header reveals a version" in t


def test_web_good():
    now = dt.datetime(2026, 12, 13, tzinfo=dt.timezone.utc)
    headers = {"strict-transport-security": "max-age=31536000", "content-security-policy": "default-src 'self'",
               "x-content-type-options": "nosniff", "referrer-policy": "no-referrer", "server": "nginx"}
    f = check_web("example.org", tls=lambda h: {"version": "TLSv1.3", "not_after": "Mar  1 00:00:00 2027 GMT", "subject": {}},
                  head=lambda u: headers, now=now)
    assert [x.severity for x in f] == ["info"]


# Fake credentials assembled at run time, so this file itself contains none.
AWS = "AKIA" + "Q3EGRZ7NX4TBW2M5"
GH = "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"


def test_scan_text():
    text = f'aws_key = "{AWS}"\ntoken: {GH}\npassword = "correct-horse-battery-staple-9X"\napi_key = "your-api-key-here-xxxxxxxx"\n'
    f = scan_text(text, "config.py")
    t = titles(f)
    assert "AWS access key committed" in t and "GitHub token committed" in t
    assert "Possible hard-coded password" in t
    assert all("here" not in x.detail for x in f)        # placeholder ignored
    assert all(AWS not in x.detail for x in f)           # values are masked


def test_repo_history_scan(tmp_path):
    def git(*a):
        subprocess.run(["git", "-C", str(tmp_path), *a], check=True, capture_output=True)
    git("init", "-q")
    git("config", "user.email", "t@example.org")
    git("config", "user.name", "t")
    (tmp_path / "app.py").write_text(f'KEY = "{AWS}"\n')
    git("add", ".")
    git("commit", "-qm", "add key")
    (tmp_path / "app.py").write_text('import os\nKEY = os.environ["KEY"]\n')
    git("commit", "-qam", "remove key")
    f = check_repo(tmp_path)
    assert len(f) == 1 and f[0].title == "AWS access key committed"   # found in history, not in HEAD


def test_cli_exit_status(tmp_path, capsys):
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    assert cli.main(["--repo", str(tmp_path)]) == 0
    assert "0 high" in capsys.readouterr().out


def test_false_positive_guards():
    rule = '$rsa = "-----BEGIN RSA PRIVATE KEY-----"\n'
    assert scan_text(rule, "rules/default.rules") == []
    key = "-----BEGIN OPENSSH PRIVATE KEY-----\n" + "\n".join(["b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtz"] * 4)
    assert titles(scan_text(key, "deploy/id_ed25519")) == {"Private key committed"}
    assert scan_text("DATABASE_URL: postgresql://app:app-secret@localhost:5432/app", "ci.yml") == []
    assert titles(scan_text("DATABASE_URL: postgresql://app:Zx81-secret@db.example.org/app", "ci.yml")) == {"Password in a URL committed"}
    f = scan_text(f'KEY = "{AWS}"', "tests/test_api.py @ abc")
    assert f[0].severity == "low" and "(in a test file)" in f[0].title
