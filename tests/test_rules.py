import importlib.util
import re
import time
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from jwt_toolkit.core.auditor import audit_hmac_secret, audit_public_key, run_audit
from jwt_toolkit.core.rules import RULES, Evidence, Severity, find_rule, rule

ROOT = Path(__file__).resolve().parents[1]
NOW = int(time.time())
BASE = {"alg": "RS256", "typ": "JWT"}


def _ids(header=None, payload=None, *, required=frozenset(), signature=None):
    report = run_audit(
        header if header is not None else BASE,
        payload if payload is not None else {},
        required_claims=frozenset(required),
        signature=signature,
    )
    return {f.rule for f in report.findings}


def _rsa_pem(bits: int) -> bytes:
    key = rsa.generate_private_key(public_exponent=65537, key_size=bits)
    return key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )


# One input per rule that makes the auditor report it.
TRIGGERS = {
    "JWT101": lambda: _ids({"alg": "none"}),
    "JWT102": lambda: _ids({"alg": "hs256", "typ": "JWT"}),
    "JWT103": lambda: _ids({"alg": "HS256", "typ": "JWT"}),
    "JWT104": lambda: _ids({"alg": "EdDSA", "typ": "JWT"}),
    "JWT105": _ids,
    "JWT106": lambda: _ids({"alg": "XX1", "typ": "JWT"}),
    "JWT107": lambda: _ids({"alg": "HS256", "jku": "https://keys.example"}),
    "JWT110": lambda: _ids({"alg": "RS256"}),
    "JWT111": _ids,
    "JWT112": lambda: _ids({**BASE, "typ": "foo"}),
    "JWT120": lambda: _ids({**BASE, "kid": 5}),
    "JWT121": lambda: _ids({**BASE, "kid": "../etc/passwd"}),
    "JWT122": lambda: _ids({**BASE, "kid": "key-1"}),
    "JWT130": lambda: _ids({**BASE, "jwk": {}}),
    "JWT131": lambda: _ids({**BASE, "jku": "http://keys.example"}),
    "JWT132": lambda: _ids({**BASE, "x5u": "https://keys.example"}),
    "JWT133": lambda: _ids({**BASE, "x5c": "not-a-list"}),
    "JWT134": lambda: _ids({**BASE, "x5c": ["MIIB"]}),
    "JWT140": lambda: _ids({**BASE, "crit": "exp"}),
    "JWT141": lambda: _ids({**BASE, "crit": []}),
    "JWT142": lambda: _ids({**BASE, "crit": ["ext"]}),
    "JWT143": lambda: _ids({**BASE, "crit": ["ext"], "ext": 1}),
    "JWT150": lambda: _ids({**BASE, "b64": False}),
    "JWT151": lambda: _ids({**BASE, "b64": True}),
    "JWT152": lambda: _ids({**BASE, "b64": "no"}),
    "JWT201": lambda: _ids(payload={}),
    "JWT202": lambda: _ids(payload={"exp": "soon"}),
    "JWT203": lambda: _ids(payload={"exp": NOW - 10}),
    "JWT204": lambda: _ids(payload={"exp": NOW + 40 * 86400}),
    "JWT205": lambda: _ids(payload={"exp": NOW + 60, "iat": NOW}),
    "JWT210": lambda: _ids(payload={"nbf": "later"}),
    "JWT211": lambda: _ids(payload={"nbf": NOW + 3600}),
    "JWT212": lambda: _ids(payload={"nbf": NOW - 10}),
    "JWT220": lambda: _ids(payload={"iat": "now"}),
    "JWT221": lambda: _ids(payload={"iat": NOW, "exp": NOW - 100}),
    "JWT222": lambda: _ids(payload={"iat": NOW + 86400}),
    "JWT223": lambda: _ids(payload={"iat": NOW}),
    "JWT301": lambda: _ids(payload={}),
    "JWT302": lambda: _ids(payload={}),
    "JWT303": lambda: _ids(payload={}, required={"tenant"}),
    "JWT304": lambda: _ids(payload={"iss": 1}),
    "JWT310": lambda: _ids(payload={"password": "x"}),
    "JWT311": lambda: _ids(payload={"user": {"mail": "a@b.example"}}),
    "JWT312": lambda: _ids(payload={"card": "4111111111111111"}),
    "JWT401": lambda: _ids({"alg": "HS256"}, signature=""),
    "JWT410": lambda: {
        f.rule for f in audit_hmac_secret(b"x" * 32, "HS256", in_common_wordlist=True)
    },
    "JWT411": lambda: {
        f.rule for f in audit_hmac_secret(b"short", "HS256", in_common_wordlist=False)
    },
    "JWT412": lambda: {
        f.rule for f in audit_hmac_secret(b"x" * 32, "HS256", in_common_wordlist=False)
    },
    "JWT420": lambda: {f.rule for f in audit_public_key(_rsa_pem(1024))},
    "JWT421": lambda: {f.rule for f in audit_public_key(_rsa_pem(2048))},
}


@pytest.mark.parametrize("rule_id", sorted(TRIGGERS))
def test_each_rule_is_reported_for_its_trigger(rule_id):
    assert rule_id in TRIGGERS[rule_id]()


def test_every_catalogued_rule_has_a_trigger():
    assert set(TRIGGERS) == {r.id for r in RULES}


def test_every_rule_the_auditor_emits_is_catalogued():
    source = (ROOT / "jwt_toolkit" / "core" / "auditor.py").read_text(encoding="utf-8")
    emitted = set(re.findall(r'rule="(JWT\d{3})"', source))
    assert emitted == {r.id for r in RULES}
    assert source.count("Finding(") == len(re.findall(r'rule="JWT\d{3}"', source))


def test_ids_and_names_are_unique_and_well_formed():
    ids = [r.id for r in RULES]
    names = [r.name for r in RULES]
    assert len(set(ids)) == len(ids)
    assert len(set(names)) == len(names)
    assert ids == sorted(ids)
    for r in RULES:
        assert re.fullmatch(r"JWT[1-4]\d{2}", r.id)
        assert re.fullmatch(r"[a-z0-9]+(-[a-z0-9]+)*", r.name)
        assert r.severities and r.title and r.summary and r.remediation


def test_finding_severity_is_one_the_rule_allows():
    report = run_audit(
        {"alg": "HS256", "kid": "../x", "jku": "http://x", "crit": []},
        {"exp": NOW + 40 * 86400, "email": "a@b.example", "card": "4111111111111111"},
        signature="",
    )
    for finding in report.findings:
        assert finding.severity in rule(finding.rule).severities


def test_jti_and_claim_rules_escalate_when_required():
    report = run_audit(BASE, {}, required_claims=frozenset({"jti", "iss"}))
    by_field = {f.field: f for f in report.findings}
    assert by_field["jti"].severity is Severity.WARN
    assert by_field["iss"].severity is Severity.WARN
    assert by_field["aud"].severity is Severity.INFO


def test_key_rules_are_verified_evidence_and_token_rules_are_not():
    assert all(
        f.evidence is Evidence.VERIFIED
        for f in audit_hmac_secret(b"s", "HS256", in_common_wordlist=True)
    )
    report = run_audit({"alg": "HS256"}, {})
    assert {f.evidence for f in report.findings} == {Evidence.OBSERVATION}


def test_find_rule_accepts_id_in_any_case_and_name():
    assert find_rule("JWT101") is find_rule("jwt101") is find_rule("alg-none")
    assert find_rule(" alg-none ") is not None
    assert find_rule("JWT999") is None
    assert find_rule("") is None


def test_rules_doc_is_up_to_date():
    spec = importlib.util.spec_from_file_location("gen", ROOT / "scripts" / "generate_rules_doc.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    current = (ROOT / "docs" / "rules.md").read_text(encoding="utf-8")
    assert current == module.render(), "run make rules-doc"
    for r in RULES:
        assert f"### {r.id} `{r.name}`" in current
