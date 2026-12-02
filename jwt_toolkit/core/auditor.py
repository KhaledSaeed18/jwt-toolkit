import re
import time
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from enum import Enum

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.asymmetric.types import PublicKeyTypes

from jwt_toolkit.core.algorithms import ASYMMETRIC_ALGORITHMS as _SIGNING_ASYMMETRIC_ALGORITHMS
from jwt_toolkit.core.algorithms import SUPPORTED_ALGORITHMS, canonical_algorithm
from jwt_toolkit.core.claims import IAT_FUTURE_LEEWAY_SECONDS, is_numeric_date
from jwt_toolkit.core.encoding import JsonObject
from jwt_toolkit.core.rules import Evidence, Rule, Severity, rule

__all__ = [
    "ASYMMETRIC_ALGORITHMS",
    "SENSITIVE_FIELDS",
    "SYMMETRIC_ALGORITHMS",
    "Evidence",
    "Finding",
    "Grade",
    "Report",
    "Rule",
    "Severity",
    "audit",
    "audit_hmac_secret",
    "audit_public_key",
    "run_audit",
]

# Symmetric algorithms — vulnerable to offline brute-force if the secret is weak.
SYMMETRIC_ALGORITHMS = set(SUPPORTED_ALGORITHMS)

# Asymmetric algorithms — public/private key pairs, no shared secret to crack.
ASYMMETRIC_ALGORITHMS = set(_SIGNING_ASYMMETRIC_ALGORITHMS)

# Lifetime tiers, evaluated longest-first so the most severe match wins.
# Severity is derived in _audit_expiry to keep the table flat and editable.
_LIFETIME_TIERS: tuple[tuple[int, str], ...] = (
    (60 * 60 * 24 * 30, "more than 30 days"),
    (60 * 60 * 24, "more than 24 hours"),
    (60 * 60, "more than 1 hour"),
)

# RFC 7518 3.2: an HMAC key must be at least as long as the hash output.
_MIN_HMAC_SECRET_BYTES = {"HS256": 32, "HS384": 48, "HS512": 64}

# NIST SP 800-131A disallows RSA keys under 2048 bits for signatures.
_MIN_RSA_KEY_BITS = 2048

# Header parameters that smuggle a key into the token itself.
# An attacker who controls these can sometimes coerce the verifier into trusting their key.
_KEY_SMUGGLING_HEADERS = ("jwk", "jku", "x5u", "x5c")

# CVE references attached to findings whose shape matches a known disclosed vulnerability.
# Keep the catalogue narrow — only well-known CVEs that map cleanly to a single header pattern.
_CVE_ALG_NONE = "CVE-2015-2951"
_CVE_HS_RS_CONFUSION = "CVE-2016-10555"
_CVE_JWK_INJECTION = "CVE-2018-0114"

# Characters that have caused real-world `kid` injection bugs
# (path traversal, SQLi, command injection, null-byte truncation).
# "/" is intentionally excluded — it is a legitimate path separator in
# key IDs like "prod-key/v1"; ".." already catches actual path traversal.
_KID_DANGEROUS_CHARS = ("..", "\\", "\x00", "'", '"', ";", "`", "$(")

# Acceptable `typ` values per RFC 7519 / RFC 9068 (access tokens).
_VALID_TYP_VALUES = {"JWT", "AT+JWT"}

# Heuristics for sensitive-value scanning. Conservative on purpose — we'd rather
# miss a borderline case than spam the report with false positives.
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_DIGITS_ONLY_RE = re.compile(r"^\d{13,19}$")

# Field names that should never appear in a JWT payload (encoded, not encrypted).
SENSITIVE_FIELDS = {
    "password",
    "passwd",
    "pwd",
    "secret",
    "api_key",
    "apikey",
    "token",
    "access_token",
    "refresh_token",
    "ssn",
    "credit_card",
    "card_number",
    "cvv",
    "email",  # email is borderline but common enough to flag
}


# Letter grade derived from the set of findings.
class Grade(Enum):
    A = "A"
    B = "B"
    C = "C"
    F = "F"


# Stable sort order for findings — CRITICAL first, PASS last.
_SEVERITY_ORDER = {
    Severity.CRITICAL: 0,
    Severity.WARN: 1,
    Severity.INFO: 2,
    Severity.PASS: 3,
}


@dataclass(frozen=True)
class Finding:
    severity: Severity
    field: str
    message: str
    # Short, actionable next step. Optional so legacy callers stay valid.
    recommendation: str | None = None
    # The catalogue ID (core/rules.py); every finding the auditor emits carries one.
    rule: str | None = None

    @property
    def rule_entry(self) -> Rule | None:
        return rule(self.rule) if self.rule else None

    @property
    def evidence(self) -> Evidence | None:
        entry = self.rule_entry
        return entry.evidence if entry else None


@dataclass(frozen=True)
class Report:
    findings: tuple[Finding, ...]
    grade: Grade
    counts: dict[Severity, int] = field(default_factory=dict)


# Public entry point. The command layer should only ever call this — never the
# individual `_audit_*` helpers or `audit()` directly — so grading and sorting
# stay in lockstep with the findings.
def run_audit(
    header: JsonObject,
    payload: JsonObject,
    *,
    required_claims: frozenset[str] = frozenset(),
    signature: str | None = None,
    key_findings: Iterable[Finding] = (),
) -> Report:
    # `signature` enables the stripped-signature check; `key_findings` come from
    # audit_hmac_secret / audit_public_key when the caller supplied key material.
    findings = tuple(
        sorted(
            [
                *audit(header, payload, required_claims=required_claims),
                *_audit_signature(header, signature),
                *key_findings,
            ],
            key=_finding_sort_key,
        )
    )
    return Report(
        findings=findings,
        grade=_grade(findings),
        counts=_count_by_severity(findings),
    )


# Legacy in-module entry point. Kept because `run_audit` composes it.
def audit(
    header: JsonObject,
    payload: JsonObject,
    *,
    required_claims: frozenset[str] = frozenset(),
) -> list[Finding]:
    findings: list[Finding] = []
    findings.extend(_audit_algorithm(header))
    findings.extend(_audit_typ(header))
    findings.extend(_audit_kid_injection(header))
    findings.extend(_audit_header_key_smuggling(header))
    findings.extend(_audit_alg_key_confusion(header))
    findings.extend(_audit_crit(header))
    findings.extend(_audit_b64(header))
    findings.extend(_audit_expiry(payload))
    findings.extend(_audit_nbf(payload))
    findings.extend(_audit_iat(payload))
    findings.extend(_audit_jti(payload, required="jti" in required_claims))
    findings.extend(_audit_claims(payload, required_claims=required_claims))
    findings.extend(_audit_claim_types(payload))
    findings.extend(_audit_sensitive_fields(payload))
    findings.extend(_audit_sensitive_values(payload))
    return findings


# Single source of truth for grade boundaries. `--strict` lives at the command
# layer; this function never sees it.
def _grade(findings: Iterable[Finding]) -> Grade:
    findings = tuple(findings)
    if any(f.severity is Severity.CRITICAL for f in findings):
        return Grade.F
    warns = sum(1 for f in findings if f.severity is Severity.WARN)
    if warns >= 3:
        return Grade.C
    if warns >= 1:
        return Grade.B
    return Grade.A


def _count_by_severity(findings: Iterable[Finding]) -> dict[Severity, int]:
    counts = dict.fromkeys(Severity, 0)
    for f in findings:
        counts[f.severity] += 1
    return counts


def _finding_sort_key(f: Finding) -> tuple[int, str, str]:
    # Group by severity, then alphabetise by field, then rule, for deterministic output.
    return (_SEVERITY_ORDER[f.severity], f.field, f.rule or "")


def _audit_algorithm(header: JsonObject) -> list[Finding]:
    raw = header.get("alg", "")
    if str(raw).upper() == "NONE":
        return [
            Finding(
                Severity.CRITICAL,
                "alg",
                f"alg:none means the token carries no signature ({_CVE_ALG_NONE})",
                "Reject tokens whose header advertises alg:none at the verifier.",
                rule="JWT101",
            )
        ]
    alg = canonical_algorithm(raw) if isinstance(raw, str) else None
    findings: list[Finding] = []
    if alg is not None and raw != alg:
        findings.append(
            Finding(
                Severity.WARN,
                "alg",
                f"alg {raw!r} is not the registered spelling {alg!r}: strict verifiers "
                "reject it, and one that accepts it is normalizing untrusted input",
                "Emit the exact registered name; alg is case-sensitive (RFC 7515 4.1.1).",
                rule="JWT102",
            )
        )
    if alg in SYMMETRIC_ALGORITHMS:
        findings.append(
            Finding(
                Severity.WARN,
                "alg",
                f"{alg} is symmetric: the shared secret must be strong or it can be brute-forced",
                "Use a cryptographically strong secret (jwt-toolkit generate-secret) "
                "or migrate to an asymmetric algorithm.",
                rule="JWT103",
            )
        )
    elif alg == "EdDSA":
        findings.append(
            Finding(
                Severity.INFO,
                "alg",
                "EdDSA uses asymmetric keys, but the polymorphic EdDSA name is "
                "deprecated (RFC 9864)",
                "Prefer the fully-specified Ed25519 or Ed448 for new deployments.",
                rule="JWT104",
            )
        )
    elif alg in ASYMMETRIC_ALGORITHMS:
        findings.append(Finding(Severity.PASS, "alg", f"{alg} uses asymmetric keys", rule="JWT105"))
    else:
        findings.append(
            Finding(
                Severity.WARN,
                "alg",
                f"Unknown algorithm: {raw or '(missing)'}",
                "Pin the verifier to an explicit allow-list of algorithms.",
                rule="JWT106",
            )
        )
    return findings


def _audit_typ(header: JsonObject) -> list[Finding]:
    if "typ" not in header:
        return [
            Finding(
                Severity.INFO,
                "typ",
                "No typ header: consumers cannot distinguish JWTs from other JOSE objects",
                rule="JWT110",
            )
        ]
    typ = str(header["typ"]).upper()
    if typ in _VALID_TYP_VALUES:
        return [Finding(Severity.PASS, "typ", f"typ={header['typ']}", rule="JWT111")]
    return [
        Finding(
            Severity.WARN,
            "typ",
            f"Unexpected typ value: {typ!r}",
            "Set typ to 'JWT' or 'at+jwt' so verifiers can reject unrelated tokens.",
            rule="JWT112",
        )
    ]


def _audit_kid_injection(header: JsonObject) -> list[Finding]:
    kid = header.get("kid")
    if kid is None:
        return []
    if not isinstance(kid, str):
        return [
            Finding(
                Severity.WARN,
                "kid",
                f"kid is not a string ({type(kid).__name__}): verifiers may mishandle it",
                rule="JWT120",
            )
        ]
    hit = next((c for c in _KID_DANGEROUS_CHARS if c in kid), None)
    if hit is not None:
        return [
            Finding(
                Severity.CRITICAL,
                "kid",
                f"kid contains dangerous sequence {hit!r}: possible injection attempt",
                "Look up keys by exact match against an allow-list; never concatenate kid "
                "into a path, SQL query, or shell command.",
                rule="JWT121",
            )
        ]
    return [Finding(Severity.PASS, "kid", "kid looks well-formed", rule="JWT122")]


def _audit_header_key_smuggling(header: JsonObject) -> list[Finding]:
    findings: list[Finding] = []
    for name in _KEY_SMUGGLING_HEADERS:
        if name not in header:
            continue
        value = header[name]
        if name == "jwk":
            findings.append(
                Finding(
                    Severity.CRITICAL,
                    "jwk",
                    f"Header embeds a JWK: an attacker can ship their own key with the token ({_CVE_JWK_INJECTION})",
                    "Ignore the embedded jwk header; resolve keys from a server-side trust store.",
                    rule="JWT130",
                )
            )
            continue
        if name == "x5c":
            findings.append(_audit_x5c(value))
            continue
        # jku and x5u point at remote key material.
        url = str(value) if not isinstance(value, list) else (value[0] if value else "")
        if isinstance(url, str) and url.lower().startswith("http://"):
            findings.append(
                Finding(
                    Severity.CRITICAL,
                    name,
                    f"{name} uses plain HTTP: key material can be MITM'd",
                    f"Require HTTPS for {name}, and pin to an allow-list of hosts.",
                    rule="JWT131",
                )
            )
        else:
            findings.append(
                Finding(
                    Severity.WARN,
                    name,
                    f"{name} header references external key material",
                    f"Pin {name} to an allow-list of trusted hosts; never blindly fetch.",
                    rule="JWT132",
                )
            )
    return findings


def _audit_x5c(value: object) -> Finding:
    # RFC 7515 4.1.6: x5c embeds the signer's certificate chain in the token itself.
    if not isinstance(value, list) or not value or not all(isinstance(c, str) for c in value):
        return Finding(
            Severity.WARN,
            "x5c",
            "x5c header is malformed: RFC 7515 requires a non-empty list of certificates",
            "Reject the token; a malformed x5c cannot be validated.",
            rule="JWT133",
        )
    return Finding(
        Severity.WARN,
        "x5c",
        "Header embeds a certificate chain (x5c): a verifier that trusts it without "
        "validating the chain to a pinned root accepts any key the sender chooses",
        "Validate x5c against a pinned trust anchor, or ignore it and resolve keys server-side.",
        rule="JWT134",
    )


# Cross-check: HS* algorithm combined with header-supplied key material is the
# classic key-confusion shape — the verifier may resolve the "public key" from
# the header and then use it as an HMAC secret.
def _audit_alg_key_confusion(header: JsonObject) -> list[Finding]:
    # Case-insensitive on purpose: hs256 beside a smuggled key is the same shape.
    raw = header.get("alg")
    alg = canonical_algorithm(raw) if isinstance(raw, str) else None
    if alg not in SYMMETRIC_ALGORITHMS:
        return []
    smuggled = [name for name in _KEY_SMUGGLING_HEADERS if name in header]
    if not smuggled:
        return []
    return [
        Finding(
            Severity.CRITICAL,
            "alg",
            f"alg={alg} combined with {', '.join(smuggled)} header(s): "
            f"classic key-confusion shape ({_CVE_HS_RS_CONFUSION})",
            "Pin the verifier to one algorithm family per key; never resolve HMAC "
            "secrets from header-supplied key material.",
            rule="JWT107",
        )
    ]


def _audit_crit(header: JsonObject) -> list[Finding]:
    if "crit" not in header:
        return []
    crit = header["crit"]
    if not isinstance(crit, list) or not all(isinstance(x, str) for x in crit):
        return [
            Finding(
                Severity.CRITICAL,
                "crit",
                "crit header is malformed: RFC 7515 requires a non-empty list of strings",
                "Reject the token; a malformed crit is unparseable and unsafe to ignore.",
                rule="JWT140",
            )
        ]
    if not crit:
        return [
            Finding(
                Severity.WARN,
                "crit",
                "crit header is an empty list: RFC 7515 requires at least one entry",
                "Reject tokens with an empty crit list.",
                rule="JWT141",
            )
        ]
    dangling = [name for name in crit if name not in header]
    if dangling:
        return [
            Finding(
                Severity.CRITICAL,
                "crit",
                f"crit lists parameter(s) not present in the header: {dangling}",
                "Reject the token: every name in crit must be a recognised, present header parameter.",
                rule="JWT142",
            )
        ]
    return [
        Finding(
            Severity.WARN,
            "crit",
            f"crit header is present ({crit}): many verifiers silently ignore it",
            "Confirm the verifier rejects tokens whose crit extensions it does not implement.",
            rule="JWT143",
        )
    ]


def _audit_b64(header: JsonObject) -> list[Finding]:
    if "b64" not in header:
        return []
    b64 = header["b64"]
    if b64 is False:
        return [
            Finding(
                Severity.WARN,
                "b64",
                "b64:false (RFC 7797): payload is not base64url-encoded; "
                "many verifiers mishandle this form",
                "Reject tokens with b64:false unless the verifier explicitly implements RFC 7797.",
                rule="JWT150",
            )
        ]
    if b64 is True:
        return [
            Finding(
                Severity.INFO,
                "b64",
                "b64:true is the default: the header is redundant but harmless",
                rule="JWT151",
            )
        ]
    return [
        Finding(
            Severity.WARN,
            "b64",
            f"b64 header has non-boolean value ({type(b64).__name__}): RFC 7797 requires a boolean",
            rule="JWT152",
        )
    ]


def _audit_expiry(payload: JsonObject) -> list[Finding]:
    exp = payload.get("exp")
    iat = payload.get("iat")
    if exp is None:
        return [
            Finding(
                Severity.WARN,
                "exp",
                "No exp claim: token never expires",
                "Always set exp; short-lived tokens limit blast radius if leaked.",
                rule="JWT201",
            )
        ]
    if not is_numeric_date(exp):
        return [
            Finding(
                Severity.WARN, "exp", f"exp is not numeric ({type(exp).__name__})", rule="JWT202"
            )
        ]

    now = time.time()
    if exp <= now:
        return [Finding(Severity.CRITICAL, "exp", "Token is expired", rule="JWT203")]

    # Lifetime measured from iat when available, otherwise from now.
    lifetime = exp - (iat if is_numeric_date(iat) else now)
    for threshold, suffix in _LIFETIME_TIERS:
        if lifetime > threshold:
            severity = (
                Severity.CRITICAL
                if threshold >= 60 * 60 * 24 * 30
                else Severity.WARN
                if threshold >= 60 * 60 * 24
                else Severity.INFO
            )
            return [
                Finding(
                    severity,
                    "exp",
                    f"Token lifetime is {suffix}",
                    "Shorten the TTL; pair access tokens with a refresh-token rotation flow.",
                    rule="JWT204",
                )
            ]
    return [Finding(Severity.PASS, "exp", "Token expiry looks reasonable", rule="JWT205")]


def _audit_nbf(payload: JsonObject) -> list[Finding]:
    nbf = payload.get("nbf")
    if nbf is None:
        return []
    if not is_numeric_date(nbf):
        return [
            Finding(
                Severity.WARN, "nbf", f"nbf is not numeric ({type(nbf).__name__})", rule="JWT210"
            )
        ]
    if time.time() < nbf:
        return [
            Finding(
                Severity.CRITICAL,
                "nbf",
                "Token is not yet valid (nbf is in the future)",
                rule="JWT211",
            )
        ]
    return [Finding(Severity.PASS, "nbf", "Token is past its not-before time", rule="JWT212")]


def _audit_iat(payload: JsonObject) -> list[Finding]:
    iat = payload.get("iat")
    if iat is None:
        return []
    if not is_numeric_date(iat):
        return [
            Finding(
                Severity.WARN, "iat", f"iat is not numeric ({type(iat).__name__})", rule="JWT220"
            )
        ]
    exp = payload.get("exp")
    if is_numeric_date(exp) and exp < iat:
        return [
            Finding(
                Severity.CRITICAL,
                "iat",
                "exp is earlier than iat: token is malformed and may be rejected unpredictably",
                rule="JWT221",
            )
        ]
    if iat > time.time() + IAT_FUTURE_LEEWAY_SECONDS:
        return [
            Finding(
                Severity.WARN,
                "iat",
                "iat is in the future: clock skew or a forged token",
                rule="JWT222",
            )
        ]
    return [Finding(Severity.PASS, "iat", "iat looks sane", rule="JWT223")]


def _audit_jti(payload: JsonObject, *, required: bool = False) -> list[Finding]:
    if "jti" not in payload:
        return [
            Finding(
                Severity.WARN if required else Severity.INFO,
                "jti",
                "No jti claim: replay-defense via a token blocklist is harder",
                "Issue a unique jti per token so revocation and replay-detection are possible.",
                rule="JWT301",
            )
        ]
    return []


_DEFAULT_CLAIMS = frozenset({"iss", "aud", "iat"})


def _audit_claims(
    payload: JsonObject,
    *,
    required_claims: frozenset[str] = frozenset(),
) -> list[Finding]:
    findings = []
    for claim in _DEFAULT_CLAIMS:
        if claim not in payload:
            severity = Severity.WARN if claim in required_claims else Severity.INFO
            findings.append(Finding(severity, claim, f"Missing {claim} claim", rule="JWT302"))
    # exp and jti have dedicated rules; any other required claim is checked here.
    for claim in sorted(required_claims - _DEFAULT_CLAIMS - {"exp", "jti"}):
        if claim not in payload:
            findings.append(
                Finding(Severity.WARN, claim, f"Missing required {claim} claim", rule="JWT303")
            )
    return findings


def _audit_claim_types(payload: JsonObject) -> list[Finding]:
    # RFC 7519 4.1.1-4.1.3: iss and sub are StringOrURI; aud is one or a list of them.
    findings: list[Finding] = []
    for claim in ("iss", "sub"):
        if claim in payload and not isinstance(payload[claim], str):
            findings.append(
                Finding(
                    Severity.WARN,
                    claim,
                    f"{claim} is a {_json_type(payload[claim])}, but RFC 7519 requires a string",
                    "Emit the claim as a string; verifiers may compare it unpredictably.",
                    rule="JWT304",
                )
            )
    aud = payload.get("aud")
    if "aud" in payload and not (
        isinstance(aud, str) or (isinstance(aud, list) and all(isinstance(a, str) for a in aud))
    ):
        findings.append(
            Finding(
                Severity.WARN,
                "aud",
                f"aud is a {_json_type(aud)}, but RFC 7519 requires a string or a list of strings",
                "Emit aud as a string or a list of strings so audience checks match it.",
                rule="JWT304",
            )
        )
    return findings


def _json_type(value: object) -> str:
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, int | float):
        return "number"
    if isinstance(value, list):
        return "list" if all(isinstance(v, str) for v in value) else "list with non-strings"
    if value is None:
        return "null"
    return "object" if isinstance(value, dict) else "string"


def _audit_sensitive_fields(payload: JsonObject) -> list[Finding]:
    return [
        Finding(
            Severity.WARN,
            key,
            f"Payload contains sensitive field {key!r}: JWTs are encoded, not encrypted",
            "Move secrets out of the payload; pass them via a confidential side-channel.",
            rule="JWT310",
        )
        for key in payload
        if key.lower() in SENSITIVE_FIELDS
    ]


def _audit_sensitive_values(payload: JsonObject) -> list[Finding]:
    # Walks nested dicts/lists looking for values that *look* like PII even when
    # the surrounding field name doesn't tip us off. Top-level keys already
    # caught by _audit_sensitive_fields are skipped to avoid duplicate findings.
    # Multiple hits of the same type are grouped into one finding to keep the
    # report readable when a payload has many PII fields.
    email_paths: list[str] = []
    card_paths: list[str] = []
    seen_paths: set[str] = set()
    skip_roots = {key for key in payload if key.lower() in SENSITIVE_FIELDS}

    for path, value in _walk(payload):
        root = path.split(".", 1)[0].split("[", 1)[0]
        if root in skip_roots or path in seen_paths or not isinstance(value, str):
            continue
        if _EMAIL_RE.match(value):
            email_paths.append(path)
            seen_paths.add(path)
        elif _DIGITS_ONLY_RE.match(value) and _looks_like_card(value):
            card_paths.append(path)
            seen_paths.add(path)

    findings: list[Finding] = []
    if email_paths:
        label = "paths" if len(email_paths) > 1 else "path"
        findings.append(
            Finding(
                Severity.WARN,
                "payload",
                f"Email-like value{'' if len(email_paths) == 1 else 's'} at {label}: "
                + ", ".join(email_paths),
                "Avoid embedding PII in JWT payloads; use an opaque subject identifier.",
                rule="JWT311",
            )
        )
    if card_paths:
        label = "paths" if len(card_paths) > 1 else "path"
        findings.append(
            Finding(
                Severity.CRITICAL,
                "payload",
                f"Credit-card-like value{'' if len(card_paths) == 1 else 's'} "
                f"(Luhn-valid) at {label}: " + ", ".join(card_paths),
                "Never place card data in a JWT: it is base64, not encryption.",
                rule="JWT312",
            )
        )
    return findings


def _walk(node: object, prefix: str = "") -> Iterator[tuple[str, object]]:
    # Yields (dotted_path, value) for every leaf and container in a JSON-like tree.
    if isinstance(node, dict):
        for key, value in node.items():
            child_path = f"{prefix}.{key}" if prefix else str(key)
            yield child_path, value
            yield from _walk(value, child_path)
    elif isinstance(node, list):
        for idx, value in enumerate(node):
            child_path = f"{prefix}[{idx}]"
            yield child_path, value
            yield from _walk(value, child_path)


def _looks_like_card(digits: str) -> bool:
    # Luhn checksum — keeps false positives down on long numeric IDs.
    total = 0
    for i, ch in enumerate(reversed(digits)):
        n = ord(ch) - 48
        if i % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def _audit_signature(header: JsonObject, signature: str | None) -> list[Finding]:
    # A signed algorithm with nothing after the last dot is a stripped signature.
    if signature is None or signature:
        return []
    alg = header.get("alg")
    if isinstance(alg, str) and alg.upper() == "NONE":
        return []
    return [
        Finding(
            Severity.CRITICAL,
            "signature",
            f"alg is {alg!r} but the token carries no signature (stripped-signature attack shape)",
            "The verifier must reject any token whose signature is missing.",
            rule="JWT401",
        )
    ]


# Key-material findings describe the key; they never include secret material.


def audit_hmac_secret(secret: bytes, alg: str, *, in_common_wordlist: bool) -> list[Finding]:
    findings: list[Finding] = []
    if in_common_wordlist:
        findings.append(
            Finding(
                Severity.CRITICAL,
                "secret",
                "The HMAC secret is in the bundled common-secrets wordlist, so anyone "
                "can forge tokens",
                "Rotate it now to a random secret: jwt-toolkit generate-secret",
                rule="JWT410",
            )
        )
    minimum = _MIN_HMAC_SECRET_BYTES.get(alg)
    if minimum is not None and len(secret) < minimum:
        findings.append(
            Finding(
                Severity.WARN,
                "secret",
                f"The HMAC secret is {len(secret)} bytes; RFC 7518 3.2 requires at least "
                f"{minimum} bytes for {alg}",
                f"Use a random secret of at least {minimum * 8} bits: "
                f"jwt-toolkit generate-secret --bits {minimum * 8}",
                rule="JWT411",
            )
        )
    if not findings:
        findings.append(
            Finding(Severity.PASS, "secret", "HMAC secret length meets RFC 7518 3.2", rule="JWT412")
        )
    return findings


def audit_public_key(pem: bytes) -> list[Finding]:
    # Size is the one property a verifier's key can be judged on statically.
    key: PublicKeyTypes
    try:
        if b"-----BEGIN CERTIFICATE-----" in pem:
            key = x509.load_pem_x509_certificate(pem).public_key()
        else:
            key = serialization.load_pem_public_key(pem)
    except (ValueError, TypeError):
        return []
    if not isinstance(key, rsa.RSAPublicKey):
        return []
    if key.key_size < _MIN_RSA_KEY_BITS:
        return [
            Finding(
                Severity.CRITICAL,
                "key",
                f"RSA key is {key.key_size} bits; keys under {_MIN_RSA_KEY_BITS} bits are "
                "considered breakable (NIST SP 800-131A)",
                f"Issue a new RSA key of at least {_MIN_RSA_KEY_BITS} bits, or move to ES256 "
                "or Ed25519.",
                rule="JWT420",
            )
        ]
    return [Finding(Severity.PASS, "key", f"RSA key is {key.key_size} bits", rule="JWT421")]
