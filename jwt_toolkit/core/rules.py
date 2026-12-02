from dataclasses import dataclass
from enum import Enum


class Severity(Enum):
    CRITICAL = "CRITICAL"
    WARN = "WARN"
    INFO = "INFO"
    PASS = "PASS"


class Evidence(Enum):
    # Seen in the token alone; says how the token is built, not how a verifier treats it.
    OBSERVATION = "observation"
    # Checked against key material the caller supplied.
    VERIFIED = "verified"
    # A requirement the caller asked for (--require).
    POLICY = "policy"


@dataclass(frozen=True)
class Rule:
    id: str
    name: str
    title: str
    severities: tuple[Severity, ...]
    evidence: Evidence
    summary: str
    remediation: str
    references: tuple[str, ...] = ()

    @property
    def default_severity(self) -> Severity:
        return self.severities[0]


_C, _W, _I, _P = Severity.CRITICAL, Severity.WARN, Severity.INFO, Severity.PASS
_OBS, _VER, _POL = Evidence.OBSERVATION, Evidence.VERIFIED, Evidence.POLICY
_RFC8725 = "RFC 8725 (JWT Best Current Practices)"

# Rule IDs are a public contract, like error codes: never renumber, rename or reuse one.
# Numbering: 1xx header and algorithm, 2xx time claims, 3xx other claims and content,
# 4xx signature and key material. Append new rules; retire old ones by leaving them unused.
RULES: tuple[Rule, ...] = (
    Rule(
        "JWT101",
        "alg-none",
        "Unsigned token (alg none)",
        (_C,),
        _OBS,
        "The header says alg none, so the token carries no signature and anyone can write one.",
        "Reject alg none at the verifier, always.",
        (_RFC8725 + " 3.1", "CVE-2015-2951"),
    ),
    Rule(
        "JWT102",
        "alg-noncanonical",
        "Algorithm name is not the registered spelling",
        (_W,),
        _OBS,
        "alg is case-sensitive. A verifier that accepts another spelling is normalizing untrusted input.",
        "Emit the exact registered algorithm name.",
        ("RFC 7515 4.1.1",),
    ),
    Rule(
        "JWT103",
        "alg-symmetric",
        "Symmetric (HMAC) algorithm",
        (_W,),
        _OBS,
        "HMAC tokens are only as strong as the shared secret. The token alone cannot show "
        "whether the secret is weak; audit --secret-file or crack can check it.",
        "Use a random secret of at least the hash size, or move to an asymmetric algorithm.",
        ("RFC 7518 3.2", _RFC8725 + " 3.5"),
    ),
    Rule(
        "JWT104",
        "alg-eddsa-deprecated",
        "Deprecated polymorphic EdDSA name",
        (_I,),
        _OBS,
        "The EdDSA name does not say which curve is used; RFC 9864 deprecates it.",
        "Prefer the fully-specified Ed25519 or Ed448.",
        ("RFC 9864",),
    ),
    Rule(
        "JWT105",
        "alg-asymmetric",
        "Asymmetric algorithm",
        (_P,),
        _OBS,
        "The token is signed with a public-key algorithm, so verifiers never hold a signing secret.",
        "None needed.",
    ),
    Rule(
        "JWT106",
        "alg-unknown",
        "Unknown or missing algorithm",
        (_W,),
        _OBS,
        "The alg value is not a registered JWS algorithm this tool knows.",
        "Pin the verifier to an explicit allow-list of algorithms.",
        (_RFC8725 + " 3.1",),
    ),
    Rule(
        "JWT107",
        "alg-key-confusion",
        "HMAC algorithm beside a header-supplied key",
        (_C,),
        _OBS,
        "An HS* algorithm next to jwk, jku, x5u or x5c is the key-confusion shape: a verifier "
        "may take the public key from the header and use it as the HMAC secret.",
        "Bind each key to one algorithm family; never resolve HMAC secrets from the header.",
        (_RFC8725 + " 2.1", "CVE-2016-10555"),
    ),
    Rule(
        "JWT110",
        "typ-missing",
        "No typ header",
        (_I,),
        _OBS,
        "Without typ, consumers cannot tell a JWT from other JOSE objects (cross-JWT confusion).",
        "Set typ (JWT, or at+jwt for access tokens).",
        (_RFC8725 + " 3.11",),
    ),
    Rule(
        "JWT111",
        "typ-ok",
        "typ header is set",
        (_P,),
        _OBS,
        "typ is JWT or at+jwt.",
        "None needed.",
    ),
    Rule(
        "JWT112",
        "typ-unexpected",
        "Unexpected typ value",
        (_W,),
        _OBS,
        "typ is neither JWT nor at+jwt, so verifiers that check it may reject the token, "
        "and ones that do not may accept an unrelated token.",
        "Set typ to JWT or at+jwt.",
        (_RFC8725 + " 3.11",),
    ),
    Rule(
        "JWT120",
        "kid-not-string",
        "kid is not a string",
        (_W,),
        _OBS,
        "A non-string kid can be mishandled by key lookup code.",
        "Emit kid as a string.",
        ("RFC 7515 4.1.4",),
    ),
    Rule(
        "JWT121",
        "kid-injection",
        "kid contains an injection sequence",
        (_C,),
        _OBS,
        "kid holds path traversal, quote, shell or null-byte characters that have caused "
        "real injection bugs in key lookup.",
        "Look keys up by exact match against an allow-list; never build a path, query or "
        "command from kid.",
        (_RFC8725 + " 3.10",),
    ),
    Rule(
        "JWT122",
        "kid-ok",
        "kid is well-formed",
        (_P,),
        _OBS,
        "kid is a string without injection sequences.",
        "None needed.",
    ),
    Rule(
        "JWT130",
        "jwk-embedded",
        "Header embeds a key (jwk)",
        (_C,),
        _OBS,
        "A verifier that trusts the embedded jwk lets the sender choose the key.",
        "Ignore the jwk header; resolve keys from a server-side trust store.",
        ("RFC 7515 4.1.3", "CVE-2018-0114"),
    ),
    Rule(
        "JWT131",
        "key-url-http",
        "Key URL over plain HTTP (jku, x5u)",
        (_C,),
        _OBS,
        "Key material fetched over HTTP can be replaced in transit.",
        "Require HTTPS and an allow-list of hosts, or ignore the header.",
        ("RFC 7515 4.1.2", "RFC 7515 4.1.5"),
    ),
    Rule(
        "JWT132",
        "key-url-external",
        "Header points at external key material (jku, x5u)",
        (_W,),
        _OBS,
        "A verifier that fetches the URL the token names lets the sender choose the key.",
        "Pin the URL to an allow-list of trusted hosts, or ignore the header.",
        ("RFC 7515 4.1.2", "RFC 7515 4.1.5", _RFC8725 + " 3.10"),
    ),
    Rule(
        "JWT133",
        "x5c-malformed",
        "Malformed certificate chain (x5c)",
        (_W,),
        _OBS,
        "x5c must be a non-empty list of certificates; a malformed one cannot be validated.",
        "Reject the token.",
        ("RFC 7515 4.1.6",),
    ),
    Rule(
        "JWT134",
        "x5c-embedded",
        "Header embeds a certificate chain (x5c)",
        (_W,),
        _OBS,
        "A verifier that trusts x5c without validating the chain to a pinned root accepts any "
        "key the sender chooses.",
        "Validate x5c against a pinned trust anchor, or ignore it.",
        ("RFC 7515 4.1.6",),
    ),
    Rule(
        "JWT140",
        "crit-malformed",
        "Malformed crit header",
        (_C,),
        _OBS,
        "crit must be a list of strings; a malformed one is unsafe to ignore.",
        "Reject the token.",
        ("RFC 7515 4.1.11",),
    ),
    Rule(
        "JWT141",
        "crit-empty",
        "Empty crit header",
        (_W,),
        _OBS,
        "RFC 7515 requires at least one entry in crit.",
        "Reject tokens with an empty crit list.",
        ("RFC 7515 4.1.11",),
    ),
    Rule(
        "JWT142",
        "crit-dangling",
        "crit names a missing header parameter",
        (_C,),
        _OBS,
        "Every name in crit must be present in the header.",
        "Reject the token.",
        ("RFC 7515 4.1.11",),
    ),
    Rule(
        "JWT143",
        "crit-present",
        "crit header is present",
        (_W,),
        _OBS,
        "Many verifiers silently ignore crit, accepting extensions they do not implement.",
        "Confirm the verifier rejects crit extensions it does not understand.",
        ("RFC 7515 4.1.11",),
    ),
    Rule(
        "JWT150",
        "b64-false",
        "Unencoded payload (b64 false)",
        (_W,),
        _OBS,
        "The payload is not base64url-encoded (RFC 7797); many verifiers mishandle this form.",
        "Reject b64 false unless the verifier implements RFC 7797.",
        ("RFC 7797",),
    ),
    Rule(
        "JWT151",
        "b64-redundant",
        "Redundant b64 true",
        (_I,),
        _OBS,
        "b64 true is the default, so the header is redundant but harmless.",
        "Drop the header.",
        ("RFC 7797",),
    ),
    Rule(
        "JWT152",
        "b64-not-boolean",
        "b64 is not a boolean",
        (_W,),
        _OBS,
        "RFC 7797 requires b64 to be a boolean.",
        "Reject the token.",
        ("RFC 7797",),
    ),
    Rule(
        "JWT201",
        "exp-missing",
        "No exp claim",
        (_W,),
        _OBS,
        "The token never expires, so a leaked copy works forever.",
        "Always set exp; keep access tokens short-lived.",
        ("RFC 7519 4.1.4",),
    ),
    Rule(
        "JWT202",
        "exp-not-numeric",
        "exp is not a NumericDate",
        (_W,),
        _OBS,
        "Verifiers may skip or mis-evaluate a non-numeric exp.",
        "Emit exp as seconds since the epoch.",
        ("RFC 7519 4.1.4",),
    ),
    Rule(
        "JWT203",
        "exp-expired",
        "Token is expired",
        (_C,),
        _OBS,
        "exp is in the past; a verifier must reject the token.",
        "Issue a new token.",
        ("RFC 7519 4.1.4",),
    ),
    Rule(
        "JWT204",
        "exp-long-lifetime",
        "Long token lifetime",
        (_C, _W, _I),
        _OBS,
        "CRITICAL over 30 days, WARN over 24 hours, INFO over 1 hour, measured from iat "
        "when present. Long-lived tokens stay useful to whoever steals one.",
        "Shorten the lifetime; pair access tokens with refresh-token rotation.",
        ("RFC 7519 4.1.4",),
    ),
    Rule(
        "JWT205",
        "exp-ok",
        "Token lifetime is reasonable",
        (_P,),
        _OBS,
        "exp is in the future and at most 1 hour after iat (or now).",
        "None needed.",
    ),
    Rule(
        "JWT210",
        "nbf-not-numeric",
        "nbf is not a NumericDate",
        (_W,),
        _OBS,
        "Verifiers may skip or mis-evaluate a non-numeric nbf.",
        "Emit nbf as seconds since the epoch.",
        ("RFC 7519 4.1.5",),
    ),
    Rule(
        "JWT211",
        "nbf-future",
        "Token is not yet valid",
        (_C,),
        _OBS,
        "nbf is in the future; a verifier must reject the token for now.",
        "Check the issuer's clock, or wait until nbf.",
        ("RFC 7519 4.1.5",),
    ),
    Rule(
        "JWT212",
        "nbf-ok",
        "Token is past its not-before time",
        (_P,),
        _OBS,
        "nbf is in the past.",
        "None needed.",
    ),
    Rule(
        "JWT220",
        "iat-not-numeric",
        "iat is not a NumericDate",
        (_W,),
        _OBS,
        "Verifiers may skip or mis-evaluate a non-numeric iat.",
        "Emit iat as seconds since the epoch.",
        ("RFC 7519 4.1.6",),
    ),
    Rule(
        "JWT221",
        "iat-after-exp",
        "exp is earlier than iat",
        (_C,),
        _OBS,
        "The token expires before it was issued; verifiers handle that unpredictably.",
        "Fix the issuer's lifetime calculation.",
        ("RFC 7519 4.1.6",),
    ),
    Rule(
        "JWT222",
        "iat-future",
        "iat is in the future",
        (_W,),
        _OBS,
        "The token claims to be issued later than now: clock skew, or a forged token.",
        "Check the issuer's clock.",
        ("RFC 7519 4.1.6",),
    ),
    Rule(
        "JWT223",
        "iat-ok",
        "iat is plausible",
        (_P,),
        _OBS,
        "iat is numeric, not in the future and not after exp.",
        "None needed.",
    ),
    Rule(
        "JWT301",
        "jti-missing",
        "No jti claim",
        (_I, _W),
        _OBS,
        "Without a unique ID, revoking one token or detecting replay is harder. "
        "WARN when --require lists jti.",
        "Issue a unique jti per token.",
        ("RFC 7519 4.1.7",),
    ),
    Rule(
        "JWT302",
        "claim-missing",
        "Recommended claim missing (iss, aud, iat)",
        (_I, _W),
        _OBS,
        "Without iss and aud a verifier cannot tell whose token it is or who it is for. "
        "WARN when --require lists the claim.",
        "Set iss, aud and iat, and check iss and aud at the verifier.",
        ("RFC 7519 4.1", _RFC8725 + " 3.8", _RFC8725 + " 3.9"),
    ),
    Rule(
        "JWT303",
        "required-claim-missing",
        "Required claim missing",
        (_W,),
        _POL,
        "A claim named with --require is not in the token.",
        "Add the claim at the issuer, or drop it from --require.",
    ),
    Rule(
        "JWT304",
        "claim-type-invalid",
        "Claim has the wrong type (iss, sub, aud)",
        (_W,),
        _OBS,
        "iss and sub must be strings, aud a string or a list of strings; verifiers may compare "
        "other types unpredictably.",
        "Emit the claim with the type RFC 7519 requires.",
        ("RFC 7519 4.1.1", "RFC 7519 4.1.2", "RFC 7519 4.1.3"),
    ),
    Rule(
        "JWT310",
        "sensitive-field",
        "Sensitive field name in the payload",
        (_W,),
        _OBS,
        "A field such as password, secret or token is in the payload. JWTs are encoded, "
        "not encrypted: anyone holding the token can read it.",
        "Move secrets out of the payload.",
        ("RFC 7519 12",),
    ),
    Rule(
        "JWT311",
        "email-value",
        "Email-like value in the payload",
        (_W,),
        _OBS,
        "A value that looks like an email address is readable by anyone holding the token.",
        "Use an opaque subject identifier instead of personal data.",
        ("RFC 7519 12",),
    ),
    Rule(
        "JWT312",
        "card-number-value",
        "Card-number-like value in the payload",
        (_C,),
        _OBS,
        "A Luhn-valid 13 to 19 digit value is readable by anyone holding the token.",
        "Never put card data in a JWT.",
        ("RFC 7519 12",),
    ),
    Rule(
        "JWT401",
        "signature-stripped",
        "Signature is missing",
        (_C,),
        _OBS,
        "The header names a signing algorithm but nothing follows the last dot: the "
        "stripped-signature attack shape.",
        "The verifier must reject any token whose signature is missing.",
        (_RFC8725 + " 3.1",),
    ),
    Rule(
        "JWT410",
        "secret-common",
        "HMAC secret is a common secret",
        (_C,),
        _VER,
        "The supplied secret is in the bundled common-secrets wordlist, so anyone can forge tokens.",
        "Rotate to a random secret now: jwt-toolkit generate-secret.",
        ("RFC 7518 3.2", _RFC8725 + " 3.5"),
    ),
    Rule(
        "JWT411",
        "secret-short",
        "HMAC secret is shorter than the hash",
        (_W,),
        _VER,
        "RFC 7518 requires an HMAC key at least as long as the hash output.",
        "Use a random secret of at least the hash size: jwt-toolkit generate-secret.",
        ("RFC 7518 3.2",),
    ),
    Rule(
        "JWT412",
        "secret-ok",
        "HMAC secret length is sufficient",
        (_P,),
        _VER,
        "The supplied secret is at least as long as the hash output and not a common secret.",
        "None needed.",
        ("RFC 7518 3.2",),
    ),
    Rule(
        "JWT420",
        "rsa-key-short",
        "RSA key is under 2048 bits",
        (_C,),
        _VER,
        "RSA keys under 2048 bits are considered breakable.",
        "Issue an RSA key of at least 2048 bits, or move to ES256 or Ed25519.",
        ("NIST SP 800-131A", "RFC 7518 3.3"),
    ),
    Rule(
        "JWT421",
        "rsa-key-ok",
        "RSA key size is sufficient",
        (_P,),
        _VER,
        "The supplied RSA key is at least 2048 bits.",
        "None needed.",
    ),
)

_BY_KEY: dict[str, Rule] = {
    **{rule.id: rule for rule in RULES},
    **{rule.name: rule for rule in RULES},
}


def find_rule(key: str) -> Rule | None:
    # Accepts an ID (any case) or a name.
    return _BY_KEY.get(key.strip().upper()) or _BY_KEY.get(key.strip().lower())


def rule(rule_id: str) -> Rule:
    return _BY_KEY[rule_id]
