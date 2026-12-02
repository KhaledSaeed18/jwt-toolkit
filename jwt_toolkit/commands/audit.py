import json
from pathlib import Path

import click
from cryptography.hazmat.primitives import serialization
from rich.markup import escape
from rich.panel import Panel
from rich.table import Table

from jwt_toolkit.cli.algorithms import is_hmac
from jwt_toolkit.cli.console import console, status_console
from jwt_toolkit.cli.credentials import SecretInputError, resolve_secret, secret_file_option
from jwt_toolkit.cli.decoding import JSON_SCHEMA_VERSION, resolve_token, safe_decode
from jwt_toolkit.cli.errors import ToolkitCommand
from jwt_toolkit.cli.wordlists import bundled_wordlist
from jwt_toolkit.core.algorithms import AlgorithmSpec, require_algorithm
from jwt_toolkit.core.auditor import (
    Finding,
    Grade,
    Report,
    Severity,
    audit_hmac_secret,
    audit_public_key,
    run_audit,
)
from jwt_toolkit.core.decoder import DecodedToken
from jwt_toolkit.core.encoding import JsonObject
from jwt_toolkit.core.errors import JwtToolkitError, UnsupportedAlgorithmError
from jwt_toolkit.core.jwks import resolve_jwks_public_key
from jwt_toolkit.core.keys import HmacKey, PublicKey, VerificationKey, load_public_key_for
from jwt_toolkit.core.verifier import KeyResolver, check_signature
from jwt_toolkit.core.wordlist import contains_secret

_SEVERITY_COLORS = {
    Severity.CRITICAL: "bold red",
    Severity.WARN: "yellow",
    Severity.INFO: "cyan",
    Severity.PASS: "green",
}

_GRADE_STYLES: dict[Grade, tuple[str, str]] = {
    Grade.A: ("SECURE", "green"),
    Grade.B: ("WEAK", "yellow"),
    Grade.C: ("WEAK", "yellow"),
    Grade.F: ("INSECURE", "red"),
}


@click.command(cls=ToolkitCommand, help="Audit a JWT and emit a security verdict.")
@click.argument("token")
@click.option(
    "--strict",
    is_flag=True,
    help="Treat WARN findings as failures (exit 1).",
)
@click.option(
    "--json",
    "as_json",
    is_flag=True,
    help="Emit a machine-readable JSON report.",
)
@click.option(
    "--secret",
    default=None,
    help="HMAC secret. When provided, signature verification is included in the report.",
)
@secret_file_option
@click.option(
    "--public-key",
    "public_key_path",
    default=None,
    type=click.Path(exists=True, dir_okay=False, readable=True, path_type=Path),
    help="PEM public key or X.509 certificate (RS*/PS*/ES*/Ed*). When provided, asymmetric signature verification "
    "is included in the report. Mutually exclusive with --secret.",
)
@click.option(
    "--jwks-url",
    "jwks_url",
    default=None,
    help=(
        "JWKS endpoint (https://, http://, or file://). The token's kid header selects the "
        "key, and signature verification is included in the report. Mutually exclusive with "
        "--secret/--public-key."
    ),
)
@click.option(
    "--require",
    "required_claims",
    default="",
    metavar="CLAIMS",
    help=(
        "Comma-separated claims to require (e.g. iss,aud). "
        "Missing required claims are flagged WARN instead of INFO."
    ),
)
def audit(
    token: str,
    *,
    strict: bool,
    as_json: bool,
    secret: str | None,
    secret_path: Path | None,
    public_key_path: Path | None,
    jwks_url: str | None,
    required_claims: str,
) -> None:
    secret = resolve_secret(secret, secret_path)
    sources = sum(x is not None for x in (secret, public_key_path, jwks_url))
    if sources > 1:
        raise SecretInputError(
            "Pass either --secret or --public-key, not both"
            if jwks_url is None
            else "Pass only one of --secret, --public-key, or --jwks-url"
        )

    decoded = safe_decode(resolve_token(token))
    required = frozenset(c.strip() for c in required_claims.split(",") if c.strip())

    sig_result: tuple[bool, str] | None = None
    key_findings: list[Finding] = []
    if sources:
        resolved: list[PublicKey] = []
        sig_result = _check_signature(
            decoded,
            secret=secret,
            public_key_path=public_key_path,
            jwks_url=jwks_url,
            resolved=resolved,
        )
        key_findings = _audit_key_material(
            decoded,
            secret=secret,
            public_key_path=public_key_path,
            jwks_key=resolved[0] if resolved else None,
            verified=sig_result[0],
        )

    report = run_audit(
        decoded.header,
        decoded.payload,
        required_claims=required,
        signature=decoded.signature,
        key_findings=key_findings,
    )
    exit_code = _resolve_exit_code(report, strict=strict)
    if sig_result is not None and not sig_result[0]:
        exit_code = max(exit_code, 1)

    if as_json:
        _emit_json(
            decoded.header,
            decoded.payload,
            decoded.signature,
            report,
            exit_code=exit_code,
            strict=strict,
            sig_result=sig_result,
        )
    else:
        _emit_rich(decoded.header, decoded.payload, decoded.signature, report, sig_result)

    raise click.exceptions.Exit(exit_code)


def _check_signature(
    decoded: DecodedToken,
    *,
    secret: str | None,
    public_key_path: Path | None,
    jwks_url: str | None,
    resolved: list[PublicKey],
) -> tuple[bool, str]:
    # Returns (valid, detail_message) for the report. Unsupported algorithms and
    # unusable keys become a failed check, so the audit report still renders.
    try:
        spec = require_algorithm(decoded.header)
    except UnsupportedAlgorithmError as exc:
        return (False, f"Cannot verify: {exc.headline}")
    if spec.is_hmac and secret is None:
        return (False, f"{spec.name} requires --secret or --secret-file to verify the signature")
    if not spec.is_hmac and secret is not None:
        return (False, f"{spec.name} requires --public-key to verify the signature")

    def resolve(token: DecodedToken, alg: AlgorithmSpec) -> PublicKey:
        if jwks_url is not None:
            key = resolve_jwks_public_key(jwks_url, kid=token.header.get("kid"), alg=alg.name)
        else:
            assert public_key_path is not None  # one key source was supplied
            key = load_public_key_for(public_key_path.read_bytes(), alg)
        resolved.append(key)
        return key

    key: VerificationKey | KeyResolver = (
        HmacKey.from_text(secret) if secret is not None else resolve
    )
    try:
        check = check_signature(decoded, key)
    except JwtToolkitError as exc:
        return (False, f"Cannot verify: {exc}")
    return (check.result == "PASS", check.detail)


def _audit_key_material(
    decoded: DecodedToken,
    *,
    secret: str | None,
    public_key_path: Path | None,
    jwks_key: PublicKey | None,
    verified: bool,
) -> list[Finding]:
    # A supplied key file is judged even when the token is rejected; a JWKS key
    # only once the token's kid has selected it.
    if public_key_path is not None:
        return audit_public_key(public_key_path.read_bytes())
    if jwks_key is not None:
        return audit_public_key(
            jwks_key.key.public_bytes(
                serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
            )
        )
    alg = decoded.header.get("alg")
    # A secret that does not verify the token is not its key; judging it says nothing.
    if secret is None or not verified or not isinstance(alg, str) or not is_hmac(alg):
        return []
    secret_bytes = secret.encode()
    wordlist = bundled_wordlist()
    in_wordlist = wordlist is not None and contains_secret(wordlist, secret_bytes)
    return audit_hmac_secret(secret_bytes, alg, in_common_wordlist=in_wordlist)


def _resolve_exit_code(report: Report, *, strict: bool) -> int:
    if report.grade is Grade.F:
        return 1
    if strict and report.counts.get(Severity.WARN, 0) > 0:
        return 1
    return 0


def _emit_json(
    header: JsonObject,
    payload: JsonObject,
    signature: str,
    report: Report,
    *,
    exit_code: int,
    strict: bool,
    sig_result: tuple[bool, str] | None,
) -> None:
    verdict, _ = _GRADE_STYLES[report.grade]
    document = {
        "schema_version": JSON_SCHEMA_VERSION,
        "grade": report.grade.value,
        "verdict": verdict,
        "exit_code": exit_code,
        "strict": strict,
        "counts": {s.value: report.counts.get(s, 0) for s in Severity},
        "header": header,
        "payload": payload,
        "signature_present": bool(signature),
        "findings": [
            {
                "severity": f.severity.value,
                "field": f.field,
                "message": f.message,
                "recommendation": f.recommendation,
                "rule_id": f.rule,
                "rule_name": f.rule_entry.name if f.rule_entry else None,
                "evidence": f.evidence.value if f.evidence else None,
            }
            for f in report.findings
        ],
    }
    if sig_result is not None:
        document["signature_valid"] = sig_result[0]
        document["signature_detail"] = sig_result[1]
    click.echo(json.dumps(document, indent=2, sort_keys=False, default=str))


def _emit_rich(
    header: JsonObject,
    payload: JsonObject,
    signature: str,
    report: Report,
    sig_result: tuple[bool, str] | None,
) -> None:
    console.print(Panel(escape(json.dumps(header, indent=2)), title="Header", border_style="blue"))
    console.print(
        Panel(escape(json.dumps(payload, indent=2)), title="Payload", border_style="blue")
    )
    console.print(Panel(escape(signature or "(none)"), title="Signature", border_style="blue"))

    if sig_result is not None:
        valid, detail = sig_result
        color = "green" if valid else "red"
        label = "VALID" if valid else "INVALID"
        console.print(
            Panel(
                f"[bold {color}]{label}[/bold {color}]  [dim]{escape(detail)}[/dim]",
                title="Signature Verification",
                border_style=color,
            )
        )

    console.print(_render_verdict(report))
    console.print(_render_findings_table(report))
    footer = _render_footer(report)
    if footer is not None:
        status_console.print(footer)


def _render_verdict(report: Report) -> Panel:
    verdict, colour = _GRADE_STYLES[report.grade]
    counts = report.counts
    summary = (
        f"[{colour}]Verdict : {verdict}[/{colour}]\n"
        f"[bold {colour}]Grade   : {report.grade.value}[/bold {colour}]\n\n"
        f"[dim]CRITICAL : {counts.get(Severity.CRITICAL, 0)}   "
        f"WARN : {counts.get(Severity.WARN, 0)}   "
        f"INFO : {counts.get(Severity.INFO, 0)}   "
        f"PASS : {counts.get(Severity.PASS, 0)}[/dim]"
    )
    return Panel(
        summary, title=f"[bold {colour}]Security Verdict[/bold {colour}]", border_style=colour
    )


def _render_findings_table(report: Report) -> Table:
    show_recs = any(f.recommendation for f in report.findings)

    table = Table(title="Findings", show_lines=True)
    table.add_column("Severity", style="bold", width=10)
    table.add_column("Rule", width=6, no_wrap=True)
    table.add_column("Field", width=14)
    table.add_column("Detail")
    if show_recs:
        table.add_column("Recommendation", style="dim")

    for f in report.findings:
        colour = _SEVERITY_COLORS[f.severity]
        row = [
            f"[{colour}]{f.severity.value}[/{colour}]",
            f.rule or "",
            escape(f.field),
            escape(f.message),
        ]
        if show_recs:
            row.append(escape(f.recommendation or ""))
        table.add_row(*row)

    return table


def _render_footer(report: Report) -> Panel | None:
    hints: list[str] = []
    fields = {f.field for f in report.findings if f.severity in (Severity.CRITICAL, Severity.WARN)}

    if fields & {"alg", "secret"}:
        hints.append(
            "[dim]Test the HMAC secret strength : [/dim]jwt-toolkit crack <token> <wordlist>"
        )
    if fields & {"alg", "secret", "exp", "kid", "jwk", "jku", "x5u"}:
        hints.append("[dim]Generate a strong secret      : [/dim]jwt-toolkit generate-secret")

    flagged = [f.rule for f in report.findings if f.rule and f.severity is not Severity.PASS]
    if flagged:
        hints.append(f"[dim]Explain a finding             : [/dim]jwt-toolkit explain {flagged[0]}")

    if not hints:
        return None
    return Panel("\n".join(hints), title="Next steps", border_style="blue")
