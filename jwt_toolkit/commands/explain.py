import json
from typing import Any

import click
from rich.markup import escape
from rich.panel import Panel
from rich.table import Table

from jwt_toolkit.cli.console import console
from jwt_toolkit.cli.errors import JSON_SCHEMA_VERSION, ToolkitCommand
from jwt_toolkit.core.errors import UnknownRuleError
from jwt_toolkit.core.rules import RULES, Rule, find_rule


def rule_document(rule: Rule) -> dict[str, Any]:
    return {
        "id": rule.id,
        "name": rule.name,
        "title": rule.title,
        "severities": [severity.value for severity in rule.severities],
        "evidence": rule.evidence.value,
        "summary": rule.summary,
        "remediation": rule.remediation,
        "references": list(rule.references),
    }


@click.command(
    cls=ToolkitCommand,
    help="Explain an audit rule: what it means for security and how to fix it.",
)
@click.argument("rule_key", metavar="[RULE]", required=False)
@click.option("--list", "list_rules", is_flag=True, help="List every audit rule.")
@click.option("--json", "as_json", is_flag=True, help="Emit the rule as JSON.")
def explain(rule_key: str | None, list_rules: bool, as_json: bool) -> None:
    if list_rules and rule_key is not None:
        raise click.UsageError("Give a RULE or --list, not both.")
    if list_rules:
        _emit_list(as_json=as_json)
        return
    if rule_key is None:
        raise click.UsageError("Give a rule ID or name, for example JWT101, or use --list.")
    found = find_rule(rule_key)
    if found is None:
        raise UnknownRuleError(
            headline="No audit rule has that ID or name.",
            details=("See every rule with: jwt-toolkit explain --list",),
        )
    if as_json:
        document = {"schema_version": JSON_SCHEMA_VERSION, "rule": rule_document(found)}
        click.echo(json.dumps(document, indent=2))
        return
    _render_rule(found)


def _emit_list(*, as_json: bool) -> None:
    if as_json:
        document = {
            "schema_version": JSON_SCHEMA_VERSION,
            "rules": [rule_document(rule) for rule in RULES],
        }
        click.echo(json.dumps(document, indent=2))
        return
    table = Table(title="Audit rules")
    table.add_column("Rule", no_wrap=True)
    table.add_column("Name", no_wrap=True)
    table.add_column("Severity", no_wrap=True)
    table.add_column("Title")
    for rule in RULES:
        severities = "/".join(severity.value for severity in rule.severities)
        table.add_row(rule.id, rule.name, severities, escape(rule.title))
    console.print(table)


def _render_rule(rule: Rule) -> None:
    lines = [
        f"[bold]{escape(rule.title)}[/bold]",
        "",
        f"[dim]Name     :[/dim] {rule.name}",
        f"[dim]Severity :[/dim] {' / '.join(s.value for s in rule.severities)}",
        f"[dim]Evidence :[/dim] {rule.evidence.value}",
        "",
        escape(rule.summary),
        "",
        f"[bold]Fix:[/bold] {escape(rule.remediation)}",
    ]
    if rule.references:
        lines += ["", f"[dim]References:[/dim] {escape(', '.join(rule.references))}"]
    console.print(Panel("\n".join(lines), title=rule.id, border_style="blue"))
