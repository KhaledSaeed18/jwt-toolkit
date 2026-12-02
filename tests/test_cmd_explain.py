import json

from jwt_toolkit.cli import cli
from jwt_toolkit.core.rules import RULES


def invoke(runner, *args):
    return runner.invoke(cli, ["--no-color", "explain", *args])


def test_explain_by_id_prints_the_rule(runner):
    result = invoke(runner, "JWT101")
    assert result.exit_code == 0
    assert "JWT101" in result.output
    assert "alg-none" in result.output
    assert "CRITICAL" in result.output


def test_explain_by_name_and_lowercase_id(runner):
    assert "JWT103" in invoke(runner, "alg-symmetric").output
    assert "JWT103" in invoke(runner, "jwt103").output


def test_explain_json_shape(runner):
    result = invoke(runner, "JWT411", "--json")
    assert result.exit_code == 0
    data = json.loads(result.output)
    assert data["schema_version"] == "0.1"
    assert data["rule"] == {
        "id": "JWT411",
        "name": "secret-short",
        "title": "HMAC secret is shorter than the hash",
        "severities": ["WARN"],
        "evidence": "verified",
        "summary": data["rule"]["summary"],
        "remediation": data["rule"]["remediation"],
        "references": ["RFC 7518 3.2"],
    }


def test_explain_list_json_has_every_rule(runner):
    data = json.loads(invoke(runner, "--list", "--json").output)
    assert [r["id"] for r in data["rules"]] == [r.id for r in RULES]


def test_explain_list_table(runner):
    result = invoke(runner, "--list")
    assert result.exit_code == 0
    for r in RULES:
        assert r.id in result.output


def test_unknown_rule_exits_2_with_stable_code(runner):
    result = invoke(runner, "JWT999", "--json")
    assert result.exit_code == 2
    data = json.loads(result.output)
    assert data["error"] == "unknown_rule"


def test_unknown_rule_panel(runner):
    result = invoke(runner, "nope")
    assert result.exit_code == 2
    assert "No audit rule has that ID or name" in result.output


def test_no_rule_and_no_list_is_a_usage_error(runner):
    assert invoke(runner).exit_code == 2


def test_rule_and_list_together_is_a_usage_error(runner):
    assert invoke(runner, "JWT101", "--list").exit_code == 2


def test_audit_json_findings_carry_rule_fields(runner, valid_token):
    data = json.loads(runner.invoke(cli, ["audit", valid_token, "--json"]).output)
    for finding in data["findings"]:
        assert finding["rule_id"].startswith("JWT")
        assert finding["rule_name"]
        assert finding["evidence"] in {"observation", "verified", "policy"}


def test_audit_table_shows_rule_and_explain_hint(runner, valid_token):
    result = runner.invoke(cli, ["--no-color", "audit", valid_token])
    assert "JWT103" in result.output
    assert "jwt-toolkit explain" in result.output
