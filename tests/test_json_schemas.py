"""Every --json document validates against its published schema in jwt_toolkit/schemas/.

The published schemas allow unknown fields so consumers keep working when fields are added.
These tests close every object that declares its properties, so a field the code emits but
the schema does not describe fails here.
"""

import copy
import json
from importlib.resources import files
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

from jwt_toolkit.cli import cli
from jwt_toolkit.cli.errors import JSON_SCHEMA_VERSION
from tests.helpers import TEST_SECRET, make_token, make_unsigned_token

SCHEMA_DIR = files("jwt_toolkit") / "schemas"
JSON_COMMANDS = ("decode", "audit", "explain", "verify", "diff", "forge", "crack")


def _schema(name: str) -> dict:
    return json.loads((SCHEMA_DIR / f"{name}.schema.json").read_text(encoding="utf-8"))


def _closed(node):
    if isinstance(node, dict):
        node = {key: _closed(value) for key, value in node.items()}
        if "properties" in node and "additionalProperties" not in node:
            node["additionalProperties"] = False
        return node
    if isinstance(node, list):
        return [_closed(item) for item in node]
    return node


def assert_matches(name: str, document: dict) -> None:
    validator = Draft202012Validator(_closed(copy.deepcopy(_schema(name))))
    errors = sorted(validator.iter_errors(document), key=lambda e: list(e.path))
    assert not errors, "\n".join(f"{list(e.path)}: {e.message}" for e in errors)


def run_json(runner, *args, exit_code=None):
    result = runner.invoke(cli, [*args, "--json"])
    if exit_code is not None:
        assert result.exit_code == exit_code, result.output
    return json.loads(result.stdout)


@pytest.mark.parametrize("name", [*JSON_COMMANDS, "error"])
def test_schema_is_valid_draft_2020_12(name):
    schema = _schema(name)
    Draft202012Validator.check_schema(schema)
    assert schema["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    assert schema["$id"].endswith(f"/jwt_toolkit/schemas/{name}.schema.json")
    assert schema["properties"]["schema_version"]["const"] == JSON_SCHEMA_VERSION


def test_every_json_command_has_a_schema():
    shipped = {path.name for path in SCHEMA_DIR.iterdir() if path.name.endswith(".schema.json")}
    assert shipped == {f"{name}.schema.json" for name in (*JSON_COMMANDS, "error")}
    for name, command in cli.commands.items():
        has_json = any("--json" in param.opts for param in command.params)
        assert has_json == (name in JSON_COMMANDS), name


def test_decode(runner, valid_token):
    assert_matches("decode", run_json(runner, "decode", valid_token, exit_code=0))


def test_audit_without_and_with_key(runner, valid_token, tmp_path):
    assert_matches("audit", run_json(runner, "audit", valid_token))
    secret = tmp_path / "s"
    secret.write_text(TEST_SECRET, encoding="utf-8")
    document = run_json(runner, "audit", valid_token, "--secret-file", str(secret))
    assert "signature_valid" in document
    assert_matches("audit", document)


def test_audit_with_many_findings(runner):
    token = make_unsigned_token({"password": "x", "card": "4111111111111111", "exp": 1})
    assert_matches("audit", run_json(runner, "audit", token, "--require", "tenant", exit_code=1))


def test_explain_one_and_list(runner):
    assert_matches("explain", run_json(runner, "explain", "JWT101", exit_code=0))
    assert_matches("explain", run_json(runner, "explain", "--list", exit_code=0))


def test_verify_pass_and_fail(runner, valid_token):
    assert_matches(
        "verify", run_json(runner, "verify", valid_token, "--secret", TEST_SECRET, exit_code=0)
    )
    assert_matches(
        "verify", run_json(runner, "verify", valid_token, "--secret", "wrong", exit_code=1)
    )


def test_diff(runner):
    before = make_token({"sub": "1", "role": "user", "gone": 1})
    after = make_token({"sub": "1", "role": "admin", "new": 2})
    document = run_json(runner, "diff", before, after)
    assert {change["change"] for change in document["changes"]} == {"added", "removed", "changed"}
    assert_matches("diff", document)
    assert_matches("diff", run_json(runner, "diff", before, before))


def test_forge(runner, valid_token):
    assert_matches("forge", run_json(runner, "forge", valid_token, exit_code=0))


def test_crack_found_and_not_found(runner, tmp_path: Path):
    token = make_token({"sub": "1"})
    found = tmp_path / "found.txt"
    found.write_text(f"nope\n{TEST_SECRET}\n", encoding="utf-8")
    document = run_json(runner, "crack", token, str(found), "--workers", "1", exit_code=1)
    assert document["found"] is True
    assert_matches("crack", document)
    missing = tmp_path / "missing.txt"
    missing.write_text("nope\nstill-nope\n", encoding="utf-8")
    document = run_json(runner, "crack", token, str(missing), "--workers", "1", exit_code=0)
    assert document["found"] is False
    assert_matches("crack", document)


@pytest.mark.parametrize(
    "args",
    [
        ("decode", "not-a-token"),
        ("audit", "a.b"),
        ("explain", "JWT999"),
        ("verify", "a.b.c", "--secret", "x"),
        ("diff", "a.b", "a.b"),
        ("forge", "a.b.c"),
        ("crack", "a.b.c"),
    ],
)
def test_error_documents(runner, args):
    document = run_json(runner, *args, exit_code=2)
    assert_matches("error", document)


def test_error_with_cause(runner, valid_token, tmp_path):
    bad_key = tmp_path / "key.pem"
    bad_key.write_text("not a key", encoding="utf-8")
    token = make_token({"sub": "1"}, alg="HS256", header_override={"alg": "RS256", "typ": "JWT"})
    document = run_json(runner, "verify", token, "--public-key", str(bad_key), exit_code=2)
    assert "cause" in document
    assert_matches("error", document)
