"""Community files GitHub's community profile checks for: present and linked."""

from pathlib import Path

import pytest

from jwt_toolkit.cli.banner import COMMANDS

ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.parametrize(
    "name", ["CODE_OF_CONDUCT.md", "ACCESSIBILITY.md", "CONTRIBUTING.md", "SECURITY.md", "LICENSE"]
)
def test_community_file_exists(name):
    assert (ROOT / name).is_file()


@pytest.mark.parametrize("name", ["CODE_OF_CONDUCT.md", "ACCESSIBILITY.md"])
def test_readme_and_contributing_link_the_community_files(name):
    assert name in (ROOT / "README.md").read_text(encoding="utf-8")
    assert name in (ROOT / "CONTRIBUTING.md").read_text(encoding="utf-8")


def test_accessibility_statement_points_at_its_issue_form():
    statement = (ROOT / "ACCESSIBILITY.md").read_text(encoding="utf-8")
    assert "template=accessibility.yml" in statement
    assert (ROOT / ".github" / "ISSUE_TEMPLATE" / "accessibility.yml").is_file()


def _dropdown_options(form: str, dropdown_id: str) -> list[str]:
    lines = form.splitlines()
    start = lines.index(f"    id: {dropdown_id}")
    options: list[str] = []
    for line in lines[start + 1 :]:
        stripped = line.strip()
        if stripped.startswith("validations:") or stripped.startswith("- type:"):
            break
        if stripped.startswith("- "):
            options.append(stripped[2:])
    return options


def test_wrong_finding_form_lists_every_command_in_order():
    form = (ROOT / ".github" / "ISSUE_TEMPLATE" / "wrong_finding.yml").read_text(encoding="utf-8")
    assert _dropdown_options(form, "command") == [name for name, _ in COMMANDS]


def test_wrong_finding_form_forbids_real_tokens_and_is_linked():
    form = (ROOT / ".github" / "ISSUE_TEMPLATE" / "wrong_finding.yml").read_text(encoding="utf-8")
    assert "Never paste a real token" in form
    assert "template=wrong_finding.yml" in (ROOT / "README.md").read_text(encoding="utf-8")
    assert "wrong_finding.yml" in (ROOT / "CONTRIBUTING.md").read_text(encoding="utf-8")


def test_claude_md_imports_agents_md():
    assert (ROOT / "AGENTS.md").is_file()
    assert "@AGENTS.md" in (ROOT / "CLAUDE.md").read_text(encoding="utf-8")
    assert "AGENTS.md" in (ROOT / "CONTRIBUTING.md").read_text(encoding="utf-8")


def test_pull_request_template_has_contract_and_sync_checklists():
    template = (ROOT / ".github" / "PULL_REQUEST_TEMPLATE.md").read_text(encoding="utf-8")
    assert "## Contract" in template
    assert "## Kept in sync" in template
