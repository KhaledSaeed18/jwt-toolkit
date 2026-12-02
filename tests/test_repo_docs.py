"""The README and the help screens describe every command, error code and JSON document."""

import re
from pathlib import Path

import pytest

from jwt_toolkit.cli import cli
from jwt_toolkit.cli.banner import COMMANDS, EXAMPLES

ROOT = Path(__file__).resolve().parents[1]
README = (ROOT / "README.md").read_text(encoding="utf-8")
COMMAND_NAMES = [name for name, _ in COMMANDS]


def _section(heading: str) -> str:
    start = README.index(f"\n## {heading}\n")
    end = README.find("\n## ", start + 1)
    return README[start:end]


def _table_first_column(text: str, header: str) -> list[str]:
    lines = text[text.index(header) :].splitlines()[2:]
    rows = []
    for line in lines:
        if not line.startswith("|"):
            break
        rows.append(line.split("|")[1].strip())
    return rows


def test_registered_commands_match_the_banner_list():
    assert set(cli.commands) == set(COMMAND_NAMES)


def test_every_command_has_an_example():
    for name in COMMAND_NAMES:
        assert any(f"jwt-toolkit {name}" in example for _, example in EXAMPLES), name


def test_readme_commands_table_lists_every_command():
    # The README orders commands for reading, not as the banner does.
    rows = _table_first_column(_section("Commands"), "| Command | What it answers |")
    assert sorted(rows) == sorted(f"[`{name}`](#{name})" for name in COMMAND_NAMES)


@pytest.mark.parametrize("name", COMMAND_NAMES)
def test_readme_has_a_section_and_contents_link_per_command(name):
    assert f"\n### {name}\n" in README
    assert f"[{name}](#{name})" in _section("Contents")


def test_readme_exit_code_table_lists_every_command():
    rows = _table_first_column(_section("Scripting and CI"), "| Command | `0` | `1` | `2` |")
    assert sorted(rows) == sorted(f"`{name}`" for name in COMMAND_NAMES)


def test_readme_json_sentence_lists_every_json_command():
    sentence = re.search(r"\*\*JSON output\.\*\* (.+?) accept `--json`", README)
    assert sentence is not None
    listed = re.findall(r"`([a-z-]+)`", sentence.group(1))
    json_commands = [
        name
        for name in COMMAND_NAMES
        if any("--json" in param.opts for param in cli.commands[name].params)
    ]
    assert sorted(listed) == sorted(json_commands)


def _error_codes() -> set[str]:
    codes: set[str] = set()
    for path in (ROOT / "jwt_toolkit").rglob("*.py"):
        text = path.read_text(encoding="utf-8")
        codes |= set(re.findall(r'\bcode: str = "([a-z0-9_]+)"', text))
        codes |= set(re.findall(r'\bcode="([a-z0-9_]+)"', text))
    codes.discard("error")  # the base class default; every raise picks a real code
    return codes


def test_every_error_code_is_documented():
    section = _section("Scripting and CI")
    missing = sorted(code for code in _error_codes() if f"`{code}`" not in section)
    assert not missing, f"add to the README error table: {missing}"


def test_readme_has_stability_faq_and_why_sections():
    for heading in ("Why jwt-toolkit", "Stability", "How it works", "FAQ"):
        assert f"\n## {heading}\n" in README
        assert f"(#{heading.lower().replace(' ', '-')})" in _section("Contents")


def test_classifier_says_stable():
    pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert "Development Status :: 5 - Production/Stable" in pyproject
