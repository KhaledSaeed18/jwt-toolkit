# AGENTS.md

Instructions for coding agents (and people) working on jwt-toolkit. `CLAUDE.md` imports this file and adds the Claude-specific rules; `CONTRIBUTING.md` is the full contributor guide.

## What jwt-toolkit is

A defensive Click CLI, published to PyPI, for inspecting, verifying, auditing and stress-testing JSON Web Tokens: `decode`, `sign`, `audit`, `verify`, `diff`, `forge` (attack-shaped variants for self-audit), `crack` (weak HMAC secrets against a wordlist), `generate-secret` and `download-wordlists`. It re-implements JWS on `hashlib`, `hmac` and `cryptography` on purpose, so the checks are visible. It exists so owners can find weaknesses in tokens and systems they own before an attacker does.

## Commands

Python 3.13 or later and [uv](https://docs.astral.sh/uv/). Every workflow goes through the `Makefile`.

| Command          | What it does                                                                           |
| ---------------- | -------------------------------------------------------------------------------------- |
| `make install`   | `uv sync --group dev` and install the pre-commit and commit-msg hooks                  |
| `make fmt`       | ruff format and `ruff check --fix`                                                     |
| `make lint`      | ruff format check and ruff lint, no fixes                                              |
| `make typecheck` | mypy, strict                                                                           |
| `make test`      | pytest in parallel with coverage (gate: 80%)                                           |
| `make test-fast` | pytest in parallel, no coverage                                                        |
| `make security`  | bandit, medium and above                                                               |
| `make audit`     | pip-audit                                                                              |
| `make actions`   | zizmor, offline security lint of the workflows                                         |
| `make smoke`     | build the wheel and sdist, check their contents, install each in a fresh venv, run it  |
| `make cliprobe`  | cliprobe terminal checks on the installed wheel (needs Node 22+)                       |
| `make rules-doc` | regenerate `docs/rules.md` from the audit rule catalogue                               |
| `make check`     | lint, typecheck, test, security, audit, actions and smoke: the CI gate                 |

Run `make check` before pushing. One test: `uv run pytest tests/test_cmd_decode.py::test_name`.

## Layout

| Path                     | Holds                                                                                                                                                                                                 |
| ------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `jwt_toolkit/core/`      | Pure logic, no Click and no Rich: decoding (`decoder.py`, `encoding.py`), the algorithm registry, keys, signing, the one verification pipeline (`verifier.py`), audit checks (`auditor.py`) and their rule catalogue (`rules.py`), forge, crack, JWKS, typed errors |
| `jwt_toolkit/cli/`       | Click plumbing: the root group and global flags, consoles, panels, token input, the `ToolkitCommand` error boundary and `JSON_SCHEMA_VERSION`, the banner with the `COMMANDS` and `EXAMPLES` lists      |
| `jwt_toolkit/schemas/`   | JSON Schema (draft 2020-12) of every `--json` document and the error document, shipped in the wheel; `tests/test_json_schemas.py` validates real output against them and fails on an undeclared field |
| `jwt_toolkit/commands/`  | One thin file per subcommand: flags in, `core/` call, rendering out                                                                                                                                  |
| `tests/`                 | `test_cmd_*.py` (CLI through `CliRunner`), `test_<module>.py` (core), `test_interop.py` (RFC vectors and PyJWT), `test_properties.py` (Hypothesis on hostile input), `test_repo_*.py` (repo files)  |
| `docs/rules.md`          | The audit rule reference, generated from `core/rules.py` by `make rules-doc`; a test fails when it is stale                                                                                          |
| `scripts/`               | `package_check.py` and `smoke_installed.py` (the `make smoke` stage), the cliprobe runner, `generate_rules_doc.py`; never shipped                                                                    |
| `wordlists/`             | The bundled common-secrets list, copied into the wheel and downloadable per release                                                                                                                   |
| `.github/`               | `workflows/ci.yml` (lint, types, security, tests on Linux and Windows with 3.13 to 3.15 plus macOS, package smoke), `workflows/publish.yml` (release-please, re-validation, PyPI), `pr-title.yml`, issue forms, PR template, Dependabot |
| Community files          | `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `SECURITY.md`, `ACCESSIBILITY.md`                                                                                                                           |

## Product rules

- **Defensive scope.** `audit`, `forge` and `crack` are for systems the user owns. Help text, errors and panel titles say what the result means for security ("Signature did not verify: token is not trustworthy"), not the technical event.
- **Never echo a secret.** A `--secret`, a secret file, a private key or the raw signature bytes never appear in output, errors, JSON or exceptions. Secrets are flags or files, never positional arguments.
- **The core never prints.** `core/` returns data or raises a typed `JwtToolkitError` with a stable `code`; `cli/` and `commands/` render. No `sys.exit()` in `core/`, no `SystemExit` in `commands/`.
- **Stdout is for the result only.** Errors go to stderr, progress and hints to the status console that `--quiet` mutes. `--json` prints one JSON document on stdout, also for errors.
- **Tokens are hostile input.** Bounded size (256 KiB), canonical base64url, strict JSON (UTF-8, no duplicate members, depth 32), linear scans only. Token text is escaped before it reaches the terminal: no control characters, no bidirectional overrides, no Rich markup.
- **Constant-time comparisons** for secrets, MACs and signatures. `alg=none` is never accepted by the verifier, and the key, not the token header, decides the algorithm family.
- **Bounded memory.** `crack` streams wordlists line by line; some are gigabytes.
- **Deterministic output.** The same token and flags give the same output, apart from the current time where a claim is checked against it.
- **A stable contract.** CLI grammar (commands, flags, their meaning), `--json` fields and `schema_version`, error `code`s, audit rule IDs and exit codes (`0` passed, `1` found a problem, `2` unusable input) are public. They only gain things in a minor release; see [`CLAUDE.md`](CLAUDE.md#public-surfaces-treat-as-api-bump-carefully).
- **No new runtime dependencies** without a reason in the PR. PyJWT is a dev-only dependency for the interop tests.
- **Cross-platform.** macOS, Linux and Windows, Python 3.13 and later.

## Keep everything in sync

Every change lands with all related material updated **in the same branch**. Before pushing, check each item that applies:

- [ ] Help text in `jwt_toolkit/commands/*.py`, and `COMMANDS` and `EXAMPLES` in `jwt_toolkit/cli/banner.py` for a new or renamed command
- [ ] `README.md`: the command sections, "Scripting and CI" (error codes and causes, the exit-code table, JSON Schemas), "Stability", "FAQ", the examples (`tests/test_repo_docs.py` fails on a command, error code or `--json` command the README misses)
- [ ] `core/rules.py`, `docs/rules.md` (`make rules-doc`) and `tests/test_rules.py` for a new or changed audit finding; rule IDs are forever
- [ ] `jwt_toolkit/schemas/<command>.schema.json` for every `--json` field added or changed (the schema tests fail on an undeclared one)
- [ ] `JSON_SCHEMA_VERSION` in `jwt_toolkit/cli/errors.py` when a JSON field is renamed, retyped or removed (adding one does not need it)
- [ ] Tests: happy path, error path and `--json` shape per command; property tests for parsers; `tests/test_interop.py` for signing and verification
- [ ] `.github/ISSUE_TEMPLATE/wrong_finding.yml`: the command list (`tests/test_repo_community.py` fails on a missing or reordered command)
- [ ] `AGENTS.md` (this file), `CLAUDE.md` and `jwt_toolkit/core/CLAUDE.md`, when the layout, commands, rules or workflow change
- [ ] `CONTRIBUTING.md` (layout tree, commit scopes), `SECURITY.md`, `ACCESSIBILITY.md` and `.github/PULL_REQUEST_TEMPLATE.md`, when the workflow, guarantees or output change
- [ ] The skills in `.claude/skills/` that describe the changed workflow
- [ ] `pyproject.toml` `description` and `keywords`, when the scope changes

Search the repository for the old wording before you push.

## Workflow and conventions

- **Branches** are `<type>/<short-description>`; one logical change per branch.
- **Conventional Commits**, checked by the `commit-msg` hook and by CI on the PR title (the squash commit uses it). `feat` releases a minor version; `fix`, `security`, `perf`, `revert` and `docs` a patch; `build`, `ci`, `chore`, `test`, `refactor` and `style` never release alone. No `Co-Authored-By` or other attribution lines.
- **Squash merge.** Every push to `main` updates the release-please PR; merging that PR tags, re-runs the CI gate and publishes to PyPI after the `pypi` environment approval. Never bump the version, edit `CHANGELOG.md` or publish by hand.
- **Dependabot** opens grouped `build(deps)`, `build(deps-dev)` and `ci(deps)` PRs on Mondays for versions at least a week old; they never release on their own.
- **Actions are pinned** to full commit SHAs with a version comment, and zizmor checks the workflows.

## Gotchas

- Tests run with `filterwarnings = error` and `xfail_strict = true`, in parallel: no shared state, no cwd dependence.
- On Windows, `Path.read_text()` decodes with the ANSI code page: always pass `encoding="utf-8"` in tests that read repository files.
- Hatchling reads `.gitignore`, so ignored files never reach the sdist. `CLAUDE.md`, `AGENTS.md` and `.claude/` are excluded explicitly, and `make smoke` fails if one ships.
- The pre-commit ruff hook can lag behind the locked ruff version; `make lint` (the locked one) is the source of truth.
- release-please bumps the version in the release PR, so never pin a version number in a test or a doc that the release run validates.
- Run parser changes on every supported Python, because base64 and JSON details differ between versions:
  `uv run --isolated --python 3.15 --group dev pytest -n auto -p no:cacheprovider tests/`
