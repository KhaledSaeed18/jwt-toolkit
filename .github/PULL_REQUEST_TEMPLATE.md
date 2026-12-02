<!--
Thanks for contributing to jwt-toolkit. Please fill in the sections below.
Keep the title concise and in the conventional-commits style, for example:
  feat(audit): flag jku header pointing to non-https URL
  fix(crack): handle wordlists with trailing whitespace
  docs(readme): add JWKS verification example
-->

## Summary

<!-- One or two sentences describing what this PR changes and why. -->

## Type of change

<!-- Check all that apply. -->

- [ ] Bug fix (non-breaking change that fixes an issue)
- [ ] New feature (non-breaking change that adds functionality)
- [ ] Breaking change (fix or feature that changes existing CLI surface or behavior)
- [ ] Refactor (no behavior change)
- [ ] Documentation
- [ ] Tests only
- [ ] Build, CI, or tooling

## Related issues

<!-- Link issues this PR closes or relates to. Use "Closes #123" to auto-close. -->

Closes #

## Changes

<!-- A short bulleted list of what changed. Focus on user-facing impact. -->

-
-

## How to test

<!--
Concrete commands a reviewer can run to verify this PR.
Include sample tokens, expected output, or screenshots for CLI changes.
-->

```bash
make check
# or specific commands:
jwt-toolkit audit <token>
```

## Checklist

- [ ] I read [CONTRIBUTING.md](../CONTRIBUTING.md) and followed the branch and commit conventions.
- [ ] `make check` passes locally (lint, typecheck, tests, security scan, dependency audit).
- [ ] I added or updated tests for the change.
- [ ] I updated the README, command help text, or other docs if user-facing behavior changed.
- [ ] I did not introduce new runtime dependencies, or I justified each new one in the PR description.
- [ ] This PR does not contain real secrets, private keys, or production tokens.

## Contract

<!-- These are public. In a minor release they only gain things. Check each that applies, or none. -->

- [ ] No public surface changed.
- [ ] CLI grammar: commands or flags only added, none renamed or removed, meanings unchanged.
- [ ] `--json` output: fields only added, and described in `jwt_toolkit/schemas/`. A rename, retype or removal waits for a major release, bumps `JSON_SCHEMA_VERSION` and is called out above.
- [ ] Error `code`s only added (a refinement is a new `cause`), and the README "Scripting and CI" table lists them.
- [ ] Exit codes unchanged (`0` passed, `1` found a problem, `2` unusable input).

## Kept in sync

<!-- See "Keep everything in sync" in AGENTS.md. Check each that applies. -->

- [ ] Help text, and `COMMANDS` / `EXAMPLES` in `jwt_toolkit/cli/banner.py`
- [ ] README sections, examples, the "Scripting and CI" tables and "Stability"
- [ ] The command list in `.github/ISSUE_TEMPLATE/wrong_finding.yml`
- [ ] `AGENTS.md`, `CLAUDE.md`, `CONTRIBUTING.md`, `SECURITY.md`, `ACCESSIBILITY.md` and `.claude/skills/`

## Additional notes

<!-- Optional. Anything the reviewer should know: tradeoffs, follow-ups, screenshots. -->
