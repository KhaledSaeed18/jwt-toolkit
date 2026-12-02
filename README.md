# JWT Toolkit

<p align="center">
  <a href="https://pypi.org/project/jwt-toolkit/"><img src="https://raw.githubusercontent.com/KhaledSaeed18/jwt-toolkit/main/assets/images/hero.png" alt="jwt-toolkit: an HS256 token split into header, payload, and signature, with the signature highlighted because crack recovered its secret from the bundled wordlist" width="900"></a>
</p>

<p align="center">
  <a href="https://pypi.org/project/jwt-toolkit/"><img alt="PyPI version" src="https://shieldcn.dev/badge/dynamic/json.svg?url=https%3A%2F%2Fpypi.org%2Fpypi%2Fjwt-toolkit%2Fjson&amp;query=%24.info.version&amp;label=PyPI&amp;prefix=v&amp;variant=secondary&amp;logo=pypi"></a>
  <a href="https://pypistats.org/packages/jwt-toolkit"><img alt="Monthly downloads" src="https://shieldcn.dev/badge/dynamic/json.svg?url=https%3A%2F%2Fpypistats.org%2Fapi%2Fpackages%2Fjwt-toolkit%2Frecent&amp;query=%24.data.last_month&amp;label=downloads&amp;suffix=%2Fmonth&amp;variant=secondary&amp;logo=pypi"></a>
  <a href="https://pypi.org/project/jwt-toolkit/"><img alt="Python 3.13+" src="https://shieldcn.dev/badge/Python-3.13%2B.svg?variant=secondary&amp;logo=python"></a>
  <a href="https://github.com/KhaledSaeed18/jwt-toolkit/actions/workflows/ci.yml"><img alt="CI status" src="https://shieldcn.dev/github/ci/KhaledSaeed18/jwt-toolkit.svg?variant=secondary"></a>
  <a href="https://github.com/KhaledSaeed18/jwt-toolkit/blob/main/LICENSE"><img alt="License: MIT" src="https://shieldcn.dev/github/license/KhaledSaeed18/jwt-toolkit.svg?variant=secondary"></a>
  <a href="https://github.com/KhaledSaeed18/jwt-toolkit/stargazers"><img alt="GitHub stars" src="https://shieldcn.dev/github/stars/KhaledSaeed18/jwt-toolkit.svg?variant=secondary"></a>
</p>

**Find the weak spots in your JSON Web Tokens before an attacker does.**

`jwt-toolkit` is a command-line tool for inspecting, auditing, verifying, and stress-testing JWTs. Point it at a token from your own system and it tells you what is wrong with it: a missing expiry, a guessable HMAC secret, a header that invites key confusion, a verifier that accepts `alg: none`. Every command has readable terminal output, and the ones you would script have a stable `--json` mode for CI.

The JWS logic is implemented in the open on top of [`cryptography`](https://cryptography.io), with no dependency on `pyjwt` or `python-jose`, so you can read exactly how a signature is checked. The test suite checks it against the published RFC examples and against PyJWT in both directions.

## Why jwt-toolkit

- **One tool for the whole question.** Decode, audit, verify, compare, mint, attack-test and crack a token from the same command line, with the same input rules everywhere.
- **Answers, not bytes.** Output says what a result means for security ("Signature did not verify: token is not trustworthy"), and every audit finding has a stable rule ID, a fix and its references.
- **Strict like a server.** Tokens are read the way a careful verifier reads them: canonical base64url, strict JSON, no duplicate members, bounded size and depth. A token that passes here is not quietly reinterpreted.
- **Built for CI.** Stable `--json` documents with published [JSON Schemas](#scripting-and-ci), stable error codes and rule IDs, and exit codes that mean the same thing for every check.
- **Readable crypto.** JWS is implemented in the open on [`cryptography`](https://cryptography.io), checked against the RFC examples and PyJWT, with no runtime dependency on another JWT library.
- **Defensive by design.** It never echoes your secrets or keys, and `forge` and `crack` exist so you can test systems you own before someone else does.

## Contents

- [Why jwt-toolkit](#why-jwt-toolkit)
- [Features](#features)
- [Installation](#installation)
- [A two-minute tour](#a-two-minute-tour)
- [Commands](#commands)
  - [decode](#decode) · [audit](#audit) · [explain](#explain) · [verify](#verify) · [diff](#diff) · [sign](#sign) · [forge](#forge) · [crack](#crack) · [generate-secret](#generate-secret) · [download-wordlists](#download-wordlists)
- [Passing tokens, keys, and secrets](#passing-tokens-keys-and-secrets)
- [Supported algorithms](#supported-algorithms)
- [Scripting and CI](#scripting-and-ci)
- [Stability](#stability)
- [How it works](#how-it-works)
- [Security model](#security-model)
- [FAQ](#faq)
- [Use responsibly](#use-responsibly)
- [Contributing](#contributing) · [Security policy](#security-policy) · [Accessibility](#accessibility) · [License](#license)

## Features

| | |
| --- | --- |
| **Decode** | Pretty-print the header, payload, and signature, with `iat`/`nbf`/`exp` shown in UTC and relative to now. |
| **Audit** | Static analysis with no key required. Flags `alg: none`, stripped signatures, weak HMAC use, embedded `jwk`, `jku`/`x5u` over HTTP, `kid` injection shapes, `crit` misuse, missing or excessive lifetimes, and PII in the payload, with stable rule IDs, CVE references and an A to F grade. Given the key, it also flags guessable secrets and RSA keys under 2048 bits. |
| **Verify** | Signature plus `exp`, `nbf`, `iat`, `iss`, and `aud` checks against an HMAC secret, a PEM key, an X.509 certificate, or a JWKS endpoint. |
| **Diff** | Compare two tokens field by field, with JSON Pointer paths and identity, permission, and lifetime fields highlighted. |
| **Sign** | Mint test tokens with HMAC, RSA, RSA-PSS, ECDSA, or EdDSA keys, including encrypted private keys, payload files, and lifetimes such as `--expires-in 15m`. |
| **Forge** | Generate attack-shaped variants of a token (`alg: none`, algorithm confusion, tampered payloads) to check that your verifier rejects them. |
| **Crack** | Test an HMAC secret against a wordlist across worker processes, with `--json` for CI. A curated list ships with the package. |
| **Generate** | Produce cryptographically strong secrets, raw for scripts or formatted for humans. |

## Installation

`jwt-toolkit` is a command-line tool, so install it into its own environment with [pipx](https://pipx.pypa.io) or [uv](https://docs.astral.sh/uv/):

```bash
pipx install jwt-toolkit
# or
uv tool install jwt-toolkit
```

To try it without installing:

```bash
uvx jwt-toolkit --help
```

`pip install jwt-toolkit` also works inside a virtual environment. Requires Python 3.13 or newer. CI tests CPython 3.13, 3.14 and 3.15 on Linux and Windows, and 3.13 on macOS.

## A two-minute tour

```bash
# 1. Create a strong secret and keep it out of your shell history
jwt-toolkit generate-secret --raw > hs256.secret

# 2. Mint a token that expires in 15 minutes
TOKEN=$(jwt-toolkit sign --payload '{"sub":"alice","iss":"auth.example.com","aud":"api"}' \
  --secret-file hs256.secret --expires-in 15m)

# 3. Look inside it
jwt-toolkit decode "$TOKEN"

# 4. Check it for misconfigurations, no key needed
jwt-toolkit audit "$TOKEN"

# 5. Verify the signature and claims the way your API should
jwt-toolkit verify "$TOKEN" --secret-file hs256.secret --issuer auth.example.com --audience api

# 6. Make sure the secret is not in a common wordlist
jwt-toolkit crack "$TOKEN"
```

Run `jwt-toolkit` on its own for an overview, or `jwt-toolkit COMMAND --help` for every option of a command.

## Commands

| Command | What it answers |
| --- | --- |
| [`decode`](#decode) | What is inside this token? |
| [`audit`](#audit) | Is this token configured safely? |
| [`explain`](#explain) | What does this finding mean, and how do I fix it? |
| [`verify`](#verify) | Is this token authentic and currently acceptable? |
| [`diff`](#diff) | What changed between these two tokens? |
| [`sign`](#sign) | Can I mint a token for testing? |
| [`forge`](#forge) | Does my verifier reject known attack shapes? |
| [`crack`](#crack) | Is this HMAC secret guessable? |
| [`generate-secret`](#generate-secret) | What should the secret be instead? |
| [`download-wordlists`](#download-wordlists) | Where do I get the wordlist as a file? |

Each command reads the token from an argument, a file, or stdin. See [Passing tokens, keys, and secrets](#passing-tokens-keys-and-secrets).

### decode

Decodes a token without verifying it and prints the header, payload, and signature. When the payload has `iat`, `nbf`, or `exp`, a **Time Claims** table shows each value in UTC and relative to now, and flags values that are not valid NumericDates.

```bash
jwt-toolkit decode <token>
jwt-toolkit decode @token.jwt --json
```

| Option | Description |
| --- | --- |
| `--json` | Print `{schema_version, header, payload, signature}` with raw values. |

Decoding is not verification: anyone can write any claims into a token. Use [`verify`](#verify) before trusting the contents.

### audit

Runs static checks against the header and payload and grades the token. No key is needed. Add `--secret`, `--secret-file`, or `--public-key` to include a signature check in the same report.

```bash
jwt-toolkit audit <token>
jwt-toolkit audit <token> --strict --require iss,aud --json
```

```
╭────────────────────────────── Security Verdict ──────────────────────────────╮
│ Verdict : WEAK                                                               │
│ Grade   : B                                                                  │
│                                                                              │
│ CRITICAL : 0   WARN : 2   INFO : 3   PASS : 2                                │
╰──────────────────────────────────────────────────────────────────────────────╯
                                    Findings
┏━━━━━━━━━━━━┳━━━━━━━━┳━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━┓
┃ Severity   ┃ Rule   ┃ Field          ┃ Detail            ┃ Recommendation    ┃
┡━━━━━━━━━━━━╇━━━━━━━━╇━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━┩
│ WARN       │ JWT103 │ alg            │ HS256 is          │ Use a             │
│            │        │                │ symmetric: the    │ cryptographically │
│            │        │                │ shared secret     │ strong secret     │
│            │        │                │ must be strong or │ (jwt-toolkit      │
│            │        │                │ it can be         │ generate-secret)  │
│            │        │                │ brute-forced      │ or migrate to an  │
│            │        │                │                   │ asymmetric        │
│            │        │                │                   │ algorithm.        │
├────────────┼────────┼────────────────┼───────────────────┼───────────────────┤
│ WARN       │ JWT201 │ exp            │ No exp claim:     │ Always set exp;   │
│            │        │                │ token never       │ short-lived       │
│            │        │                │ expires           │ tokens limit      │
│            │        │                │                   │ blast radius if   │
│            │        │                │                   │ leaked.           │
└────────────┴────────┴────────────────┴───────────────────┴───────────────────┘
```

| Option | Description |
| --- | --- |
| `--strict` | Treat WARN findings as failures (exit 1). |
| `--require CLAIMS` | Comma-separated claims that must be present, such as `iss,aud,sub`. Each missing one is a WARN finding. |
| `--secret`, `--secret-file` | Also verify an HMAC signature. When the secret verifies the token, it is also checked against the bundled common-secrets list and the RFC 7518 minimum length. |
| `--public-key FILE` | Also verify an asymmetric signature with a PEM key or X.509 certificate, and check the RSA key size. |
| `--jwks-url URL` | Also verify an asymmetric signature with the key the token's `kid` selects from a JWKS (`https://`, `http://`, or `file://`), and check that key's size. |
| `--json` | Print the full report, including every finding with its `rule_id`, `rule_name`, `evidence` and recommendation. |

**What it checks**

| Area | Findings |
| --- | --- |
| Algorithm | `alg: none` in any casing (CRITICAL, CVE-2015-2951); non-registered spellings such as `hs256`; symmetric algorithms that depend on secret strength; unknown or missing `alg`; the deprecated `EdDSA` name. |
| Signature | A signed `alg` with the signature removed, the stripped-signature shape (CRITICAL). |
| Key smuggling | `jwk` embedded in the header (CRITICAL, CVE-2018-0114); `jku` or `x5u` over plain HTTP (CRITICAL) or pointing at external keys (WARN); an `x5c` certificate chain that a verifier must validate against a pinned root (WARN); HMAC combined with key-bearing headers, the HS/RS confusion shape (CRITICAL, CVE-2016-10555). |
| Header parameters | `kid` containing path traversal, SQL, or command injection sequences; non-string `kid`; `crit` that is malformed or lists missing parameters; non-boolean `b64`; unexpected `typ`. |
| Lifetime | Missing `exp`; expired tokens; `nbf` in the future; `iat` in the future or implausible; very long lifetimes; non-numeric time claims. |
| Claims | Missing `iss`, `aud`, `iat`, or `jti` (INFO), and any claim named in `--require` (WARN); `iss` or `sub` that is not a string, and `aud` that is not a string or list of strings (WARN). |
| Key material | With `--secret`: a secret in the bundled common-secrets list (CRITICAL) or shorter than the hash output, which RFC 7518 3.2 requires (WARN). With `--public-key`: an RSA key under 2048 bits (CRITICAL, NIST SP 800-131A). Findings never include the secret. |
| Payload contents | Sensitive field names such as `password` or `secret`; email addresses; Luhn-valid card numbers anywhere in nested data. |

**Rule IDs**: every finding has a stable rule ID such as `JWT103` (and a name such as `alg-symmetric`). IDs never change meaning and are never reused. [docs/rules.md](https://github.com/KhaledSaeed18/jwt-toolkit/blob/main/docs/rules.md) lists them all, and [`explain`](#explain) prints one. Each rule also says what kind of evidence it is: an **observation** about how the token is built, a **verified** result against the key you supplied, or a **policy** you asked for with `--require`. An observation such as `JWT103` (HMAC algorithm) says the token depends on a strong secret, not that its secret is weak; pass the secret, or run [`crack`](#crack), to check that.

**Grades**: any CRITICAL finding gives **F**, three or more WARN give **C**, one or two WARN give **B**, otherwise **A**.

**Exit codes**: `0` grade A to C, `1` grade F, a failed signature check, or WARN findings under `--strict`, `2` invalid input.

### explain

Explains an audit rule: what it means for security, the evidence it rests on, how to fix it, and references (RFC sections, CVEs). Accepts an ID in any case or a name.

```bash
jwt-toolkit explain JWT103
jwt-toolkit explain alg-none --json
jwt-toolkit explain --list
```

| Option | Description |
| --- | --- |
| `--list` | List every rule with its ID, name, severity and title. |
| `--json` | Print `{schema_version, rule}` (or `{schema_version, rules}` with `--list`); each rule has `id`, `name`, `title`, `severities`, `evidence`, `summary`, `remediation` and `references`. |

**Exit codes**: `0` the rule was found, `2` no rule has that ID or name, or neither a rule nor `--list` was given.

### verify

Checks the signature, then the registered claims. The key you supply decides the algorithm family, so an RS256 public key never verifies an HS256 token, and `alg: none` is always rejected. A token whose `alg` is `none`, unknown, or from the other family fails the signature check as an invalid token.

```bash
jwt-toolkit verify <token> --secret-file hs256.secret --issuer auth.example.com --audience api
jwt-toolkit verify <token> --public-key public.pem
jwt-toolkit verify <token> --public-key cert.pem --leeway 30
jwt-toolkit verify <token> --jwks-url https://auth.example.com/.well-known/jwks.json --json
```

| Option | Description |
| --- | --- |
| `--secret`, `--secret-file` | HMAC secret for `HS*` tokens. |
| `--public-key FILE` | PEM public key or X.509 certificate for `RS*`, `PS*`, `ES*`, and `Ed*` tokens. |
| `--jwks-url URL` | JWKS endpoint (`https://`, `http://`, or `file://`). The token's `kid` selects the key, and its `kty`, `crv`, and `alg` must match the token. A key marked `use: enc`, or whose `key_ops` lacks `verify`, is refused. An `http://` URL adds a WARN check, since the key could be swapped in transit. |
| `--issuer`, `--audience` | Expected `iss` and `aud`. `aud` may be a string or a list. |
| `--leeway SECONDS` | Clock-skew tolerance for `exp` and `nbf`. |
| `--json` | Print `{schema_version, valid, checks[]}`. |

Checks performed: signature; `crit` (rejected, since no extensions are supported); `exp` (a token is expired at its `exp` second); `nbf`; `iat` not in the future; and `iss`/`aud` when requested. Time claims must be finite numbers. A missing `iss` or `aud` fails the check by name.

**Exit codes**: `0` valid, `1` invalid (including `alg: none` and algorithm-confusion tokens), `2` unusable input, key, or options, such as no key or two keys.

### diff

Compares two tokens and reports added, removed, and changed fields in the header and payload. Paths are JSON Pointers such as `/roles/0`, arrays are compared in order, and JSON types stay distinct, so `1`, `1.0`, and `true` are different values. Neither token is verified.

```bash
jwt-toolkit diff @before.jwt @after.jwt
jwt-toolkit diff "$OLD" "$NEW" --json --exit-code
```

```
                            Changed Fields
┏━━━┳━━━━━━━━━┳━━━━━━━━━━┳━━━━━━━━━┳━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━┓
┃   ┃ Section ┃ Path     ┃ Change  ┃ Before     ┃ After               ┃
┡━━━╇━━━━━━━━━╇━━━━━━━━━━╇━━━━━━━━━╇━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━┩
│ ! │ payload │ /roles/0 │ changed │ "user"     │ "admin"             │
├───┼─────────┼──────────┼─────────┼────────────┼─────────────────────┤
│ ! │ payload │ /exp     │ changed │ 2000000000 │ 2000086400          │
├───┼─────────┼──────────┼─────────┼────────────┼─────────────────────┤
│   │ payload │ /email   │ added   │ (absent)   │ "alice@example.com" │
└───┴─────────┴──────────┴─────────┴────────────┴─────────────────────┘
╭───────────────────────────────── Token Diff ─────────────────────────────────╮
│ Tokens differ                                                                │
│                                                                              │
│ Field changes : 3 (2 notable)                                                │
│ Signature     : changed                                                      │
│ Neither token was verified. This compares contents only.                     │
╰──────────────────────────────────────────────────────────────────────────────╯
```

Rows marked `!` are identity, audience, lifetime, permission, or key-selection fields. The summary also says when only the serialization changed, for example reordered keys with the same values.

| Option | Description |
| --- | --- |
| `--json` | Print `{schema_version, verified, identical, signature_changed, header_encoding_changed, payload_encoding_changed, changes[]}`. |
| `--exit-code` | Exit 1 when the tokens differ, like `git diff --exit-code`. |

Only one of the two arguments may be `-` (stdin).

### sign

Mints a token for tests and fixtures. The header always declares the algorithm that was used.

```bash
jwt-toolkit sign --payload '{"sub":"1"}' --secret-file hs256.secret
jwt-toolkit sign --payload-file fixture.json --private-key private.pem --expires-in 15m
echo '{"sub":"1"}' | jwt-toolkit sign --payload-file - --private-key rsa.pem --alg PS256
```

| Option | Description |
| --- | --- |
| `--payload JSON` / `--payload-file FILE` | The payload as a JSON object. Pass exactly one; `--payload-file -` reads stdin. |
| `--expires-in DURATION` | Set `iat` to now and `exp` to now plus the duration: `30s`, `15m`, `1h`, `7d`, or `2w`. Refuses to overwrite an `iat` or `exp` already in the payload. |
| `--secret`, `--secret-file` | HMAC secret for `HS*`. |
| `--private-key FILE` | PEM private key (PKCS#8 or traditional) for `RS*`, `PS*`, `ES*`, and `Ed*`. |
| `--passphrase-file FILE` | Passphrase for an encrypted private key. Without it, you are prompted on a terminal; non-interactive runs fail instead of hanging. |
| `--alg ALG` | Signing algorithm. Defaults to `HS256` with a secret. With `--private-key` and no `--alg`, it follows the key: `RS256` for RSA, `ES256`/`ES384`/`ES512` by curve, and `Ed25519` or `Ed448`. |
| `--header JSON` | Replace the default `{"alg": ..., "typ": "JWT"}` header. |

The token is printed on its own line, so `$(jwt-toolkit sign ...)` captures it cleanly.

### forge

Builds attack-shaped variants of a token you own. Send each one to your API: **every variant should be rejected**. A variant that is accepted points to a real verification flaw.

```bash
jwt-toolkit forge <token>
jwt-toolkit forge <token> --public-key public.pem --json
jwt-toolkit forge <token> --mode alg_none_lower
```

| Variant | What a correct verifier must do | Reference |
| --- | --- | --- |
| `alg_none_lower`, `alg_none_upper`, `alg_none_mixed` | Reject unsigned tokens in any casing of `none`. | CVE-2015-2951 |
| `empty_signature` | Reject a token whose signature was removed. | |
| `tampered_payload` | Recompute the signature instead of trusting the claims. | |
| `hs_rs_confusion` | Never verify HMAC with a public key. Needs `--public-key`. | CVE-2016-10555 |
| `kid_path_traversal`, `kid_sql_injection` | Never build file paths or SQL from `kid`. | |
| `jku_attacker` | Never fetch keys from an unpinned `jku`. | |
| `jwk_embedded` | Never trust a key supplied in the token header. | CVE-2018-0114 |

The last four are **header-only**: they keep the original signature, so a rejection shows the header was handled but does not prove the flaw is absent. The output marks them.

### crack

Tries every line of a wordlist as the HMAC secret. Use it on your own tokens to prove a secret is guessable, and replace any secret it finds.

```bash
jwt-toolkit crack <token>                              # bundled common-secrets list
jwt-toolkit crack <token> rockyou.txt --workers 8
jwt-toolkit crack <token> keys.txt --encoding all --output found.txt
jwt-toolkit crack <token> --json                       # for CI
```

```
╭──────────────────────────── Weak Secret Detected ────────────────────────────╮
│ Secret: supersecret                                                          │
│                                                                              │
│ Algorithm        : HS256                                                     │
│ Position         : #107 of ~313 candidates                                   │
│ Candidates tried : 107                                                       │
│ Time elapsed     : 0.001s                                                    │
│ Average rate     : 128.8k c/s                                                │
│                                                                              │
│ This secret is in the wordlist, so it is not safe.                           │
│ Generate a strong secret with: jwt-toolkit generate-secret                   │
╰──────────────────────────────────────────────────────────────────────────────╯
```

| Option | Description |
| --- | --- |
| `WORDLIST` | Path to a wordlist. Without it, the curated list bundled with the package is used. |
| `--workers N` | Worker processes, 1 to 64, default 4. Lists under 50,000 candidates run in one process. `--threads` is accepted as an alias. |
| `--encoding` | Treat each line as `utf-8` text, `hex`, `base64`, or try `all` three. |
| `--output FILE` | Write a found secret to a file, exactly as the wordlist line holds it. The file is readable by its owner only (mode 0600). |
| `--json` | Print `{schema_version, found, algorithm, wordlist, encoding, candidates_tried, elapsed_seconds}`; a match adds `secret`, `secret_encoding`, `position`, and `saved_to`. |

Wordlists are streamed, so multi-gigabyte lists are fine. Each line is tried exactly as written: only the line ending and a leading byte-order mark are removed, so secrets with spaces or a leading `#` are found.

**Exit codes**: `1` the secret was found (the token is weak), `0` the list was exhausted, `2` invalid input. Not finding a secret does not prove it is strong; [`generate-secret`](#generate-secret) does.

### generate-secret

Generates a random secret with Python's `secrets` module.

```bash
jwt-toolkit generate-secret                       # 256 bits, hex, in a panel
jwt-toolkit generate-secret --bits 512 --encoding base64
jwt-toolkit generate-secret --raw > hs256.secret  # just the secret and a newline
```

| Option | Description |
| --- | --- |
| `--bits N` | 64 to 4096, a multiple of 8. Default 256. |
| `--encoding` | `hex` (default) or `base64` (URL-safe, padded). |
| `--raw` | Print only the secret, unaffected by `--quiet` and `--no-color`. |

### download-wordlists

Saves the curated wordlist as a file, for use with other tools or as a starting point for your own list. `crack` does not need it, since the same list ships with the package.

```bash
jwt-toolkit download-wordlists --output-dir wordlists
```

The file is fetched over verified TLS from this release's git tag and checked against a pinned SHA-256 before it is kept. It is downloaded to a temporary file first, so a failed or tampered download never replaces an existing copy. `--source URL` (`https://`, `http://`, or `file://`) downloads from somewhere else without the hash check, and `--force` overwrites an existing file.

## Passing tokens, keys, and secrets

**Tokens.** Every command that takes a token accepts:

| Form | Meaning |
| --- | --- |
| `eyJhbGci...` | The token itself. |
| `@path/to/token.jwt` | Read the token from a file. |
| `-` | Read the token from stdin. |

Surrounding whitespace and line breaks are ignored, and a leading `Bearer ` is dropped, so a value copied from an `Authorization` header works as-is.

**Input limits.** Tokens are untrusted input, so they are read strictly, the way a careful server would:

- A token may be at most 256 KiB. Stdin and `@path` are read only up to that limit, never loaded whole.
- Every part is canonical base64url: no `=` padding (RFC 7515) and no stray bits in the last character, so a token has exactly one valid spelling. Header and payload are UTF-8 JSON objects, with no duplicate member names and at most 32 levels of nesting.
- Whitespace inside a token is an error. Only `decode`, which never verifies, removes it so a wrapped token can still be read, and it says so on stderr.
- The signature part is checked by the command that uses it: `verify` and `audit` report a malformed signature as a failed check.

**HMAC secrets.** `--secret VALUE` is convenient but ends up in shell history and is visible to other users in process listings. Prefer `--secret-file FILE`: the file is read as UTF-8 text, and only a byte-order mark and one trailing newline are removed, so the output of `generate-secret --raw` works unchanged.

**Asymmetric keys.** Private keys are PEM files in PKCS#8 or traditional format. Encrypted keys are supported through `--passphrase-file` or an interactive prompt. Public keys may be PEM `SubjectPublicKeyInfo` keys or X.509 certificates.

**JWKS.** `verify --jwks-url` fetches a key set over HTTPS (or reads a `file://` path), selects the key by the token's `kid`, and requires the key type, curve, and any `alg` on the key to match the token. Responses over 1 MiB and redirects from `https` to `http` are refused.

## Supported algorithms

| Family | `alg` values | Key input |
| --- | --- | --- |
| HMAC | `HS256`, `HS384`, `HS512` | `--secret` or `--secret-file` |
| RSA PKCS#1 v1.5 | `RS256`, `RS384`, `RS512` | PEM, X.509, or JWKS (`kty: RSA`) |
| RSA-PSS | `PS256`, `PS384`, `PS512` | PEM, X.509, or JWKS (`kty: RSA`) |
| ECDSA | `ES256`, `ES384`, `ES512` | PEM, X.509, or JWKS (`kty: EC`) |
| EdDSA | `Ed25519`, `Ed448`, `EdDSA` | PEM, X.509, or JWKS (`kty: OKP`) |

Every algorithm is tested against the RFC 7515, RFC 8037 and RFC 7520 examples where they exist, and against PyJWT in both directions.

`alg` is matched case-sensitively, as RFC 7515 requires. `EdDSA` is the RFC 8037 name and takes its curve from the key. RFC 9864 deprecates it in favour of `Ed25519` and `Ed448`, so `audit` reports it as INFO. `alg: none` is never accepted by `verify`.

## Scripting and CI

**Quiet, uncolored output.** Global options go before the command:

```bash
jwt-toolkit --quiet --no-color audit "$TOKEN" --json
```

| Option | Environment variable | Effect |
| --- | --- | --- |
| `--quiet` | `JWT_TOOLKIT_QUIET=1` | Drop the banner, progress, and hints. Results and errors are always printed. |
| `--no-color` | `NO_COLOR=1` | Disable colors and text styles (no escape codes at all). |
| `--no-banner` | `JWT_TOOLKIT_NO_BANNER=1` | Suppress the banner shown by a bare `jwt-toolkit`. |

**Output streams.** Results go to stdout; errors, progress, and hints go to stderr, so `jwt-toolkit sign ... > token.jwt` captures only the token. Under `--json`, error documents are printed to stdout like any other result.

**JSON output.** `decode`, `audit`, `explain`, `verify`, `diff`, `forge`, and `crack` accept `--json`. Every document carries `"schema_version": "0.1"`; a field will not be renamed or removed without a new schema version. Errors use the same envelope with a stable code:

```json
{
  "schema_version": "0.1",
  "error": "invalid_structure",
  "message": "Invalid JWT structure: expected 3 parts, got 1",
  "detail": ["A JWT must have exactly 3 base64url parts separated by dots"]
}
```

Error codes are stable: a code is never renamed or reused. When a command reports a broad code, an optional `cause` field names the specific failure, for example `"error": "key_error", "cause": "jwks_no_matching_key"`. `diff` errors also carry `"input": "before"` or `"after"`.

| `error` | Meaning | Commands |
| --- | --- | --- |
| `invalid_structure` | The token is not three dot-separated parts | all that take a token |
| `invalid_base64url` | A token part is not valid base64url | all that take a token |
| `invalid_json`, `invalid_json_object`, `invalid_number` | The header or payload is not a JSON object with finite numbers | all that take a token |
| `token_unreadable` | `@path` could not be read as UTF-8 text | all that take a token |
| `token_too_large` | The token is over the 256 KiB limit | all that take a token |
| `stdin_conflict` | Both tokens were given as `-` | `diff` |
| `invalid_key_options` | Missing, conflicting, or unusable key options | `verify`, `audit`, `forge` |
| `key_error` | The supplied key or JWKS could not verify the token | `verify` |
| `unsupported_algorithm` | The token's `alg` cannot be used for this command | `crack` |
| `signature_missing` | The token has an empty signature | `crack` |
| `wordlist_missing`, `wordlist_unreadable`, `wordlist_empty` | The wordlist cannot be used | `crack` |
| `unknown_rule` | No audit rule has that ID or name | `explain` |
| `invalid_input`, `payload_unreadable`, `invalid_duration`, `claim_conflict` | Unusable options or `--payload-file`, an unreadable `--expires-in`, or `--expires-in` with a payload that already sets `iat` or `exp` | `sign`, `generate-secret`, `download-wordlists` |
| `output_dir_unusable`, `download_failed`, `integrity_check_failed` | The wordlist cannot be saved, fetched, or matched to its pinned SHA-256 | `download-wordlists` |

`sign`, `generate-secret`, and `download-wordlists` print errors as panels and have no `--json` yet; their codes are listed because they are just as permanent.

| `cause` | Meaning |
| --- | --- |
| `embedded_whitespace` | The token has whitespace inside it (with `invalid_structure`) |
| `base64url_padding` | A token part ends in `=` padding (with `invalid_base64url`) |
| `base64url_noncanonical` | A token part has stray bits in its last character (with `invalid_base64url`) |
| `invalid_utf8` | The header or payload is not UTF-8 (with `invalid_base64url`) |
| `duplicate_member` | A JSON member name appears twice (with `invalid_json`) |
| `json_too_deep` | The JSON is nested more than 32 levels (with `invalid_json`) |
| `key_parse_failed` | The key could not be read, decrypted, or used as a key |
| `key_algorithm_mismatch` | The key belongs to another algorithm family or curve |
| `key_not_public` | A private key was given where the public key belongs |
| `key_passphrase_required` | The private key is encrypted and no passphrase was given |
| `unsupported_algorithm` | The algorithm is not supported for this key |
| `jwks_fetch_failed` | The JWKS could not be fetched |
| `jwks_invalid` | The JWKS document, or the selected key, is malformed or not for signatures |
| `jwks_no_matching_key` | No key in the JWKS matches the token's `kid` |
| `jwks_ambiguous` | More than one key could match, so none is used |
| `forge_variant_unknown`, `forge_variant_needs_key` | The `forge --mode` variant is unknown or needs `--public-key` |

URLs in error messages are reduced to scheme, host, port, and path, so credentials or tokens in a JWKS URL are never echoed.

**JSON Schemas.** Each `--json` document has a JSON Schema (draft 2020-12) that describes every field: [`decode`](https://github.com/KhaledSaeed18/jwt-toolkit/blob/main/jwt_toolkit/schemas/decode.schema.json), [`audit`](https://github.com/KhaledSaeed18/jwt-toolkit/blob/main/jwt_toolkit/schemas/audit.schema.json), [`explain`](https://github.com/KhaledSaeed18/jwt-toolkit/blob/main/jwt_toolkit/schemas/explain.schema.json), [`verify`](https://github.com/KhaledSaeed18/jwt-toolkit/blob/main/jwt_toolkit/schemas/verify.schema.json), [`diff`](https://github.com/KhaledSaeed18/jwt-toolkit/blob/main/jwt_toolkit/schemas/diff.schema.json), [`forge`](https://github.com/KhaledSaeed18/jwt-toolkit/blob/main/jwt_toolkit/schemas/forge.schema.json), [`crack`](https://github.com/KhaledSaeed18/jwt-toolkit/blob/main/jwt_toolkit/schemas/crack.schema.json), and the [error document](https://github.com/KhaledSaeed18/jwt-toolkit/blob/main/jwt_toolkit/schemas/error.schema.json). They also ship inside the package, so the copy always matches the installed version:

```python
from importlib.resources import files

schema = (files("jwt_toolkit") / "schemas" / "audit.schema.json").read_text()
```

The schemas accept fields they do not list, so a validator keeps passing when a later version adds one. The test suite validates every command's real output against them and fails on any field they do not describe.

**Exit codes.** `0` means the check passed, `1` means it found a problem, and `2` means the input, key, or options could not be used (Click's usage errors are also `2`).

| Command | `0` | `1` | `2` |
| --- | --- | --- | --- |
| `decode` | Decoded | | Unusable token |
| `audit` | Grade A to C | Grade F, a failed signature check, or any WARN under `--strict` | Unusable token, key, or options |
| `explain` | Rule found | | Unknown rule, or no rule and no `--list` |
| `verify` | Valid | Invalid, including `alg: none` and algorithm-confusion tokens | Unusable token, key, or options |
| `diff` | Compared | Tokens differ, only with `--exit-code` | Unusable token |
| `sign` | Token printed | | Unusable payload, key, or options |
| `forge` | Variants printed | | Unusable token or key |
| `crack` | Wordlist exhausted, secret not found | **Secret found: the token is weak** | Unusable token or wordlist |
| `generate-secret` | Secret printed | | Unusable `--bits` |
| `download-wordlists` | Saved | Download cancelled | Download failed, checksum mismatch, or unusable output folder |

`crack` is the one inverted case: finding the secret is the problem it looks for. Not finding it does not prove the secret is strong.

**Example: gate a deployment on a token's configuration**

```yaml
- name: Audit the service token
  run: |
    pipx install jwt-toolkit
    jwt-toolkit --quiet audit "$SERVICE_TOKEN" --strict --require iss,aud,exp --json > audit.json
```

## Stability

`jwt-toolkit` follows semantic versioning. Within a major version (1.x today):

- **Commands and options** keep their names and meaning. New ones may be added. Nothing is removed in a minor release, and a renamed option keeps its old spelling as an alias.
- **Exit codes** keep their meaning, per the [table above](#scripting-and-ci).
- **JSON.** Fields are only added, never removed, renamed, or given a new type. `schema_version` stays `"0.1"` for all of 1.x; it changes only together with a breaking field change, which waits for 2.0. The [JSON Schemas](#scripting-and-ci) describe every field. Validate against them and allow fields you do not know.
- **Error codes and causes** are never renamed or reused. A more specific failure gets a new `cause` under the code it always had.
- **Audit rule IDs** (`JWT101` and up) and their names never change meaning and are never reused. A rule's wording, severity, or references may be refined in a minor release, and the changelog says so.
- **Not covered.** The wording and layout of human-readable output (tables, panels, colors, the banner) and of messages on stderr are for people and may change in any release. Scripts should read `--json`.
- **Python imports.** The command line and its JSON output are the supported interface. The `jwt_toolkit` modules can be imported, and the package ships type hints, but module and function names are internal and may change in a minor release.

## How it works

1. **Input.** The token comes from an argument, `@file`, or stdin, limited to 256 KiB. It must be three canonical base64url parts; header and payload must be strict UTF-8 JSON objects with no duplicate members, at most 32 levels deep, and no `NaN` or overflowing numbers. Anything else is rejected with a stable error code before any check runs.
2. **Keys decide the algorithm.** A key is loaded as an HMAC secret, a public key, or a private key, and the key decides which algorithm family it may be used with. The token's `alg` header must match it exactly, so an HS256 token can never be checked against an RSA public key, and `alg: none` is never accepted.
3. **One verification pipeline.** `verify` and `audit` share a single path for the signature (constant-time comparison, through `hmac.compare_digest` or `cryptography`) and the claims (`exp`, `nbf`, `iat`, `iss`, `aud`, `crit`).
4. **Audit rules.** `audit` runs every rule in the [catalogue](https://github.com/KhaledSaeed18/jwt-toolkit/blob/main/docs/rules.md) against the header and payload, adds key findings when you supply the key, and grades the result.
5. **Output.** Results go to stdout as a table or a `--json` document; errors, progress, and hints go to stderr. Token text is printed literally, never as markup.

## Security model

What `jwt-toolkit` guarantees about its own behavior:

- Signatures and MACs are compared in constant time, through `hmac.compare_digest` or `cryptography`'s verifiers.
- `verify` rejects `alg: none`, derives the algorithm family from the key you supply rather than from the token, matches `alg` case-sensitively, and rejects tokens that require unsupported `crit` extensions.
- Header and payload must be JSON objects; `NaN`, `Infinity`, and overflowing numbers are rejected rather than compared.
- Duplicate member names, over-deep nesting, non-UTF-8 text, padding, embedded whitespace, and tokens over 256 KiB are rejected, so the toolkit never reads a token differently from a strict server. See [Input limits](#passing-tokens-keys-and-secrets).
- Secrets, passphrases, and private keys are never echoed in output or error messages.
- Token contents are printed as literal text, so a crafted claim cannot inject terminal styling or crash the renderer.
- The only network access is the JWKS fetch you request with `--jwks-url` and the explicit `download-wordlists` command, both over verified TLS when using HTTPS.

## FAQ

**Does `audit` need the key?** No. Without a key it reports what the token itself shows. With `--secret-file` or `--public-key` it also verifies the signature and checks the key, and those findings are marked `verified`.

**`audit` says my HS256 token is WEAK. Is my secret weak?** Not necessarily. `JWT103` says the token depends entirely on the secret being strong; the token alone cannot show the secret. Run `audit --secret-file` or `crack` to test the secret itself.

**`crack` exited 0. Is my secret safe?** It is not in that wordlist. That is evidence, not proof. Use a random secret of at least the hash size: `jwt-toolkit generate-secret`.

**Is it safe to paste a production token?** The tool runs locally and makes no network request unless you pass `--jwks-url` or run `download-wordlists`. Still, a token is a credential until it expires; prefer a test token, and never paste one into an issue.

**Can I use `forge` against someone else's API?** No. `forge`, `crack`, and `audit` are for systems you own or are authorized to test. See [Use responsibly](#use-responsibly).

**Why not PyJWT?** Libraries such as PyJWT are the right choice for verifying tokens in an application. `jwt-toolkit` is a tool for inspecting and testing them, and it implements JWS in the open so you can read every check; its tests use PyJWT to confirm the two agree.

## Use responsibly

`jwt-toolkit` is built for defensive work: auditing your own tokens, hardening your own services, and learning how JWTs break. `forge` and `crack` exist so you can find these weaknesses before someone else does. Only use them against tokens and systems you are authorized to test.

## Contributing

Contributions are welcome, from new audit rules to documentation fixes. See [CONTRIBUTING.md](https://github.com/KhaledSaeed18/jwt-toolkit/blob/main/CONTRIBUTING.md) for the project layout, development setup, branch and commit conventions, and the pull request checklist. Everyone taking part is expected to follow the [Code of Conduct](https://github.com/KhaledSaeed18/jwt-toolkit/blob/main/CODE_OF_CONDUCT.md). Coding agents start from [AGENTS.md](https://github.com/KhaledSaeed18/jwt-toolkit/blob/main/AGENTS.md). If a check reports a problem that is not there, or misses one, open a [wrong finding](https://github.com/KhaledSaeed18/jwt-toolkit/issues/new?template=wrong_finding.yml) issue with the token's claims redacted.

## Security policy

Please report vulnerabilities privately through [GitHub Security Advisories](https://github.com/KhaledSaeed18/jwt-toolkit/security/advisories/new), not public issues. See [SECURITY.md](https://github.com/KhaledSaeed18/jwt-toolkit/blob/main/SECURITY.md) for supported versions and the supply-chain controls behind each release.

## Accessibility

Every verdict is printed in words, color is optional (`NO_COLOR=1` or `--no-color` removes every escape code), and every result is available as `--json`. See [ACCESSIBILITY.md](https://github.com/KhaledSaeed18/jwt-toolkit/blob/main/ACCESSIBILITY.md) for known limitations and how to report a barrier.

## License

[MIT](https://github.com/KhaledSaeed18/jwt-toolkit/blob/main/LICENSE) © Khaled Saeed
