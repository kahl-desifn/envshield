# envshield

Find secrets in a working tree before they reach a remote. Regex rules for known token formats, Shannon entropy for the tokens nobody labelled, and allowlists that keep CI quiet about placeholders.

```
envshield scan .            # every finding that survived the allowlist
envshield scan . --json     # machine-readable, secrets redacted
envshield rules             # the built-in rule list
```

## CLI

| command | what it does |
| --- | --- |
| `envshield scan [path]` | Scan a working tree and report findings |
| `envshield rules` | Print the built-in rule identifiers |

| flag | default | meaning |
| --- | --- | --- |
| `--json` | off | Machine-readable output, secrets still redacted |
| `--fail-on <high\|low\|none>` | high | Lowest severity that fails the run |
| `--no-entropy` | off | Disable the entropy rule |
| `--entropy-min-len <n>` | 20 | Minimum token length for the entropy rule |
| `--entropy-threshold <f>` | 4.5 | Minimum bits per character for the entropy rule |

Exit codes: `0` clean, `1` findings at or above the gate, `2` error.

Suppression works three ways: a `.envshieldignore` file (path fragments, `*.suffix` globs, or
`rule:<id>` lines), an `envshield:allow` comment on the line, and built-in placeholder detection
(`example`, `your_`, `xxxx`, repeated characters).

## Architecture

```mermaid
flowchart LR
    CLI[main.rs<br/>clap] --> SC[scanner.rs<br/>walk, match, filter]
    SC --> W[walker.rs<br/>file discovery]
    SC --> R[rules.rs<br/>12 regex rules]
    SC --> E[entropy.rs<br/>Shannon entropy]
    SC --> A[allowlist.rs<br/>ignore files, placeholders]
    SC --> REP[report.rs<br/>text + JSON, redacted]
```

Every finding is redacted before it leaves the scanner: a four-character prefix plus the length.
The raw value never reaches stdout, a log or the JSON body.

## Examples

```console
$ envshield scan . --fail-on high          # the CI gate
$ envshield scan . --json | jq '.findings[].rule'
$ envshield scan src/ --no-entropy          # format rules only
```

## Roadmap

- `--history`: scan git history, not just the working tree.
- TruffleHog-style verification of live credentials.
- SARIF output for GitHub code scanning.
- Per-rule allowlists in `.envshieldignore`.

## UNVERIFIED

- The GitHub Action metadata has not been executed on GitHub.
- Windows and macOS behaviour.

## Benchmarks

Machine: 1 vCPU, 1 GB RAM, Linux 7.3.4, rustc 1.100.1, release profile. Best of 3 runs, peak RSS from `VmHWM`. Raw numbers in `docs/bench.txt`.

| repository | files | time | peak RSS |
| --- | --- | --- | --- |
| axios | 530 | 68 ms | 5.9 MB |
| serde | 347 | 33 ms | 4.7 MB |
| ripgrep | 227 | 65 ms | 4.9 MB |
| requests | 126 | 19 ms | 7.2 MB |

## Accuracy

Measured against gitleaks 8.30.1 on seven real repositories (1,846 files): 5 HIGH findings from both tools, all genuine private-key material committed as test fixtures. envshield reported 56 LOW findings, all documentation examples or test fixtures, which is why the default is `--fail-on high`. On the fixture corpus envshield finds all six planted secrets; gitleaks finds four (it misses a low-entropy GitHub token and a password inside a PostgreSQL URL). Details in `docs/evidence/accuracy-vs-gitleaks.txt`.

## Limitations

- The working tree only: secrets deleted from history are out of scope until `--history` exists.
- The entropy rule skips hex digests, PEM bodies, minified bundles and lines over 1,000 bytes, so a
  secret hidden in a minified file will be missed.
- The generic assignment rule needs a recognisable key name and a quoted value.
- Binary files and files over 4 MB are skipped.
- Windows and macOS are unverified; only Linux was exercised.

MIT licensed. Built and verified by running the real binary; see `scripts/e2e.sh` and `docs/VERIFICATION.md`.
