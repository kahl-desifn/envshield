# Verification log

Every claim below comes from a command that was actually run in this environment. Raw output lives in `docs/evidence/`.

## What was verified

| Claim | How | Evidence |
| --- | --- | --- |
| Six planted secrets across six file types are all reported | release binary on `fixtures/corpus`, exit 1 | `docs/evidence/e2e.txt` checks 01-07 |
| A documented placeholder key is suppressed, not reported | same corpus, one file of placeholders | `docs/evidence/e2e.txt` check 08 |
| Raw secrets never appear in output, only a redacted prefix and length | JSON run, asserted against each planted value | `docs/evidence/e2e.txt` checks 10-13 |
| A clean tree produces no findings | `fixtures/clean` | `docs/evidence/e2e.txt` checks 15-16 |
| `--fail-on`, `--no-entropy`, ignore files and inline `envshield:allow` all behave | e2e and integration tests | `docs/evidence/e2e.txt` checks 17-19 |
| The tool finds nothing in its own repository | self scan | `docs/evidence/self-scan.txt` |
| Differential behaviour against gitleaks 8.30.1 | both tools on the same corpus and four real repositories | `docs/evidence/differential-gitleaks.txt` |
| Parsers and redaction survive arbitrary input | property tests | `tests/properties.rs` |

## Differential result

On the fixture corpus (six planted secrets) gitleaks 8.30.1 reported four: it skipped the GitHub
token, whose characters are sequential and therefore low entropy, and the password embedded in a
PostgreSQL URL. envshield reported all six.

On real repositories the two tools disagree in both directions. envshield reports no HIGH findings on
any of the four; gitleaks reports six on flask for `SECRET_KEY` values that are documented examples in
Flask's own docs. Those are LOW severity here and do not fail the default `--fail-on high`.

## Research Protocol notes

- **gitleaks** was not installed as a dependency: the released Linux binary was downloaded from its
  GitHub release page and run directly, so the comparison is against a real build.
- **No Git history scanning yet.** envshield reads the working tree only. Secrets that were committed
  and later deleted are out of scope until `--history` exists; this is a known limitation, not a claim.
- **Windows and macOS** behaviour is unverified; only Linux was exercised.

## Known limits

- The entropy rule is heuristic. It skips hex digests and tokens without all three character classes,
  which removes most false positives but can also miss a short random secret.
- The generic assignment rule needs a recognisable key name and a quoted value.
- Binary files and files over 4 MB are skipped.

## HARDEN pass

The first measurement of the scanner on real repositories was bad enough to be worth writing down:
axios produced 1,655 findings and requests produced 272. Each cause was found by inspecting the
findings, not by guessing.

| Change | Why | Effect |
| --- | --- | --- |
| Skip lockfiles (`package-lock.json`, `Cargo.lock`, `go.sum`, ...) and minified bundles (`*.min.js`, `*.map`) | Integrity hashes and minified code are high entropy by construction | axios 1,655 -> 38 |
| Skip lines longer than 1,000 bytes in the entropy rule | A minified bundle is one enormous line | part of the same drop |
| Skip entropy inside PEM blocks | The base64 body of a key is high entropy by design, and the header already reports it | requests 272 -> 4 |
| One finding per value: an entropy hit inside a value a format rule already caught is dropped | The same secret was reported twice | stripe fixture: 7 -> 6 |
| Hex-only tokens are never entropy hits | Git SHAs and checksums top out at 4 bits per character | ripgrep 12 -> 1 |

Accuracy after those changes, against gitleaks 8.30.1 on the same trees: `docs/evidence/accuracy-vs-gitleaks.txt`.

| | envshield | gitleaks |
| --- | --- | --- |
| HIGH findings across seven repositories | 5 | 5 |
| LOW findings across seven repositories | 56 | 0 |

Every HIGH finding was inspected: all five are private-key blocks committed as test fixtures. Every
LOW finding inspected was a documentation example, a test cookie or a base64 test vector. That is why
the default is `--fail-on high`: the HIGH rules are the gate, the LOW rules are review material.

### What is still not verified

- Git history scanning does not exist yet; envshield reads the working tree only.
- Windows and macOS behaviour is unverified.
- The entropy rule's recall on short random secrets is unmeasured; its precision on real
  repositories is measured above.
