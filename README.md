# envshield

Find secrets in a working tree before they reach a remote. Regex rules for known token formats, Shannon entropy for the tokens nobody labelled, and allowlists that keep CI quiet about placeholders.

```
envshield scan .            # every finding that survived the allowlist
envshield scan . --json     # machine-readable, secrets redacted
envshield rules             # the built-in rule list
```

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
