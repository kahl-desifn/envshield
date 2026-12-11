# Contributing

```console
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all
cargo build --release
./scripts/e2e.sh
```

All five must pass. CI runs the same commands.

## Rules

- A new rule needs a positive fixture, a negative fixture and a note in `docs/VERIFICATION.md`.
- Never commit a format-valid fake credential: GitHub's push protection rejects it, and a secret
  scanner shipping secret-shaped strings in its history is embarrassing. Generate fixtures at run
  time (see `scripts/e2e.sh`) or build them with `concat!`.
- Keep false positives measurable: every change to the entropy rule must be checked against the
  repositories listed in `docs/evidence/accuracy-vs-gitleaks.txt`.
- Raw values must never appear in output. Redaction is tested by property tests.
