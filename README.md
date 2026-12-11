# envshield

Find secrets in a working tree before they reach a remote. Regex rules for known token formats, Shannon entropy for the tokens nobody labelled, and allowlists that keep CI quiet about placeholders.

```
envshield scan .            # every finding that survived the allowlist
envshield scan . --json     # machine-readable, secrets redacted
envshield rules             # the built-in rule list
```

MIT licensed. Built and verified by running the real binary; see `scripts/e2e.sh` and `docs/VERIFICATION.md`.
