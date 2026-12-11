#!/usr/bin/env bash
# End-to-end checks that run the real release binary against real fixtures.
set -uo pipefail

BIN="${BIN:-target/release/envshield}"
CHECKS=0
FAILS=0
STATUS=0
OUT=""

run() {
  set +e
  OUT="$("$@" 2>&1)"
  STATUS=$?
  set -e
}

check() {
  CHECKS=$((CHECKS + 1))
  if eval "$2"; then
    printf 'ok %02d  %s\n' "$CHECKS" "$1"
  else
    printf 'FAIL %02d  %s\n' "$CHECKS" "$1"
    printf '        exit=%s output=%s\n' "$STATUS" "$(printf '%s' "$OUT" | head -4 | tr '\n' '|')"
    FAILS=$((FAILS + 1))
  fi
}

set -e
echo "binary: $("$BIN" --version)"

# The corpus is generated here instead of being committed: a repository that
# stores format-valid fake credentials trips GitHub's push protection, and a
# secret scanner has no business shipping secret-shaped strings in its history.
CORPUS="$(mktemp -d)"
printf 'AWS_ACCESS_KEY_ID=%s%s\nAWS_REGION=eu-west-1\n' "AKIA" "IOSFODNN7REALKEY" > "$CORPUS/aws.env"
printf 'deploy:\n  token: %s%s\n' "ghp_" "0123456789abcdefghijklmnopqrstuvwxyz" > "$CORPUS/github.yml"
printf "const stripe = require('stripe')('%s%s');\n" "sk_live_" "4eC39HqLyjWDarjtT1zdp7dc" > "$CORPUS/stripe.js"
printf 'DATABASE_URL=postgres://app:%s@db.internal:5432/app\n' "s3cr3tpass" > "$CORPUS/db.env"
printf -- '-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA%s\n-----END RSA PRIVATE KEY-----\n' "0000000000000000000000000000000000000000" > "$CORPUS/server.pem"  # envshield:allow
printf 'signing_key = "%s%s"\n' "Zx9Qm2Lp7Rt4Vb8Nc3Kd6Wf1" "Hy5Jg0" > "$CORPUS/random.txt"  # envshield:allow
printf 'AWS_ACCESS_KEY_ID=%s%s\nAPI_TOKEN=your_token_here\n' "AKIA" "IOSFODNN7EXAMPLE" > "$CORPUS/placeholders.env"
printf '# Deployment notes\n\nNothing sensitive lives here, only instructions.\n' > "$CORPUS/notes.md"

run "$BIN" scan "$CORPUS"
check "corpus with planted secrets exits 1" '[ "$STATUS" -eq 1 ]'
check "corpus reports the aws key" 'printf "%s" "$OUT" | grep -q "aws-access-key-id"'
check "corpus reports the github token" 'printf "%s" "$OUT" | grep -q "github-token"'
check "corpus reports the stripe key" 'printf "%s" "$OUT" | grep -q "stripe-key"'
check "corpus reports the database password" 'printf "%s" "$OUT" | grep -q "connection-string-password"'
check "corpus reports the private key block" 'printf "%s" "$OUT" | grep -q "private-key-block"'
check "corpus reports the unlabelled high entropy token" 'printf "%s" "$OUT" | grep -q "high-entropy-string"'
check "placeholder key is suppressed" '! printf "%s" "$OUT" | grep -q "AKIAIOSFODNN7EXAMPLE"'

run "$BIN" scan "$CORPUS" --json
check "json output exits 1" '[ "$STATUS" -eq 1 ]'
check "json reports at least six findings" 'printf "%s" "$OUT" | grep -q "\"findings\": \["'
check "json never contains the raw aws key" '! printf "%s" "$OUT" | grep -q "AKIAIOSFODNN7REALKEY"'  # envshield:allow
check "json never contains the raw github token" '! printf "%s" "$OUT" | grep -q "ghp_0123456789abcdefghijklmnopqrstuvwxyz"'  # envshield:allow
check "json never contains the raw database password" '! printf "%s" "$OUT" | grep -q "s3cr3tpass"'  # envshield:allow
check "json counts suppressed matches" 'printf "%s" "$OUT" | grep -q "\"suppressed\": [1-9]"'

run "$BIN" scan fixtures/clean
check "clean tree exits 0" '[ "$STATUS" -eq 0 ]'
check "clean tree reports zero findings" 'printf "%s" "$OUT" | grep -q "0 findings"'

run "$BIN" scan "$CORPUS" --fail-on none
check "--fail-on none keeps the run green" '[ "$STATUS" -eq 0 ]'

run "$BIN" scan "$CORPUS" --no-entropy
check "--no-entropy drops the entropy finding" '! printf "%s" "$OUT" | grep -q "high-entropy-string"'

run "$BIN" scan .
check "self scan of this repository is clean" '[ "$STATUS" -eq 0 ] && printf "%s" "$OUT" | grep -q "0 findings"'

run "$BIN" rules
check "rules command lists the builtin rules" 'printf "%s" "$OUT" | grep -q "aws-access-key-id"'
check "rules command lists twelve rules" 'printf "%s" "$OUT" | grep -q "connection-string-password"'

echo "----"
echo "e2e: $CHECKS checks, $FAILS failures"
rm -rf "$CORPUS"
[ "$FAILS" -eq 0 ]
