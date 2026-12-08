#!/bin/zsh
# Try ffsop by hand, against your real 1Password account. Raises Touch ID prompts.
#   1. builds ./ffsop (ad hoc signed) and signs in: ffsop asks for your account password, and which vaults.
#      Writes stay off: `ffsop serve` runs the installed ffsop, and answers only that one.
#   2. one read, APPROVE the prompt: prints the time; the secret goes to /dev/null
#   3. the same read, CANCEL the prompt: expects exit status 3
# Arguments go to `ffsop signin`, e.g. --account my.
set -u; zmodload zsh/datetime
cd "${0:A:h}/.."
make ffsop >/dev/null || { echo "build FAILED"; exit 1; }
REF=op://Private/keymule-test/password

echo ">> Signing in (your account password, then which vaults; no Touch ID yet)"
./ffsop signin "$@"; ./ffsop list >/dev/null || { echo "signin FAILED"; exit 1; }

print -n "\n>> Press Enter, then APPROVE in Inkan's window (it should show Private, keymule-test, password) "; read
s=$EPOCHREALTIME; OPCLI_TIMING=1 ./ffsop read "$REF" >/dev/null; rc=$?
printf 'read: exit %d, %.0f ms wall clock, your Touch ID included (breakdown above)\n' $rc $(( (EPOCHREALTIME - s) * 1000 ))
(( rc == 0 )) && echo "PASS  read after Touch ID" || echo "FAIL  read after Touch ID"

print -n "\n>> Press Enter, then DENY (click DENY, keep fingers off the sensor) "; read
s=$EPOCHREALTIME; ./ffsop read "$REF" >/dev/null 2>&1; rc=$?
printf 'read: exit %d after %.1f s\n' $rc $(( EPOCHREALTIME - s ))
(( rc == 3 )) && echo "PASS  refused with exit 3" || echo "FAIL  expected exit 3"

echo "\nTo remove the stored credentials: ./ffsop signout   (deletes the vault keys in ~/.ffsop)"
