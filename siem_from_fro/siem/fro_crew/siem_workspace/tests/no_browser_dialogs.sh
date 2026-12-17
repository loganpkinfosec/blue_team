#!/usr/bin/env bash
# D40: the UI must not call window.confirm/prompt/alert (bare or via window.); ui.confirm( etc. is fine. mock.js is a test fixture.
set -u
cd "$(dirname "$0")/../web" || exit 2
RE='(^|[^.$[:alnum:]_])(confirm|prompt|alert)[[:space:]]*\(|window[[:space:]]*\.[[:space:]]*(confirm|prompt|alert)[[:space:]]*\('
# self-check: the pattern must catch the primitives and spare the house modal
for s in 'confirm(' 'if (!window.confirm(x))' 'x = prompt ("n")' ';alert(1)'; do
  printf '%s\n' "$s" | grep -Eq "$RE" || { echo "FAIL  pattern misses: $s"; exit 2; }; done
for s in 'ui.confirm({})' 'ui.ask({})' 'role="alert"' 'myalert(1)' 'modal.confirm (x)'; do
  printf '%s\n' "$s" | grep -Eq "$RE" && { echo "FAIL  pattern trips on: $s"; exit 2; }; done
if hits=$(ls *.js | grep -vx mock.js | xargs grep -nE "$RE"); then
  echo "FAIL  browser dialog primitives in web/ (D40):"; echo "$hits"; exit 1; fi
echo "PASS  no window.confirm/prompt/alert in web/*.js (D40)"
