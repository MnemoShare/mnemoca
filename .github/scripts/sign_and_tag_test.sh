#!/usr/bin/env bash
# Exercises sign-and-tag.sh with cosign and docker stubbed on PATH, and checks
# the workflows run the Scout gate before the sign/tag step.
# Run: .github/scripts/sign_and_tag_test.sh
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
root="$here/../.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir "$work/bin"

d_idx="sha256:$(printf 'a%.0s' {1..64})"
d_att="sha256:$(printf 'b%.0s' {1..64})"
d_amd="sha256:$(printf 'c%.0s' {1..64})"
repo="docker.io/mnemoshare/mnemoca"
identity='^https://github\.com/MnemoShare/mnemoca/\.github/workflows/release\.yml@refs/tags/v[0-9]+$'

cat >"$work/bin/cosign" <<'STUB'
#!/usr/bin/env bash
echo "cosign $*" >>"$STUB_LOG"
[ "$1" != sign ] || [ -z "${STUB_SIGN_FAIL:-}" ] || exit 1
[ "$1" != verify ] || [ -z "${STUB_VERIFY_FAIL:-}" ]
STUB
cat >"$work/bin/docker" <<'STUB'
#!/usr/bin/env bash
echo "docker $*" >>"$STUB_LOG"
case "$*" in
  *--raw*) if [ -n "${STUB_SINGLE:-}" ]; then printf '{"config":{}}'; else printf '{"manifests":[{"digest":"%s","platform":{"os":"unknown","architecture":"unknown"}},{"digest":"%s","platform":{"os":"linux","architecture":"amd64"}}]}' "$STUB_ATT" "$STUB_AMD"; fi ;;
esac
STUB
chmod +x "$work/bin/"*

run() {
  : >"$work/log"
  PATH="$work/bin:$PATH" STUB_LOG="$work/log" STUB_ATT="$d_att" STUB_AMD="$d_amd" \
    "$here/sign-and-tag.sh" "$@" >"$work/out" 2>&1
}
fail() { echo "FAIL: $1" >&2; cat "$work/out" "$work/log" >&2; exit 1; }
no_tagging() { ! grep -q 'imagetools create' "$work/log" || fail "$1: tags moved"; }

if run "$repo" "mnemoshare/mnemoca:1" "$identity" "$repo:1"; then fail "bad digest accepted"; fi
[ ! -s "$work/log" ] || fail "cosign ran for a bad digest"
if run "$repo" "$d_idx" "$identity" "other/repo:1"; then fail "foreign tag accepted"; fi
[ ! -s "$work/log" ] || fail "cosign ran for a foreign tag"
if run "$repo" "$d_idx" "$identity"; then fail "no tags accepted"; fi

if STUB_SIGN_FAIL=1 run "$repo" "$d_idx" "$identity" "$repo:1"; then fail "sign failure ignored"; fi
no_tagging "sign failure"

if STUB_VERIFY_FAIL=1 run "$repo" "$d_idx" "$identity" "$repo:1"; then fail "verify failure ignored"; fi
no_tagging "verify failure"

run "$repo" "$d_idx" "$identity" "$repo:1.2.3" "$repo:latest" || fail "success path failed"
grep -qx "cosign sign --yes --recursive $repo@$d_idx" "$work/log" || fail "index not signed recursively"
grep -q "^cosign verify $repo@$d_idx " "$work/log" || fail "index not verified"
grep -q "^cosign verify $repo@$d_amd " "$work/log" || fail "platform digest not verified"
! grep -q "$d_att" "$work/log" || fail "verified the unknown/unknown manifest"
grep -qF -- "--certificate-identity-regexp $identity " "$work/log" || fail "identity not passed"
grep -q -- '--certificate-oidc-issuer https://token.actions.githubusercontent.com' "$work/log" || fail "issuer not pinned"
[ "$(grep -c 'imagetools create' "$work/log")" = 1 ] || fail "imagetools create not called exactly once"
grep -qx "docker buildx imagetools create -t $repo:1.2.3 -t $repo:latest $repo@$d_idx" "$work/log" || fail "tags not pointed at the signed digest"
last=$(grep -n '' "$work/log" | tail -1)
[[ "$last" == *"imagetools create"* ]] || fail "tagging was not the last step"

STUB_SINGLE=1 run "$repo" "$d_idx" "$identity" "$repo:1" || fail "single-manifest image failed"
[ "$(grep -c '^cosign verify' "$work/log")" = 1 ] || fail "single-manifest image verified more than the index"

# The Scout gate is an action step: assert it precedes the sign/tag step.
step_line() { { grep -n -- "$2" "$root/.github/workflows/$1" || true; } | head -1 | cut -d: -f1; }
scout=$(step_line release.yml 'docker/scout-action')
sign=$(step_line release.yml 'sign-and-tag.sh')
[ -n "$scout" ] && [ -n "$sign" ] && [ "$scout" -lt "$sign" ] || fail "release.yml: Scout gate must precede sign-and-tag"
build=$(step_line release.yml 'push-by-digest=true')
[ -n "$build" ] && [ "$build" -lt "$scout" ] || fail "release.yml: build must push by digest before the gate"
ci_build=$(step_line ci.yml 'push-by-digest=true')
ci_sign=$(step_line ci.yml 'sign-and-tag.sh')
[ -n "$ci_build" ] && [ -n "$ci_sign" ] && [ "$ci_build" -lt "$ci_sign" ] || fail "ci.yml: build must push by digest before sign-and-tag"

echo "sign_and_tag_test: ok"
