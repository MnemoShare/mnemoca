#!/usr/bin/env bash
# shellcheck disable=SC2016 # workflow expressions are matched literally
# Exercises sign-and-tag.sh with cosign and docker stubbed on PATH, and checks
# the workflows run the Scout gate before the sign/tag step.
# Run: .github/scripts/sign_and_tag_test.sh
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
root="$here/../.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
unset NO_LATEST IMMUTABLE_TAG "${!STUB_@}"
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
if [ "$1" = verify ]; then
  [ -z "${STUB_VERIFY_FAIL:-}" ] || exit 1
  [ -z "${STUB_VERIFY_FAIL_NTH:-}" ] || [ "$(grep -c '^cosign verify' "$STUB_LOG")" != "$STUB_VERIFY_FAIL_NTH" ] || exit 1
fi
exit 0
STUB
cat >"$work/bin/docker" <<'STUB'
#!/usr/bin/env bash
echo "docker $*" >>"$STUB_LOG"
case "$*" in
  *--raw*)
    [ -z "${STUB_INSPECT_FAIL:-}" ] || { echo "registry unavailable" >&2; exit 1; }
    if [ -n "${STUB_NO_PLATFORM:-}" ]; then printf '{"manifests":[{"digest":"%s","platform":{"os":"unknown","architecture":"unknown"}}]}' "$STUB_ATT"
    elif [ -n "${STUB_SINGLE:-}" ]; then printf '{"config":{}}'; else printf '{"manifests":[{"digest":"%s","platform":{"os":"unknown","architecture":"unknown"}},{"digest":"%s","platform":{"os":"linux","architecture":"amd64"}}]}' "$STUB_ATT" "$STUB_AMD"; fi ;;
  *--format*)
    if [ -n "${STUB_TAG_ERR:-}" ]; then echo "$STUB_TAG_ERR" >&2; exit 1; fi
    if [ -n "${STUB_TAG_DIGEST:-}" ]; then printf '{"digest":"%s"}' "$STUB_TAG_DIGEST"; else echo "manifest unknown" >&2; exit 1; fi ;;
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

if STUB_VERIFY_FAIL_NTH=2 run "$repo" "$d_idx" "$identity" "$repo:1"; then fail "platform verify failure ignored"; fi
[ "$(grep -c '^cosign verify' "$work/log")" = 2 ] || fail "second verify was not the platform one"
no_tagging "platform verify failure"

if STUB_NO_PLATFORM=1 run "$repo" "$d_idx" "$identity" "$repo:1"; then fail "index with no platform child accepted"; fi
no_tagging "no platform child"
if STUB_INSPECT_FAIL=1 run "$repo" "$d_idx" "$identity" "$repo:1"; then fail "inspect failure ignored"; fi
no_tagging "inspect failure"

IMMUTABLE_TAG="$repo:1.2.3" run "$repo" "$d_idx" "$identity" "$repo:1.2.3" || fail "absent immutable tag should proceed"
STUB_TAG_DIGEST="$d_idx" IMMUTABLE_TAG="$repo:1.2.3" run "$repo" "$d_idx" "$identity" "$repo:1.2.3" || fail "immutable tag at the same digest should proceed"
if STUB_TAG_DIGEST="$d_amd" IMMUTABLE_TAG="$repo:1.2.3" run "$repo" "$d_idx" "$identity" "$repo:1.2.3" "$repo:latest"; then fail "immutable tag on another digest accepted"; fi
! grep -q '^cosign' "$work/log" || fail "signed before the immutable-tag refusal"
grep -qF "cosign verify $repo@$d_amd " "$work/out" || fail "recovery cosign verify not printed"
grep -qF "docker buildx imagetools create -t $repo:latest $repo@$d_amd" "$work/out" || fail "recovery imagetools command not printed"
if STUB_TAG_DIGEST="$d_amd" IMMUTABLE_TAG="$repo:1.2.3-rc.1" run "$repo" "$d_idx" "$identity" "$repo:1.2.3-rc.1"; then fail "immutable prerelease tag on another digest accepted"; fi
! grep -q 'imagetools create' "$work/out" || fail "empty recovery imagetools command printed"
grep -qF 'no other tag needs moving' "$work/out" || fail "version-only recovery hint missing"
if STUB_TAG_ERR="denied" IMMUTABLE_TAG="$repo:1.2.3" run "$repo" "$d_idx" "$identity" "$repo:1.2.3"; then fail "unreadable immutable tag treated as absent"; fi
! grep -q '^cosign' "$work/log" || fail "signed after an unreadable immutable-tag lookup"

NO_LATEST=1 run "$repo" "$d_idx" "$identity" "$repo:1.2.3-rc.1" "$repo:latest" || fail "prerelease path failed"
grep -qx "docker buildx imagetools create -t $repo:1.2.3-rc.1 $repo@$d_idx" "$work/log" || fail "prerelease moved latest"
if NO_LATEST=1 run "$repo" "$d_idx" "$identity" "$repo:latest"; then fail "latest-only prerelease accepted"; fi

STUB_SINGLE=1 run "$repo" "$d_idx" "$identity" "$repo:1" || fail "single-manifest image failed"
[ "$(grep -c '^cosign verify' "$work/log")" = 1 ] || fail "single-manifest image verified more than the index"

# The Scout gate is an action step: assert its shape and order in the workflow.
rel="$root/.github/workflows/release.yml"
ci="$root/.github/workflows/ci.yml"
step_line() { { grep -n -- "$2" "$1" || true; } | head -1 | cut -d: -f1; }
# Prints the lines of the step whose "- name:" line matches $2, up to the next step.
step_block() { awk -v pat="$2" '/^      - /{on=($0 ~ pat)} on' "$1"; }

for plat in amd64 arm64; do
  blk=$(step_block "$rel" "Docker Scout CVE scan $plat")
  [ -n "$blk" ] || fail "release.yml: no Scout step for $plat"
  grep -q 'uses: docker/scout-action@' <<<"$blk" || fail "Scout $plat: not the scout action"
  grep -q '^ *exit-code: true$' <<<"$blk" || fail "Scout $plat: exit-code not true"
  grep -qF 'image: mnemoshare/mnemoca@${{ steps.build.outputs.digest }}' <<<"$blk" || fail "Scout $plat: not gating the built digest"
  grep -q "^ *platform: linux/$plat\$" <<<"$blk" || fail "Scout $plat: platform not set"
  ! grep -qE 'continue-on-error|^ *if:' <<<"$blk" || fail "Scout $plat: gate is conditional or non-blocking"
  [ "$(step_line "$rel" "Docker Scout CVE scan $plat")" -lt "$(step_line "$rel" 'sign-and-tag.sh')" ] || fail "Scout $plat must precede sign-and-tag"
done
build=$(step_line "$rel" 'push-by-digest=true')
[ -n "$build" ] && [ "$build" -lt "$(step_line "$rel" 'Docker Scout CVE scan amd64')" ] || fail "release.yml: build must push by digest before the gate"
guard=$(step_line "$rel" 'name: Require a tag ref')
[ -n "$guard" ] && [ "$guard" -lt "$build" ] || fail "release.yml: tag-ref guard must precede the build"
grep -q 'NO_LATEST=1' "$rel" || fail "release.yml: prerelease does not drop latest"
grep -q 'IMMUTABLE_TAG: docker.io/mnemoshare/mnemoca:' "$rel" || fail "release.yml: version tag not protected"
grep -q 'group: mnemoca-release$' "$rel" || fail "release.yml: concurrency group"
grep -q 'group: mnemoca-image-${{ github.ref }}$' "$ci" || fail "ci.yml: concurrency group"

rel_identity='^https://github\.com/MnemoShare/mnemoca/\.github/workflows/release\.yml@refs/tags/v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$'
ci_identity='^https://github\.com/MnemoShare/mnemoca/\.github/workflows/ci\.yml@refs/(heads/main|tags/v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?)$'
grep -qF "'$rel_identity'" "$rel" || fail "release.yml: identity regexp differs"
grep -qF "'$ci_identity'" "$ci" || fail "ci.yml: identity regexp differs"
grep -qF "$rel_identity" "$root/README.md" || fail "README: release identity differs from workflow"
grep -qF "$ci_identity" "$root/README.md" || fail "README: ci identity differs from workflow"

ci_build=$(step_line "$ci" 'push-by-digest=true')
ci_sign=$(step_line "$ci" 'sign-and-tag.sh')
ci_guard=$(step_line "$ci" 'name: Require a release-shaped tag')
[ -n "$ci_build" ] && [ -n "$ci_sign" ] && [ "$ci_build" -lt "$ci_sign" ] || fail "ci.yml: build must push by digest before sign-and-tag"
[ -n "$ci_guard" ] && [ "$ci_guard" -lt "$ci_build" ] || fail "ci.yml: tag guard must precede the build"

has() { grep -qxF -- "$2" "$1" || fail "$3"; }
trimmed() { sed 's/^ *//' "$1"; }
trimmed "$rel" >"$work/rel.txt"
trimmed "$ci" >"$work/ci.txt"
has "$work/rel.txt" 'IMMUTABLE_TAG: docker.io/mnemoshare/mnemoca:${{ steps.version.outputs.version }}' "release.yml: IMMUTABLE_TAG literal"
has "$work/rel.txt" '[[ "$VERSION" != *-* ]] || export NO_LATEST=1' "release.yml: NO_LATEST line"
has "$work/rel.txt" '[[ "$REF" =~ ^refs/tags/v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]] || {' "release.yml: tag-ref regex"
has "$work/rel.txt" '[ "$VERSION" = "$REF_NAME" ] || { echo "::error::version input $VERSION does not match the tag ref $REF_NAME" >&2; exit 1; }' "release.yml: version-match line"
has "$work/rel.txt" '[[ "$VERSION" != *-* ]] || args+=(--prerelease)' "release.yml: prerelease flag"
has "$work/rel.txt" '"${args[@]}"' "release.yml: prerelease args not passed to gh release create"
has "$work/ci.txt" 'needs: [test, test-mongo, lint, scripts]' "ci.yml: image needs scripts"
has "$work/ci.txt" "if: github.event_name == 'push'" "ci.yml: image push-only condition"
has "$work/ci.txt" "if: startsWith(github.ref, 'refs/tags/')" "ci.yml: tag guard condition"
has "$work/ci.txt" '[[ "$REF" =~ ^refs/tags/v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]] || {' "ci.yml: tag-ref regex"

echo "sign_and_tag_test: ok"
