#!/usr/bin/env bash
# Keyless-signs an image index by digest, verifies the signature (index and one
# platform manifest) against the caller's workflow identity, and only then
# points the given tags at that exact digest. No tag moves unless every check
# passed.
# Usage: sign-and-tag.sh <image-repo> <sha256:digest> <identity-regexp> <repo:tag>...
# IMMUTABLE_TAG=<repo:tag>: refused before signing when it already names another
# digest. NO_LATEST=1: tags named :latest are dropped (prereleases).
set -euo pipefail

usage="usage: $0 <image-repo> <sha256:digest> <identity-regexp> <repo:tag>..."
repo="${1:?$usage}"
digest="${2:?$usage}"
identity="${3:?$usage}"
shift 3
[ $# -gt 0 ] || { echo "::error::sign-and-tag.sh: no tags given" >&2; exit 2; }
[[ "$digest" =~ ^sha256:[0-9a-f]{64}$ ]] || { echo "::error::sign-and-tag.sh: digest must be sha256:<64 hex>, got $digest" >&2; exit 2; }

tag_args=()
tags=()
for tag in "$@"; do
  [[ "$tag" == "$repo":?* ]] || { echo "::error::sign-and-tag.sh: $tag is not a tag of $repo" >&2; exit 2; }
  if [ "${NO_LATEST:-}" = 1 ] && [ "${tag#"$repo":}" = latest ]; then
    continue
  fi
  tags+=("$tag")
  tag_args+=(-t "$tag")
done
[ ${#tags[@]} -gt 0 ] || { echo "::error::sign-and-tag.sh: no tags left to apply" >&2; exit 2; }

ref="$repo@$digest"
issuer=https://token.actions.githubusercontent.com

verify() {
  cosign verify "$1" --certificate-identity-regexp "$identity" --certificate-oidc-issuer "$issuer" >/dev/null
}

# An unreadable tag is never treated as absent.
if [ -n "${IMMUTABLE_TAG:-}" ]; then
  err=$(mktemp)
  if out=$(docker buildx imagetools inspect "$IMMUTABLE_TAG" --format '{{json .Manifest}}' 2>"$err"); then
    current=$(jq -er .digest <<<"$out")
    other_tags=()
    for t in "${tags[@]}"; do
      [ "$t" = "$IMMUTABLE_TAG" ] || other_tags+=(-t "$t")
    done
    if [ "$current" != "$digest" ]; then
      echo "::error::$IMMUTABLE_TAG already names $current; refusing to repoint it at $digest. Ship the next version." >&2
      echo "::error::If a previous run was interrupted after tagging $IMMUTABLE_TAG, first confirm that digest is signed:" >&2
      echo "::error::  cosign verify $repo@$current --certificate-identity-regexp '$identity' --certificate-oidc-issuer $issuer" >&2
      if [ ${#other_tags[@]} -gt 0 ]; then
        echo "::error::then finish the release with (that digest was signed when it was tagged):" >&2
        echo "::error::  docker buildx imagetools create ${other_tags[*]} $repo@$current" >&2
      else
        echo "::error::then no other tag needs moving; only the remaining release steps (e.g. gh release create) are left." >&2
      fi
      rm -f "$err"
      exit 1
    fi
  elif ! grep -qiE 'not found|manifest unknown' "$err"; then
    cat "$err" >&2
    rm -f "$err"
    exit 1
  fi
  rm -f "$err"
fi

cosign sign --yes --recursive "$ref"
verify "$ref"

# --recursive signs each child manifest, so a pull resolved to one platform
# digest must verify too. Attestation manifests (unknown/unknown) are skipped.
# Only an image with no index at all may skip the platform check.
raw=$(docker buildx imagetools inspect "$ref" --raw)
if jq -e 'has("manifests")' <<<"$raw" >/dev/null; then
  platform=$(jq -r '[.manifests[] | select(.platform != null and .platform.os != "unknown") | .digest][0] // empty' <<<"$raw")
  [ -n "$platform" ] || { echo "::error::sign-and-tag.sh: $ref has no platform manifest to verify" >&2; exit 1; }
  verify "$repo@$platform"
fi

docker buildx imagetools create "${tag_args[@]}" "$ref"
echo "signed, verified and tagged $ref: ${tags[*]}"
