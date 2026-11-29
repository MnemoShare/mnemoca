#!/usr/bin/env bash
# Keyless-signs an image index by digest, verifies the signature (index and one
# platform manifest) against the caller's workflow identity, and only then
# points the given tags at that exact digest. No tag moves unless every check
# passed.
# Usage: sign-and-tag.sh <image-repo> <sha256:digest> <identity-regexp> <repo:tag>...
set -euo pipefail

usage="usage: $0 <image-repo> <sha256:digest> <identity-regexp> <repo:tag>..."
repo="${1:?$usage}"
digest="${2:?$usage}"
identity="${3:?$usage}"
shift 3
[ $# -gt 0 ] || { echo "::error::sign-and-tag.sh: no tags given" >&2; exit 2; }
[[ "$digest" =~ ^sha256:[0-9a-f]{64}$ ]] || { echo "::error::sign-and-tag.sh: digest must be sha256:<64 hex>, got $digest" >&2; exit 2; }

tag_args=()
for tag in "$@"; do
  [[ "$tag" == "$repo":?* ]] || { echo "::error::sign-and-tag.sh: $tag is not a tag of $repo" >&2; exit 2; }
  tag_args+=(-t "$tag")
done

ref="$repo@$digest"
issuer=https://token.actions.githubusercontent.com

verify() {
  cosign verify "$1" --certificate-identity-regexp "$identity" --certificate-oidc-issuer "$issuer" >/dev/null
}

cosign sign --yes --recursive "$ref"
verify "$ref"

# --recursive signs each child manifest, so a pull resolved to one platform
# digest must verify too. Attestation manifests (unknown/unknown) are skipped.
raw=$(docker buildx imagetools inspect "$ref" --raw)
platform=$(jq -r '[(.manifests // [])[] | select(.platform != null and .platform.os != "unknown") | .digest][0] // empty' <<<"$raw")
if [ -n "$platform" ]; then
  verify "$repo@$platform"
fi

docker buildx imagetools create "${tag_args[@]}" "$ref"
echo "signed, verified and tagged $ref: $*"
