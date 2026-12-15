#!/usr/bin/env bash

set -euo pipefail

tool_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
temporary_root="$(mktemp -d)"
trap 'rm -rf "$temporary_root"' EXIT

mkdir -p "$temporary_root/tool/scripts" "$temporary_root/tool/.github"
cp "$tool_root/scripts/verify-release-tag.sh" "$temporary_root/tool/scripts/"
cp "$tool_root/scripts/release-tag-approval.go" "$temporary_root/tool/scripts/"
key_dir="$temporary_root/tool/.github/release-pq-signers"
mkdir -p "$key_dir"


ssh-keygen -q -t ed25519 -N '' -C release-test \
  -f "$temporary_root/signing-key"
printf 'release-test@example.invalid namespaces="git" %s\n' \
  "$(< "$temporary_root/signing-key.pub")" \
  > "$temporary_root/tool/.github/release-signers"

git init --quiet "$temporary_root/repository"
git -C "$temporary_root/repository" config user.name 'Release test'
git -C "$temporary_root/repository" config user.email \
  release-test@example.invalid
git -C "$temporary_root/repository" config user.signingkey \
  "$temporary_root/signing-key"
git -C "$temporary_root/repository" config gpg.format ssh
git -C "$temporary_root/repository" config commit.gpgsign true
git -C "$temporary_root/repository" config tag.gpgsign true

touch "$temporary_root/repository/release-source"
git -C "$temporary_root/repository" add release-source
git -C "$temporary_root/repository" commit --quiet -m 'release source'
release_commit="$(git -C "$temporary_root/repository" rev-parse HEAD)"
valid_tag='v1.2.3-d0.1'
approval="$(
  go run "$tool_root/scripts/release-tag-approval.go" input "$valid_tag" "$release_commit" greg6775 |
    go run "$tool_root/scripts/testdata/release-approval.go" "$key_dir/greg6775.pem"
)"
# Fingerprint the fixture's DER bytes even on runners without an ML-DSA provider.
openssl asn1parse -in "$key_dir/greg6775.pem" -noout -out "$temporary_root/signer.der"
export GO_OIDC_RELEASE_GREG6775_PQ_SHA256
GO_OIDC_RELEASE_GREG6775_PQ_SHA256="$(openssl dgst -sha256 -r "$temporary_root/signer.der" | cut -d' ' -f1)"
marker="D0-Release-ML-DSA-65: greg6775 $approval"
git -C "$temporary_root/repository" tag --annotate "$valid_tag" \
  --message "$valid_tag" --message "$marker"

RELEASE_SOURCE_ROOT="$temporary_root/repository" \
  "$temporary_root/tool/scripts/verify-release-tag.sh" \
  "$valid_tag" "$release_commit" >/dev/null

tag_object="$(
  git -C "$temporary_root/repository" rev-parse "refs/tags/$valid_tag"
)"
replayed_tag='v1.2.3-d0.2'
git -C "$temporary_root/repository" update-ref \
  "refs/tags/$replayed_tag" "$tag_object"
if RELEASE_SOURCE_ROOT="$temporary_root/repository" \
  "$temporary_root/tool/scripts/verify-release-tag.sh" \
  "$replayed_tag" "$release_commit" >/dev/null 2>&1; then
  echo "Verifier accepted a signed tag object replayed under another ref" >&2
  exit 1
fi

expect_denial() {
  local tag="$1"
  if RELEASE_SOURCE_ROOT="$temporary_root/repository" \
    "$temporary_root/tool/scripts/verify-release-tag.sh" "$tag" "$release_commit" >/dev/null 2>&1; then
    echo "Verifier accepted an invalid release approval for $tag" >&2
    exit 1
  fi
}

classical_tag='v1.2.3-d0.3'
git -C "$temporary_root/repository" tag -a "$classical_tag" -m "$classical_tag"
expect_denial "$classical_tag"

other_tag='v1.2.3-d0.4'
git -C "$temporary_root/repository" tag -a "$other_tag" -m "$other_tag" -m "$marker"
expect_denial "$other_tag"

# A key located in the release tree cannot enroll its holder.
mkdir -p "$temporary_root/repository/.github/release-pq-signers"
mv "$key_dir/greg6775.pem" "$temporary_root/repository/.github/release-pq-signers/"
expect_denial "$valid_tag"

# During prepare, release-tree and trusted can be the SAME SHA. Copy all
# tooling and the matching valid public key into the same actual checkout.
cp -R "$temporary_root/tool/scripts" "$temporary_root/repository/"
cp "$temporary_root/tool/.github/release-signers" "$temporary_root/repository/.github/"
"$temporary_root/repository/scripts/verify-release-tag.sh" "$valid_tag" "$release_commit" >/dev/null
if GO_OIDC_RELEASE_GREG6775_PQ_SHA256="" \
  "$temporary_root/repository/scripts/verify-release-tag.sh" "$valid_tag" "$release_commit" >/dev/null 2>&1; then
  echo "Release commit enrolled its own key without an external fingerprint" >&2
  exit 1
fi
if GO_OIDC_RELEASE_GREG6775_PQ_SHA256="$(printf '%064d' 0)" \
  "$temporary_root/repository/scripts/verify-release-tag.sh" "$valid_tag" "$release_commit" >/dev/null 2>&1; then
  echo "Release commit overrode a different external fingerprint" >&2
  exit 1
fi
if go run "$tool_root/scripts/release-tag-approval.go" input "$valid_tag" "$release_commit" another-user >/dev/null 2>&1; then
  echo "Accepted a principal outside the governed tag creation ruleset" >&2
  exit 1
fi

echo "Release tag verifier requires both approvals, an enrolled signer and the exact ref"
