#!/usr/bin/env bash

set -euo pipefail
repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
suite_dir="${1:-$repo_root/conformance-suite}"
readonly expected_commit="246b2c14b8562012b02d0ac462d667fe49e1a937"

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}

verify_sha256() {
  local file="$1"
  local expected="$2"
  local actual

  actual="$(sha256_file "$file")"
  if [[ "$actual" != "$expected" ]]; then
    printf 'Unexpected SHA-256 for %s: expected %s, got %s\n' \
      "$file" "$expected" "$actual" >&2
    exit 1
  fi
}

if [[ "$(git -C "$suite_dir" rev-parse HEAD)" != "$expected_commit" ]]; then
  echo "Unexpected OpenID conformance release" >&2
  exit 1
fi
git -C "$suite_dir" diff --quiet HEAD -- .
verify_sha256 "$suite_dir/scripts/run-test-plan.py" \
  30bffed4f9796701eeb0d78a853010a9fdc16aad7e10a054a14f12bf19b4ef25
verify_sha256 "$suite_dir/scripts/requirements.txt" \
  05176cbcaf1a221a8943f8534d14d70c45237b3f28d055f3a55d0633d63a3085
verify_sha256 "$suite_dir/nginx/nginx.conf" \
  4fa446814996604bf7222f2135fe14fdba6b3e54f74d82e1ef6c191b1e734845

# The published nginx image accepts an external deployment configuration.
# Keep its TLS, mTLS and forwarding rules and add the three IPv6 listeners.
mkdir -p "$suite_dir/conformance-runtime"
config="$(mktemp "$suite_dir/conformance-runtime/.dual-stack.XXXXXXXX")"
trap 'rm -f -- "$config"' EXIT
awk '
  { print }
  /^        listen (8443|8444|8445) ssl;$/ {
    sub(/listen /, "listen [::]:")
    sub(/ ssl;/, " ssl ipv6only=on;")
    print
  }
' "$suite_dir/nginx/nginx.conf" > "$config"
verify_sha256 "$config" 17c274d3053a0d354b849682b123fbfc78928b7a0a3205dd116ac1dabf929f07
mv "$config" "$suite_dir/conformance-runtime/dual-stack.conf"

python3 -m venv --clear "$suite_dir/venv"
"$suite_dir/venv/bin/python3" -m pip install \
  --disable-pip-version-check \
  --only-binary=:all: \
  --quiet \
  --require-hashes \
  --requirement "$repo_root/scripts/conformance-requirements.lock"
"$suite_dir/venv/bin/python3" -m pip check

printf 'Prepared pinned conformance suite %s\n' "$expected_commit"
