#!/usr/bin/env bash

set -euo pipefail

tool_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source_root="${RELEASE_SOURCE_ROOT:-$tool_root}"
source_root="$(cd "$source_root" && pwd)"
cd "$source_root"

python3 "$tool_root/scripts/conformance-release-images.py" >/dev/null
if [[ "$source_root" != "$tool_root" ]] && grep -q '^CS_MAVEN_IMAGE = ' Makefile; then
  # Use the independently reviewed checker object from the trusted full checkout.
  # Release source files select a known policy but never supply executable bytes.
  revision="$(git -C "$source_root" rev-parse HEAD)"
  if ! git -C "$tool_root" merge-base --is-ancestor "$revision" c120911f6946028fcc5d1a12147789c2a2377e91; then
    echo "A new release cannot use the historical image layout" >&2
    exit 1
  fi
  legacy_checker="$(git -C "$tool_root" rev-parse "${revision}:scripts/verify-conformance-pin.sh")"
  case "$legacy_checker" in
    b4cca06dad6eadf1c03aa789d3fd374bb16495ee|4f960eca1763dae6fdc7af7acfe67c1015e3a167|\
    6c381e7b0541c807443131048993b14da5eaf1df|ec3efb9136cd7db7c44146ffc4e157e07537577c|\
    1e17ab6d92c3a61941d60d36ad3d3776aa7da70b|fedb9ab243c7b2814a8906f690126eeab9455cf2|\
    41d1de31bf9e9b4c8bc8cc77f56d4b433746cdc3) ;;
    *) echo "Unrecognized historical conformance pin policy" >&2; exit 1 ;;
  esac
  checker="$(mktemp)"
  trap 'rm -f -- "$checker"' EXIT
  git -C "$tool_root" cat-file blob "$legacy_checker" > "$checker"
  RELEASE_SOURCE_ROOT="$source_root" bash "$checker"
  exit
fi

readonly expected_version="release-v5.3.5"
readonly expected_commit="246b2c14b8562012b02d0ac462d667fe49e1a937"
readonly expected_python="3.14.10"
readonly expected_mongo_image="mongo:8.3.13@sha256:e16e606f792ea89d2b4907b54e5e31eb86a7a23e27231dce3a982cc8f2d73cd2"
readonly expected_nginx_image="registry.gitlab.com/openid/conformance-suite/nginx:release-v5.3.5@sha256:fd5ae05bf2a8f246f600b16a198dd670051bbad44f0b59d903da6e294e02707d"
readonly expected_server_image="registry.gitlab.com/openid/conformance-suite:release-v5.3.5@sha256:576ad9d6ea4230a6d58623a03c17c74e2ae1438cceec252f8721daa53a705961"
readonly expected_cache_schema="v3-dependencies-only"

make_value() {
  awk -v key="$1" '$1 == key && $2 == "=" { print $3; exit }' Makefile
}

workflow_value() {
  awk -v key="$1:" '$1 == key { gsub(/"/, "", $2); print $2; exit }' \
    .github/workflows/conformance.yml
}

require_literal() {
  local file="$1"
  local literal="$2"

  if ! grep -Fq -- "$literal" "$file"; then
    printf '%s does not contain required pinned input: %s\n' \
      "$file" "$literal" >&2
    exit 1
  fi
}

make_version="$(make_value CS_VERSION)"
make_commit="$(make_value CS_COMMIT)"
workflow_version="$(workflow_value CS_VERSION)"
workflow_commit="$(workflow_value CS_COMMIT)"
workflow_python="$(workflow_value PYTHON_VERSION)"
workflow_cache_schema="$(workflow_value CS_CACHE_SCHEMA)"

if [[ "$make_version" != "$expected_version" || \
      "$workflow_version" != "$expected_version" ]]; then
  printf 'Conformance version must be %s (Makefile=%s workflow=%s)\n' \
    "$expected_version" "$make_version" "$workflow_version" >&2
  exit 1
fi
if [[ "$make_commit" != "$expected_commit" || \
      "$workflow_commit" != "$expected_commit" ]]; then
  printf 'Conformance commit must be %s (Makefile=%s workflow=%s)\n' \
    "$expected_commit" "$make_commit" "$workflow_commit" >&2
  exit 1
fi
if [[ "$workflow_python" != "$expected_python" ]]; then
  printf 'Conformance Python must be %s, got %s\n' \
    "$expected_python" "$workflow_python" >&2
  exit 1
fi
if [[ "$workflow_cache_schema" != "$expected_cache_schema" ]]; then
  printf 'Conformance cache schema must be %s, got %s\n' \
    "$expected_cache_schema" "$workflow_cache_schema" >&2
  exit 1
fi
require_literal docker-compose.yml "$expected_server_image"
require_literal docker-compose.yml "$expected_nginx_image"
require_literal docker-compose.yml "$expected_mongo_image"
require_literal docker-compose.yml './scripts/conformance-log-index.js:/docker-entrypoint-initdb.d/conformance-log-index.js:ro'
if [[ "$(tail -n 3 docker-compose.yml)" != $'networks:\n  default:\n    enable_ipv6: true' ]]; then
  echo "Conformance default network must explicitly enable IPv6" >&2
  exit 1
fi
if [[ "$(grep -E '^[[:space:]]+-Dopenid[.]mongodb[.]targetFeatureCompatibilityVersion=' docker-compose.yml)" != \
      "        -Dopenid.mongodb.targetFeatureCompatibilityVersion=8.3" ]]; then
  echo "Conformance MongoDB FCV must be pinned once to 8.3" >&2
  exit 1
fi
require_literal docker-compose.yml \
  './examples/keys/server.crt:/etc/ssl/certs/nginx-selfsigned.crt:ro'
require_literal docker-compose.yml \
  './examples/keys/server.key:/etc/ssl/private/nginx-selfsigned.key:ro'
require_literal scripts/prepare-conformance-suite.sh "$expected_commit"
require_literal scripts/prepare-conformance-suite.sh \
  '30bffed4f9796701eeb0d78a853010a9fdc16aad7e10a054a14f12bf19b4ef25'
require_literal scripts/prepare-conformance-suite.sh \
  '17c274d3053a0d354b849682b123fbfc78928b7a0a3205dd116ac1dabf929f07'
require_literal docker-compose.yml \
  './conformance-suite/conformance-runtime/dual-stack.conf:/etc/oidf/dual-stack.conf:ro'
require_literal Makefile 'scripts/verify-conformance-results.py --run'
require_literal .github/workflows/conformance.yml \
  "hashFiles('scripts/conformance-requirements.lock', 'scripts/prepare-conformance-suite.sh', 'docker-compose.yml', 'Makefile')"
require_literal .github/workflows/conformance.yml \
  "./scripts/prepare-conformance-suite.sh conformance-suite"
require_literal .github/workflows/conformance.yml \
  "./scripts/generate-conformance-certificates.sh"
require_literal .github/workflows/conformance.yml \
  '${{ env.PIP_CACHE_DIR }}'
require_literal Makefile "./scripts/prepare-conformance-suite.sh conformance-suite"
require_literal Makefile "./scripts/generate-conformance-certificates.sh"
require_literal Makefile "run-cs: keys"
require_literal scripts/generate-conformance-certificates.sh \
  'DNS:conformance.localhost'

if grep -Eq '^[[:space:]]+path:[[:space:]]+conformance-suite$' \
  .github/workflows/conformance.yml; then
  echo "Conformance checkout and venv must never be restored from cache" >&2
  exit 1
fi
if grep -Eq '^[[:space:]]*(build|entrypoint):|/server/fapi-test-suite[.]jar|:/server/' docker-compose.yml; then
  echo "Conformance must run directly from the three pinned images" >&2
  exit 1
fi
require_literal .github/workflows/conformance.yml 'run: make setup-cs'
require_literal .github/workflows/conformance.yml 'git init --quiet conformance-suite'

certificate_generation_line="$(
  grep -nF './scripts/generate-conformance-certificates.sh' \
    .github/workflows/conformance.yml | cut -d: -f1
)"
suite_start_line="$(
  grep -nF 'docker compose up --no-build --detach' \
    .github/workflows/conformance.yml | cut -d: -f1
)"
server_start_line="$(
  grep -nE '^[[:space:]]*"\$go_binary" run[[:space:]]*\\$' \
    .github/workflows/conformance.yml | cut -d: -f1 || true
)"
test_start_line="$(
  grep -nF 'run: make "cs-${{ matrix.profile }}-tests"' \
    .github/workflows/conformance.yml | cut -d: -f1
)"
if [[ ! "$certificate_generation_line" =~ ^[0-9]+$ ||
      ! "$suite_start_line" =~ ^[0-9]+$ ||
      ! "$server_start_line" =~ ^[0-9]+$ ||
      ! "$test_start_line" =~ ^[0-9]+$ ||
      "$certificate_generation_line" -ge "$suite_start_line" ||
      "$suite_start_line" -ge "$server_start_line" ||
      "$server_start_line" -ge "$test_start_line" ]]; then
  echo "Ephemeral TLS generation must precede suite, server, and test execution" >&2
  exit 1
fi

if grep -Eq '^[[:space:]]*(version:|links:)' docker-compose.yml; then
  echo "docker-compose.yml contains obsolete version or links configuration" >&2
  exit 1
fi
if grep -E '^[[:space:]]*image:' docker-compose.yml | grep -Ev '@sha256:[0-9a-f]{64}$'; then
  echo "Every Compose image must be pinned to a SHA-256 digest" >&2
  exit 1
fi

if ! grep -Fqx 'httpx==0.28.1 \' scripts/conformance-requirements.lock || \
   ! grep -Fqx 'pyparsing==3.3.3 \' scripts/conformance-requirements.lock; then
  echo "Direct conformance Python dependencies are not pinned as reviewed" >&2
  exit 1
fi

if ! awk '
  /^[[:alnum:]_.-]+==/ {
    if (in_requirement && hash_count == 0) exit 1
    in_requirement = 1
    hash_count = 0
    next
  }
  /--hash=sha256:/ {
    digest = $0
    sub(/^.*--hash=sha256:/, "", digest)
    sub(/[[:space:]\\].*$/, "", digest)
    if (!in_requirement || digest !~ /^[0-9a-f]{64}$/) exit 1
    hash_count++
  }
  END {
    if (!in_requirement || hash_count == 0) exit 1
  }
' scripts/conformance-requirements.lock; then
  echo "Every locked Python dependency must have a valid SHA-256 hash" >&2
  exit 1
fi

printf 'Conformance inputs are immutable and consistent at %s (%s)\n' \
  "$expected_version" "$expected_commit"
