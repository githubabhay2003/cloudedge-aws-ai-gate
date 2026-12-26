#!/usr/bin/env bash
set -euo pipefail

# Required env vars:
#   export AWS_REGION="ap-south-1"
#   export API_ENDPOINT="https://<API_ID>.execute-api.<REGION>.amazonaws.com"
#   export ORIGIN_BUCKET="cloudedge-origin-<ACCOUNT_ID>"
#   export CF_ORIGIN="https://<CF_DOMAIN>"

: "${AWS_REGION:?Set AWS_REGION}"
: "${API_ENDPOINT:?Set API_ENDPOINT}"
: "${ORIGIN_BUCKET:?Set ORIGIN_BUCKET}"
: "${CF_ORIGIN:?Set CF_ORIGIN}"

TMPDIR="$(mktemp -d)"
trap 'rm -rf "$TMPDIR"' EXIT

echo "=== 1. Direct Origin Bypass Test (expect AccessDenied) ==="
printf 'bypass test\n' > "$TMPDIR/bypass.txt"
if aws s3 cp "$TMPDIR/bypass.txt" "s3://${ORIGIN_BUCKET}/uploads/bypass-check.txt" --region "$AWS_REGION" 2>"$TMPDIR/bypass.err"; then
  echo "UNEXPECTED: Direct origin write succeeded! Check DenyWritesExceptGateRoles policy."
  exit 1
else
  echo "PASS: Direct origin write denied."
  head -n 2 "$TMPDIR/bypass.err"
fi

echo "=== 2. Disallowed Extension Check via /presign (expect HTTP 400) ==="
BAD_CODE=$(curl -sS -o "$TMPDIR/bad.json" -w "%{http_code}" -X POST "${API_ENDPOINT}/presign" \
  -H "Content-Type: application/json" \
  -H "Origin: ${CF_ORIGIN}" \
  -d '{"filename":"blocked.exe","sizeBytes":10}')
echo "HTTP $BAD_CODE | $(cat "$TMPDIR/bad.json")"
[[ "$BAD_CODE" == "400" ]]

upload_and_wait() {
  local label="$1"
  local file_path="$2"
  local fname="$3"
  local expected_verdict="$4"
  local size_bytes
  size_bytes=$(wc -c < "$file_path" | tr -d ' ')

  echo "=== Test: ${label} (expect ${expected_verdict}) ==="
  curl -sfS -X POST "${API_ENDPOINT}/presign" \
    -H "Content-Type: application/json" \
    -H "Origin: ${CF_ORIGIN}" \
    -d "{\"filename\":\"${fname}\",\"sizeBytes\":${size_bytes}}" \
    -o "$TMPDIR/presign.json"

  local obj_key upload_url ctype
  obj_key=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["objectKey"])' "$TMPDIR/presign.json")
  upload_url=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["uploadUrl"])' "$TMPDIR/presign.json")
  ctype=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["requiredHeaders"]["Content-Type"])' "$TMPDIR/presign.json")

  local put_code
  put_code=$(curl -sS -o /dev/null -w "%{http_code}" -X PUT "$upload_url" \
    -H "Content-Type: ${ctype}" --data-binary @"$file_path")
  echo "  key=${obj_key} | PUT HTTP ${put_code}"
  [[ "$put_code" == "200" ]]

  local verdict=""
  for _ in $(seq 1 15); do
    curl -sfS -G "${API_ENDPOINT}/status" --data-urlencode "key=${obj_key}" -o "$TMPDIR/status.json"
    local st
    st=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("status") or "")' "$TMPDIR/status.json")
    if [[ "$st" != "PENDING_SCAN" && -n "$st" ]]; then
      verdict=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("verdict") or "")' "$TMPDIR/status.json")
      echo "  result: $(cat "$TMPDIR/status.json")"
      break
    fi
    sleep 3
  done
  [[ "$verdict" == "$expected_verdict" ]]
}

printf 'Hello from CloudEdge synthetic clean check!\n' > "$TMPDIR/clean.txt"
upload_and_wait "Clean text file" "$TMPDIR/clean.txt" "verify-clean.txt" "APPROVED"

printf 'Contact us at reviewer@example.com for synthetic PII test.\n' > "$TMPDIR/review.txt"
upload_and_wait "Synthetic contact PII (RFC 2606)" "$TMPDIR/review.txt" "verify-email.txt" "REVIEW"

# Build synthetic secret string at runtime to avoid static secret-scanner false positives
KEY_PREFIX="AKIA"
DUMMY_KEY="${KEY_PREFIX}IOSFODNN7EXAMPLE"
printf 'Demo key %s and PAN ABCDE1234F\n' "$DUMMY_KEY" > "$TMPDIR/secret.txt"
upload_and_wait "Synthetic secret + PAN" "$TMPDIR/secret.txt" "verify-secret.txt" "REJECTED"

echo "=== ALL PIPELINE CHECKS PASSED ==="
