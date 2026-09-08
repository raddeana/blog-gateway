#!/usr/bin/env bash
# =============================================================================
# Blog Gateway standalone smoke test (Linux / bash).
# Complements the CI regression suite GatewaySecurityIntegrationTest (mvn test)
# and the Windows variant smoke.ps1 in this directory.
#
# Prerequisites:
#   1. Redis listening on 127.0.0.1:6379
#   2. Gateway running on 8080:    java -jar target/blog-gateway-1.0.0.jar
#   3. Mock upstream on 9001:      javac MockUpstream.java && java MockUpstream
#   4. Tools: bash, curl, jq, openssl, coreutils (date/od/printf)
#
# Usage:
#   chmod +x smoke.sh
#   ./smoke.sh                     # or: bash smoke.sh
#   BASE=http://10.0.0.5:8080 ./smoke.sh   # override gateway address
#
# Covers: login, JWT check, anti-replay, proxy forwarding, permission denial,
# missing token, illegal chars, secondary auth, anti-tamper signature,
# response encryption, refresh, logout blacklist.
# =============================================================================

set -uo pipefail

BASE="${BASE:-http://127.0.0.1:8080}"
MASTER_SIGN_SECRET="gateway-default-sign-secret-change-me"

# ---------- tool checks ----------
for tool in curl jq openssl date od; do
    command -v "$tool" >/dev/null 2>&1 || { echo "ERROR: required tool not found: $tool"; exit 1; }
done

BODY_FILE="$(mktemp)"
trap 'rm -f "$BODY_FILE"' EXIT

HTTP_CODE=""
BODY=""

# ---------- helpers ----------

# req <METHOD> <path> [curl options...]
req() {
    local method="$1" path="$2"
    shift 2
    HTTP_CODE=$(curl -s --max-time 15 -o "$BODY_FILE" -w '%{http_code}' \
        -X "$method" "$BASE$path" "$@") || HTTP_CODE="000"
    BODY=$(cat "$BODY_FILE")
}

# jget '<jq filter>' — extract a field from the last response body
jget() {
    printf '%s' "$BODY" | jq -r "$1" 2>/dev/null
}

new_nonce() {
    od -An -N16 -tx1 /dev/urandom | tr -d ' \n'
}

now_ms() {
    date +%s%3N
}

# derive_key_hex <uid> — mirrors SignatureUtil.deriveKey (hex of raw HMAC key)
derive_key_hex() {
    printf '%s' "$1" | openssl dgst -sha256 -hmac "$MASTER_SIGN_SECRET" -hex | awk '{print $NF}'
}

# calc_sig <method> <path> <ts> <nonce> <key_hex> <body-or-empty>
# mirrors SignatureUtil.sign: HMAC-SHA256(key, method\npath\nts\nnonce\nsha256hex(body))
calc_sig() {
    local method="$1" path="$2" ts="$3" nonce="$4" key_hex="$5" body="$6"
    local body_hash sts
    body_hash=$(printf '%s' "$body" | openssl dgst -sha256 -hex | awk '{print $NF}')
    sts=$(printf '%s\n%s\n%s\n%s\n%s' "$method" "$path" "$ts" "$nonce" "$body_hash")
    printf '%s' "$sts" | openssl dgst -sha256 -mac HMAC -macopt "hexkey:$key_hex" -binary \
        | base64 | tr -d '\n'
}

# do_login <user> <pass> — sets LOGIN_NONCE / HTTP_CODE / BODY
do_login() {
    LOGIN_NONCE=$(new_nonce)
    local ts
    ts=$(now_ms)
    req POST /auth/login \
        -H "Content-Type: application/json" \
        -H "X-Nonce: $LOGIN_NONCE" -H "X-Timestamp: $ts" \
        --data "{\"username\":\"$1\",\"password\":\"$2\"}"
}

# ---------- result bookkeeping ----------
PASS=0
FAIL=0
declare -a LINES=()

add() { # add <name> <true|false> <detail>
    local tag="FAIL"
    [ "$2" = "true" ] && tag="PASS"
    if [ "$tag" = "PASS" ]; then PASS=$((PASS + 1)); else FAIL=$((FAIL + 1)); fi
    LINES+=("[$tag] $1  ($3)")
}

# ============================================================================

# ---- T01: login admin ----
do_login admin admin123
ADMIN_ACCESS=$(jget '.data.accessToken')
ADMIN_REFRESH=$(jget '.data.refreshToken')
ADMIN_CSRF=$(jget '.data.csrfToken')
ADMIN_SIGNKEY=$(jget '.data.signKey')
LOGIN_NONCE_SAVED="$LOGIN_NONCE"
T01="false"
[ "$HTTP_CODE" = "200" ] && [ "$(jget '.code')" = "200" ] \
    && [ -n "$ADMIN_ACCESS" ] && [ "$ADMIN_ACCESS" != "null" ] \
    && [ -n "$ADMIN_SIGNKEY" ] && [ "$ADMIN_SIGNKEY" != "null" ] \
    && [ -n "$ADMIN_CSRF" ] && [ "$ADMIN_CSRF" != "null" ] && T01="true"
add "T01 login admin" "$T01" "status=$HTTP_CODE hasToken=$([ -n "$ADMIN_ACCESS" ] && [ "$ADMIN_ACCESS" != "null" ] && echo True || echo False)"

# ---- T02: /auth/check with token ----
req GET /auth/check -H "Authorization: Bearer $ADMIN_ACCESS"
T02="false"
[ "$HTTP_CODE" = "200" ] && [ "$(jget '.data.valid')" = "true" ] \
    && [ "$(jget '.data.username')" = "admin" ] && T02="true"
add "T02 auth check (JWT valid)" "$T02" "status=$HTTP_CODE username=$(jget '.data.username')"

# ---- T03: replay same nonce -> 403/4003 ----
req POST /auth/login \
    -H "Content-Type: application/json" \
    -H "X-Nonce: $LOGIN_NONCE_SAVED" -H "X-Timestamp: $(now_ms)" \
    --data '{"username":"admin","password":"admin123"}'
T03="false"
[ "$HTTP_CODE" = "403" ] && [ "$(jget '.code')" = "4003" ] && T03="true"
add "T03 anti-replay (nonce reuse)" "$T03" "status=$HTTP_CODE code=$(jget '.code')"

# ---- T04: proxy forwarding via reader token ----
do_login reader reader123
READER_TOKEN=$(jget '.data.accessToken')
req GET /api/blog/list -H "Authorization: Bearer $READER_TOKEN"
T04="false"
[ "$HTTP_CODE" = "200" ] && printf '%s' "$BODY" | grep -q "mock-blog" \
    && printf '%s' "$BODY" | grep -q "/api/blog/list" && T04="true"
add "T04 proxy forward /api/blog/list" "$T04" "status=$HTTP_CODE body=${BODY:0:80}"

# ---- T05: permission denied (reader lacks user:read) ----
req GET /api/user/me -H "Authorization: Bearer $READER_TOKEN"
T05="false"
[ "$HTTP_CODE" = "403" ] && [ "$(jget '.code')" = "403" ] && T05="true"
add "T05 permission denied" "$T05" "status=$HTTP_CODE code=$(jget '.code')"

# ---- T06: no token -> 401 ----
req GET /api/blog/list
T06="false"
[ "$HTTP_CODE" = "401" ] && T06="true"
add "T06 missing token -> 401" "$T06" "status=$HTTP_CODE code=$(jget '.code')"

# ---- T07: illegal char in query -> 400/4001 ----
req GET "/api/blog/list?name=%3Cscript%3Ealert(1)%3C/script%3E" \
    -H "Authorization: Bearer $ADMIN_ACCESS"
T07="false"
[ "$HTTP_CODE" = "400" ] && [ "$(jget '.code')" = "4001" ] && T07="true"
add "T07 illegal char (XSS in query)" "$T07" "status=$HTTP_CODE code=$(jget '.code')"

# ---- T08: admin route without secondary token -> 403 ----
req GET /api/blog/admin/list -H "Authorization: Bearer $ADMIN_ACCESS"
T08="false"
[ "$HTTP_CODE" = "403" ] && T08="true"
add "T08 secondary auth required" "$T08" "status=$HTTP_CODE bodyLen=${#BODY}"

# ---- T09: secondary password -> short token (signed POST) ----
KEY_HEX=$(derive_key_hex admin)
TS9=$(now_ms)
NONCE9=$(new_nonce)
BODY9='{"password":"admin123"}'
SIG9=$(calc_sig POST /auth/secondary "$TS9" "$NONCE9" "$KEY_HEX" "$BODY9")
req POST /auth/secondary \
    -H "Authorization: Bearer $ADMIN_ACCESS" \
    -H "X-Nonce: $NONCE9" -H "X-Timestamp: $TS9" \
    -H "X-CSRF-Token: $ADMIN_CSRF" -H "Cookie: CSRF-TOKEN=$ADMIN_CSRF" \
    -H "X-Signature: $SIG9" -H "Content-Type: application/json" \
    --data "$BODY9"
SECONDARY_TOKEN=$(jget '.data.secondaryToken')
T09="false"
[ "$HTTP_CODE" = "200" ] && [ "$(jget '.code')" = "200" ] \
    && [ -n "$SECONDARY_TOKEN" ] && [ "$SECONDARY_TOKEN" != "null" ] && T09="true"
add "T09 secondary password verify (HMAC signed)" "$T09" "status=$HTTP_CODE code=$(jget '.code')"

# ---- T09b: tampered signature -> 403/4004 ----
req POST /auth/secondary \
    -H "Authorization: Bearer $ADMIN_ACCESS" \
    -H "X-Nonce: $(new_nonce)" -H "X-Timestamp: $(now_ms)" \
    -H "X-CSRF-Token: $ADMIN_CSRF" -H "Cookie: CSRF-TOKEN=$ADMIN_CSRF" \
    -H "X-Signature: AAAAinvalidsignatureAAAA=" -H "Content-Type: application/json" \
    --data "$BODY9"
T09B="false"
[ "$HTTP_CODE" = "403" ] && [ "$(jget '.code')" = "4004" ] && T09B="true"
add "T09b anti-tamper (bad signature)" "$T09B" "status=$HTTP_CODE code=$(jget '.code')"

# ---- T10: admin route with secondary -> 200 + encrypted body ----
req GET /api/blog/admin/list \
    -H "Authorization: Bearer $ADMIN_ACCESS" \
    -H "X-Secondary-Token: $SECONDARY_TOKEN"
T10="false"
if [ "$HTTP_CODE" = "200" ] \
   && ! printf '%s' "$BODY" | grep -q "mock-blog" \
   && [ ${#BODY} -gt 16 ] \
   && printf '%s' "$BODY" | grep -qE '^[A-Za-z0-9+/]+={0,2}$'; then
    T10="true"
fi
add "T10 proxy + response encrypted" "$T10" "status=$HTTP_CODE len=${#BODY}"

# ---- T11: refresh token -> new access ----
req POST /auth/refresh \
    -H "Content-Type: application/json" \
    -H "X-Nonce: $(new_nonce)" -H "X-Timestamp: $(now_ms)" \
    --data "{\"refreshToken\":\"$ADMIN_REFRESH\"}"
T11="false"
[ "$HTTP_CODE" = "200" ] && [ "$(jget '.code')" = "200" ] \
    && [ -n "$(jget '.data.accessToken')" ] \
    && [ "$(jget '.data.accessToken')" != "null" ] && T11="true"
add "T11 refresh token exchange" "$T11" "status=$HTTP_CODE code=$(jget '.code')"

# ---- T12: logout (signed POST with CSRF, empty body) ----
TS12=$(now_ms)
NONCE12=$(new_nonce)
SIG12=$(calc_sig POST /auth/logout "$TS12" "$NONCE12" "$KEY_HEX" "")
req POST /auth/logout \
    -H "Authorization: Bearer $ADMIN_ACCESS" \
    -H "X-Nonce: $NONCE12" -H "X-Timestamp: $TS12" \
    -H "X-CSRF-Token: $ADMIN_CSRF" -H "Cookie: CSRF-TOKEN=$ADMIN_CSRF" \
    -H "X-Signature: $SIG12" -H "Content-Length: 0" \
    --data ''
T12="false"
[ "$HTTP_CODE" = "200" ] && [ "$(jget '.code')" = "200" ] && T12="true"
add "T12 logout (blacklist write)" "$T12" "status=$HTTP_CODE code=$(jget '.code')"

# ---- T13: token revoked after logout -> 401/4007 ----
req GET /auth/check -H "Authorization: Bearer $ADMIN_ACCESS"
T13="false"
[ "$HTTP_CODE" = "401" ] && [ "$(jget '.code')" = "4007" ] && T13="true"
add "T13 revoked token rejected" "$T13" "status=$HTTP_CODE code=$(jget '.code')"

# ============================================================================

echo "================ SMOKE TEST RESULTS ================"
for line in "${LINES[@]}"; do
    echo "$line"
done
echo "TOTAL: $((PASS + FAIL))  PASS: $PASS  FAIL: $FAIL"
[ "$FAIL" -eq 0 ]
