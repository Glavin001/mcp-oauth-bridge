#!/usr/bin/env bash
# Usage: BASE=http://localhost:8787 UPSTREAM=mcp.devin.ai/mcp KEY=sk-xxx ./test/e2e.sh
set -euo pipefail

BASE="${BASE:-http://localhost:8787}"
UPSTREAM="${UPSTREAM:-mcp.devin.ai/mcp}"
KEY="${KEY:?set KEY to the upstream API key}"
REDIRECT="https://claude.ai/api/mcp/auth_callback"
CONN="$BASE/$UPSTREAM"

echo "== 1. Unauthenticated MCP request should 401 with WWW-Authenticate =="
curl -si -X POST "$CONN" -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize"}' | grep -i 'www-authenticate'

echo "== 2. Protected-resource metadata =="
curl -s "$BASE/.well-known/oauth-protected-resource/$UPSTREAM" | jq .

echo "== 3. Authorization-server metadata =="
curl -s "$BASE/.well-known/oauth-authorization-server" | jq .

echo "== 4. PKCE pair =="
VERIFIER=$(python3 -c "import secrets,base64;print(base64.urlsafe_b64encode(secrets.token_bytes(32)).rstrip(b'=').decode())")
CHALLENGE=$(python3 -c "import hashlib,base64,sys;print(base64.urlsafe_b64encode(hashlib.sha256(sys.argv[1].encode()).digest()).rstrip(b'=').decode())" "$VERIFIER")

echo "== 5. /authorize -> capture code from Location =="
LOC=$(curl -s -o /dev/null -D - "$BASE/authorize?response_type=code&client_id=devin&redirect_uri=$(python3 -c "import urllib.parse,sys;print(urllib.parse.quote(sys.argv[1],safe=''))" "$REDIRECT")&code_challenge=$CHALLENGE&code_challenge_method=S256&state=xyz&resource=$(python3 -c "import urllib.parse,sys;print(urllib.parse.quote(sys.argv[1],safe=''))" "$CONN")" | grep -i '^location:' | sed 's/^[Ll]ocation: //I' | tr -d '\r')
CODE=$(python3 -c "import urllib.parse,sys;print(urllib.parse.parse_qs(urllib.parse.urlparse(sys.argv[1]).query)['code'][0])" "$LOC")
echo "code: ${CODE:0:24}..."

echo "== 6. /token (authorization_code); client_secret carries the API key =="
TOK=$(curl -s -X POST "$BASE/token" \
  -d grant_type=authorization_code \
  -d code="$CODE" \
  -d redirect_uri="$REDIRECT" \
  -d code_verifier="$VERIFIER" \
  -d client_id=devin \
  --data-urlencode client_secret="$KEY")
echo "$TOK" | jq '{token_type, expires_in, has_access: (.access_token!=null), has_refresh: (.refresh_token!=null)}'
ACCESS=$(echo "$TOK" | jq -r .access_token)
REFRESH=$(echo "$TOK" | jq -r .refresh_token)

echo "== 7. Proxied MCP initialize with the minted access token =="
curl -s -X POST "$CONN" \
  -H "Authorization: Bearer $ACCESS" \
  -H 'Content-Type: application/json' \
  -H 'Accept: application/json, text/event-stream' \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"e2e","version":"0"}}}' \
  | head -c 800; echo

echo "== 8. Refresh (confidential client re-sends secret) =="
curl -s -X POST "$BASE/token" \
  -d grant_type=refresh_token \
  -d refresh_token="$REFRESH" \
  -d client_id=devin \
  --data-urlencode client_secret="$KEY" \
  | jq '{token_type, expires_in, rotated: (.access_token!=null)}'

echo "== 9. Wrong-audience token should 403 =="
curl -s -o /dev/null -w "%{http_code}\n" -X POST "$BASE/other.example.com/mcp" \
  -H "Authorization: Bearer $ACCESS" -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize"}'

echo "== e2e complete =="
