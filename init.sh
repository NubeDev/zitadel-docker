#!/usr/bin/env bash
#
# Seeds the running Zitadel with what Studio needs to do SSO:
#   1. A project  ("Block OS Studio")
#   2. An OIDC app (SPA, PKCE, public client) with the Studio redirect URIs
#
# Outputs `./.env.zitadel` with ZITADEL_CLIENT_ID + ZITADEL_ISSUER so the
# agent config and Studio dev server can source it.
#
# Run AFTER `docker compose up -d` and after the machine key file exists:
#   ./init.sh
#
# Re-runs are idempotent — if the project/app already exist the script
# just re-reads their IDs and rewrites .env.zitadel.

set -euo pipefail

ZITADEL_URL="${ZITADEL_URL:-http://localhost:8083}"
KEY_FILE="$(dirname "$0")/machinekey/zitadel-init.json"
ENV_OUT="$(dirname "$0")/.env.zitadel"

# ── Wait for Zitadel + key file ───────────────────────────────────────────
echo "▶ waiting for Zitadel at $ZITADEL_URL ..."
for _ in $(seq 1 60); do
  if curl -sSf "$ZITADEL_URL/debug/healthz" > /dev/null 2>&1; then
    break
  fi
  sleep 2
done

echo "▶ waiting for machine key at $KEY_FILE ..."
for _ in $(seq 1 60); do
  [[ -s "$KEY_FILE" ]] && break
  sleep 1
done
[[ -s "$KEY_FILE" ]] || { echo "✗ machine key never appeared"; exit 1; }

# ── Build JWT assertion and exchange for access token ─────────────────────
# https://zitadel.com/docs/guides/integrate/service-users/private-key-jwt
need() { command -v "$1" > /dev/null || { echo "✗ need $1"; exit 1; }; }
need jq; need openssl; need curl; need base64

b64url() { openssl base64 -A | tr '+/' '-_' | tr -d '='; }

KEY_ID=$(jq -r '.keyId'   "$KEY_FILE")
USER_ID=$(jq -r '.userId' "$KEY_FILE")
PRIV_KEY=$(jq -r '.key'   "$KEY_FILE")

HEADER=$(printf '{"alg":"RS256","kid":"%s"}' "$KEY_ID" | b64url)
NOW=$(date +%s); EXP=$((NOW + 300))
PAYLOAD=$(jq -n \
  --arg iss "$USER_ID" --arg sub "$USER_ID" --arg aud "$ZITADEL_URL" \
  --argjson iat "$NOW" --argjson exp "$EXP" \
  '{iss:$iss, sub:$sub, aud:$aud, iat:$iat, exp:$exp}' | b64url)
SIG=$(printf '%s.%s' "$HEADER" "$PAYLOAD" \
  | openssl dgst -sha256 -sign <(printf '%s' "$PRIV_KEY") | b64url)
ASSERTION="$HEADER.$PAYLOAD.$SIG"

TOKEN=$(curl -sSf -X POST "$ZITADEL_URL/oauth/v2/token" \
  -H 'Content-Type: application/x-www-form-urlencoded' \
  -d "grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer" \
  -d "scope=openid urn:zitadel:iam:org:project:id:zitadel:aud" \
  -d "assertion=$ASSERTION" | jq -r '.access_token')
[[ -n "$TOKEN" && "$TOKEN" != "null" ]] || { echo "✗ token exchange failed"; exit 1; }
echo "▶ got machine user access token"

api() {
  curl -sS -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" "$@"
}

# ── Project ───────────────────────────────────────────────────────────────
PROJECT_NAME="Block OS Studio"
PROJECT_ID=$(api -X POST "$ZITADEL_URL/management/v1/projects/_search" \
  -d '{}' | jq -r --arg n "$PROJECT_NAME" \
      '.result[]? | select(.name==$n) | .id' | head -n1)

if [[ -z "$PROJECT_ID" ]]; then
  echo "▶ creating project $PROJECT_NAME"
  PROJECT_ID=$(api -X POST "$ZITADEL_URL/management/v1/projects" \
    -d "$(jq -n --arg n "$PROJECT_NAME" '{name:$n}')" | jq -r '.id')
else
  echo "▶ project $PROJECT_NAME exists: $PROJECT_ID"
fi
[[ -n "$PROJECT_ID" && "$PROJECT_ID" != "null" ]] || { echo "✗ project id missing"; exit 1; }

# ── OIDC application (SPA / PKCE / public client) ─────────────────────────
APP_NAME="Studio"
APP_BODY=$(jq -n --arg n "$APP_NAME" '{
  name: $n,
  redirectUris: [
    "http://localhost:3000/auth/callback",
    "http://localhost:3002/auth/callback",
    "http://localhost:3003/auth/callback"
  ],
  responseTypes: ["OIDC_RESPONSE_TYPE_CODE"],
  grantTypes:    ["OIDC_GRANT_TYPE_AUTHORIZATION_CODE", "OIDC_GRANT_TYPE_REFRESH_TOKEN"],
  appType:       "OIDC_APP_TYPE_USER_AGENT",
  authMethodType:"OIDC_AUTH_METHOD_TYPE_NONE",
  postLogoutRedirectUris: [
    "http://localhost:3000/login",
    "http://localhost:3002/login",
    "http://localhost:3003/login"
  ],
  version:                   "OIDC_VERSION_1_0",
  devMode:                   true,
  accessTokenType:           "OIDC_TOKEN_TYPE_JWT",
  accessTokenRoleAssertion:  true,
  idTokenRoleAssertion:      true,
  idTokenUserinfoAssertion:  true
}')

APP_JSON=$(api -X POST "$ZITADEL_URL/management/v1/projects/$PROJECT_ID/apps/_search" \
  -d '{}' | jq --arg n "$APP_NAME" '.result[]? | select(.name==$n)')
APP_ID=$(echo "$APP_JSON" | jq -r '.id // empty')

if [[ -z "$APP_ID" ]]; then
  echo "▶ creating OIDC app $APP_NAME"
  CREATED=$(api -X POST "$ZITADEL_URL/management/v1/projects/$PROJECT_ID/apps/oidc" -d "$APP_BODY")
  CLIENT_ID=$(echo "$CREATED" | jq -r '.clientId')
else
  echo "▶ OIDC app $APP_NAME exists: $APP_ID"
  CLIENT_ID=$(echo "$APP_JSON" | jq -r '.oidcConfig.clientId')
fi
[[ -n "$CLIENT_ID" && "$CLIENT_ID" != "null" ]] || { echo "✗ client id missing"; exit 1; }

# ── Relax org login policy for dev — no MFA, no passwordless prompt ───────
# Zitadel defaults force MFA setup on first login which breaks automated
# e2e tests. Dev only; production deployments keep the defaults.
echo "▶ relaxing login policy (no MFA prompt)"
POLICY=$(api -X GET "$ZITADEL_URL/management/v1/policies/login")
# Re-POST with forceMfa=false; Zitadel auto-creates the org-level override.
api -X POST "$ZITADEL_URL/management/v1/policies/login" -d "$(jq -n '{
  allowUsernamePassword:        true,
  allowRegister:                false,
  allowExternalIdp:             false,
  forceMfa:                     false,
  forceMfaLocalOnly:            false,
  passwordlessType:             "PASSWORDLESS_TYPE_NOT_ALLOWED",
  hidePasswordReset:            true,
  ignoreUnknownUsernames:       false,
  allowDomainDiscovery:         false,
  disableLoginWithEmail:        false,
  disableLoginWithPhone:        true,
  passwordCheckLifetime:        "864000s",
  externalLoginCheckLifetime:   "864000s",
  mfaInitSkipLifetime:          "2592000s",
  secondFactorCheckLifetime:    "64800s",
  multiFactorCheckLifetime:     "43200s"
}')" > /dev/null || true
# If the policy already exists, PUT instead.
# All check lifetimes must be non-zero — "0s" causes the login flow to treat
# every completed check as immediately expired and loop back to the same step.
# Values here mirror Zitadel's own console defaults for human-usable dev setup.
api -X PUT "$ZITADEL_URL/management/v1/policies/login" -d "$(jq -n '{
  allowUsernamePassword:        true,
  allowRegister:                false,
  allowExternalIdp:             false,
  forceMfa:                     false,
  forceMfaLocalOnly:            false,
  passwordlessType:             "PASSWORDLESS_TYPE_NOT_ALLOWED",
  hidePasswordReset:            true,
  ignoreUnknownUsernames:       false,
  allowDomainDiscovery:         false,
  disableLoginWithEmail:        false,
  disableLoginWithPhone:        true,
  passwordCheckLifetime:        "864000s",
  externalLoginCheckLifetime:   "864000s",
  mfaInitSkipLifetime:          "2592000s",
  secondFactorCheckLifetime:    "64800s",
  multiFactorCheckLifetime:     "43200s"
}')" > /dev/null || true

# ── Write .env.zitadel ────────────────────────────────────────────────────
cat > "$ENV_OUT" <<EOF
# Generated by dev/zitadel/init.sh — DO NOT EDIT, re-run the script instead.
ZITADEL_ISSUER=$ZITADEL_URL
ZITADEL_JWKS_URL=$ZITADEL_URL/oauth/v2/keys
ZITADEL_CLIENT_ID=$CLIENT_ID
ZITADEL_AUDIENCE=$CLIENT_ID
ZITADEL_PROJECT_ID=$PROJECT_ID
EOF

echo "✓ wrote $ENV_OUT"
echo
cat "$ENV_OUT"
