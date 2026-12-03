#!/usr/bin/env bash
# Seeds the compose demo with the organizations and users of OrganizationIT (spec/03 §4.20), which the
# realm export cannot carry (keycloak-orgs keeps organizations in its own tables): Acme and Globex,
# olga (both), omar (Acme) and otto (none), all with the password org-password. Sign in with client
# demo-native-org and prompt=select_account (or account_hint=<organization id>). Safe to run again.
#
#   ./scripts/seed-organizations.sh            # KC_URL defaults to http://localhost:8080
# Requires: curl, jq.
set -euo pipefail

KC_URL="${KC_URL:-http://localhost:${KC_PORT:-8080}}"
REALM=demo

token=$(curl -sSf -d client_id=admin-cli -d username=admin -d password=admin -d grant_type=password \
  "$KC_URL/realms/master/protocol/openid-connect/token" | jq -r .access_token)
auth=(-H "Authorization: Bearer $token")

org_id() {
  curl -sSf "${auth[@]}" "$KC_URL/realms/$REALM/orgs?search=$1" | jq -r --arg n "$1" '.[] | select(.name == $n) | .id'
}

organization() {
  local id
  id=$(org_id "$1")
  if [ -z "$id" ]; then
    curl -sSf "${auth[@]}" -H 'Content-Type: application/json' \
      -d "$(jq -n --arg n "$1" --arg d "$2" '{name: $n, displayName: $d}')" "$KC_URL/realms/$REALM/orgs" >/dev/null
    id=$(org_id "$1")
  fi
  echo "$id"
}

user_id() {
  curl -sSf "${auth[@]}" "$KC_URL/admin/realms/$REALM/users?exact=true&username=$1" | jq -r '.[0].id // empty'
}

user() {
  if [ -z "$(user_id "$1")" ]; then
    curl -sSf "${auth[@]}" -H 'Content-Type: application/json' -d "$(jq -n --arg u "$1" --arg f "$2" '{
      username: $u, email: ($u + "@example.com"), firstName: $f, lastName: "Example", enabled: true, emailVerified: true,
      credentials: [{type: "password", value: "org-password", temporary: false}]}')" \
      "$KC_URL/admin/realms/$REALM/users" >/dev/null
  fi
  user_id "$1"
}

member() {
  # 201 when added, 409 when already a member.
  curl -sS -o /dev/null "${auth[@]}" -X PUT "$KC_URL/realms/$REALM/orgs/$1/members/$2"
}

acme=$(organization acme "Acme Inc.")
globex=$(organization globex "Globex Corporation")
olga=$(user olga Olga)
omar=$(user omar Omar)
user otto Otto >/dev/null
member "$acme" "$olga"
member "$globex" "$olga"
member "$acme" "$omar"

echo "Acme:   $acme"
echo "Globex: $globex"
echo "Users olga (Acme, Globex), omar (Acme), otto (none); password org-password; client demo-native-org."
