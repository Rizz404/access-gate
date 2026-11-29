#!/usr/bin/env bash
# Seeds the demo through the panel, then checks real nginx decisions. Safe to re-run.
set -euo pipefail

SITE=http://127.0.0.1:8080
PANEL=http://127.0.0.1:9180
jar=$(mktemp)
trap 'rm -f "$jar"' EXIT

for _ in $(seq 1 30); do
  curl -s -o /dev/null "$SITE/" && curl -s -o /dev/null "$PANEL/login" && break
  sleep 1
done

curl -s -o /dev/null -c "$jar" -d password=demo "$PANEL/login"
page() { curl -s -b "$jar" "$PANEL/"; }
csrf=$(page | grep -o 'name="csrf" value="[^"]*"' | head -1 | cut -d'"' -f4)
[ -n "$csrf" ] || { echo "login failed"; exit 1; }
post() { curl -s -o /dev/null -b "$jar" --data-urlencode "csrf=$csrf" "$@"; }

post --data-urlencode name=demo "$PANEL/site/add" # already exists on re-run: ignored
id=$(page | grep -o 'name="id" value="[0-9]*"' | head -1 | cut -d'"' -f4)
post -d "id=$id" --data-urlencode cidr=203.0.113.5 --data-urlencode label=everyone-path "$PANEL/entry/add"
post -d "id=$id" --data-urlencode cidr=203.0.113.9 --data-urlencode path=/admin --data-urlencode label=office "$PANEL/entry/add"

fail=0
expect() { # want ip path
  got=$(curl -s --path-as-is -o /dev/null -w '%{http_code}' -H "X-Forwarded-For: $2" "$SITE$3")
  if [ "$got" = "$1" ]; then echo "ok   $got $2 $3"; else echo "FAIL $got (want $1) $2 $3"; fail=1; fi
}
expect 200 203.0.113.5  /
expect 200 203.0.113.5  /blog?q=1
expect 403 198.51.100.1 /
expect 403 203.0.113.5  /admin
expect 403 203.0.113.5  /ADMIN/../admin
expect 200 203.0.113.9  /admin/users
expect 403 203.0.113.9  /

if curl -s http://127.0.0.1:9181/metrics | grep -q 'gate_decisions_total{mode="auth",result="deny",site="demo"}'; then
  echo "ok   metrics"
else
  echo "FAIL metrics"; fail=1
fi
exit $fail
