#!/bin/bash

BASE="http://challenge.tcshackquest.com:39665"
USER="hacker_$(date +%s)"
PASS="Password123!"

echo "[1] Registering: $USER"

curl -s -X POST "$BASE/register" \
  --data-urlencode "username=$USER" \
  --data-urlencode "password=$PASS" \
  --data-urlencode "confirm_password=$PASS" \
  -c cookies.txt -o register_response.html

echo "[2] Logging in"

curl -s -X POST "$BASE/login" \
  --data-urlencode "username=$USER" \
  --data-urlencode "password=$PASS" \
  -b cookies.txt -c cookies.txt -o login_response.html

echo "[3] Downloading artifact"

curl -s -L "$BASE/download" \
  -b cookies.txt -o secret-kickoff.mbox

echo "[4] Checking downloaded artifact"

file secret-kickoff.mbox
head -c 2000 secret-kickoff.mbox
echo
