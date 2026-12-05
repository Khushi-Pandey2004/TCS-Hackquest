#!/bin/bash
# Secret Kickoff Challenge Solver - Dynamic version
# Handles changing artifacts per session
# Run: chmod +x solve_final.sh && ./solve_final.sh

set -e

BASE="http://challenge.tcshackquest.com:39665"
COOKIES="cookies.txt"

# Generate random username
USER="hacker_$(date +%s)"
PASS="Password123!"

echo "[+] Registering user: $USER"
curl -s -X POST "$BASE/register" \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -d "username=$USER&password=$PASS&confirm_password=$PASS" \
  -c "$COOKIES" > /dev/null

echo "[+] Logging in"
curl -s -X POST "$BASE/login" \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -d "username=$USER&password=$PASS" \
  -b "$COOKIES" -c "$COOKIES" > /dev/null

echo "[+] Downloading artifact"
curl -s "$BASE/download" -b "$COOKIES" -o secret-kickoff.mbox

echo "[+] Extracting cipher and signature"
# Extract numbers from last email (after "Here you go:")
CIPHERTEXT=$(grep -A 30 "Here you go:" secret-kickoff.mbox | grep -E "^[0-9.]+ " | tr '\n' ' ' | sed 's/[+-][A-Z]//g' | sed 's/[[:space:]]*$//')

# Extract signature letter (e.g., -G, -H, +D)
SIG_LINE=$(grep -A 30 "Here you go:" secret-kickoff.mbox | grep -E "^[+-][A-Z]$" | head -1)
SIG_LETTER=$(echo "$SIG_LINE" | sed 's/[+-]//')
SHIFT=$(( $(printf "%d" "'$SIG_LETTER") - 64 ))  # A=1, B=2, etc.

echo "[+] Ciphertext: $CIPHERTEXT"
echo "[+] Signature: $SIG_LINE -> Shift: $SHIFT"

# Decode
ANSWER=$(python3 -c "
ciphertext = '''$CIPHERTEXT'''
nums = [float(x) for x in ciphertext.split()]
# Multiply by 26, round, A=1
cipher = ''.join(chr(round(n * 26) + 64) for n in nums)
# Caesar shift by signature value
shift = $SHIFT
plain = ''.join(chr((ord(c) - 65 - shift) % 26 + 65) for c in cipher)
print(plain)
")

echo "[+] Decoded location: $ANSWER"

echo "[+] Submitting answer"
curl -s -X POST "$BASE/submit" \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -d "location=$ANSWER" \
  -b "$COOKIES" -c "$COOKIES" > /dev/null

echo "[+] Retrieving flag"
sleep 1
FLAG=$(curl -s "$BASE/" -b "$COOKIES" | grep -oP 'HQ11\{[^}]+\}')
if [ -n "$FLAG" ]; then
    echo "FLAG: $FLAG"
else
    echo "Flag not found in page. Checking for success message..."
    curl -s "$BASE/" -b "$COOKIES" | grep -i "correct\|flag"
fi