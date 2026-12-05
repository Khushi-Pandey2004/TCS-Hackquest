import re
import json
import base64
import hashlib
import hmac
import sys

FILE = "cache_export_Bfcd6680Bb.txt"

def b64decode(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))

def xor_data(data, key):
    return bytes(b ^ key[i % len(key)] for i, b in enumerate(data))

# Read cache dump
with open(FILE, "r") as f:
    content = f.read()

records = re.findall(
    r'KEY:\s+"([^"]+)"\s*\nVALUE:\s+"([^"]*)"',
    content
)

print("[+] Records loaded:", len(records))

# Known plaintext: standard JWT header
known_header = b"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"

# Recover repeating XOR key from first session
sessions = {
    k: v for k, v in records
    if k.startswith("session:")
}

first_value = next(iter(sessions.values()))
ciphertext = base64.b64decode(
    first_value.replace("seal:v1:", "") + "==="
)

key = [None] * 22

for i in range(len(known_header)):
    pos = i % 22
    recovered = ciphertext[i] ^ known_header[i]

    if key[pos] is not None and key[pos] != recovered:
        raise ValueError("XOR key consistency check failed")

    key[pos] = recovered

key = bytes(key)

print("[+] Recovered XOR key:", key.hex())

# Decrypt all sealed records
decrypted = {}

for name, value in records:
    if value.startswith("seal:v1:"):
        raw = base64.b64decode(
            value[len("seal:v1:"):] + "==="
        )
        plaintext = xor_data(raw, key)
        decrypted[name] = plaintext

# Extract JWT signing key from encrypted JWK
jwk = json.loads(decrypted["keyring:jwt-hs256"])
jwt_key = b64decode(jwk["k"])

print("[+] JWT signing key recovered")
print("[+] Verifying session signatures...")

valid = []
invalid = []

for name, plaintext in decrypted.items():
    if not name.startswith("session:"):
        continue

    try:
        token = plaintext.decode().strip()
        header, payload, signature = token.split(".")

        header_data = json.loads(b64decode(header))
        claims = json.loads(b64decode(payload))

        if header_data.get("alg") != "HS256":
            raise ValueError("Unexpected JWT algorithm")

        expected = hmac.new(
            jwt_key,
            (header + "." + payload).encode(),
            hashlib.sha256
        ).digest()

        actual = b64decode(signature)

        if hmac.compare_digest(expected, actual):
            valid.append((name, claims))
        else:
            invalid.append((name, claims))

    except Exception as e:
        invalid.append((name, {"error": str(e)}))

print("\n[+] VALID SESSIONS:", len(valid))
print("[+] INVALID / FORGED SESSIONS:", len(invalid))

print("\n[+] Genuine vault sessions:")

for name, claims in valid:
    if claims.get("sub") == "svc-vault":
        print("Session:", name)
        print("Claims:", json.dumps(claims, indent=2))
        print("FLAG:", claims.get("secret"))

print("\n[+] Forged vault sessions:")

for name, claims in invalid:
    if claims.get("sub") == "svc-vault":
        print(name, claims)

print("\n[+] Analysis complete.")
