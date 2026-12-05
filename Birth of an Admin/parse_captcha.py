import json
import re

data = open("captcha_raw.txt", encoding="utf-8").read()

fixed = []
inside = False
escaped = False

for ch in data:
    if inside and ord(ch) < 32:
        fixed.append(json.dumps(ch)[1:-1])
        continue

    fixed.append(ch)

    if escaped:
        escaped = False
    elif ch == '\\' and inside:
        escaped = True
    elif ch == '"':
        inside = not inside

obj = json.loads(''.join(fixed))

print("Challenge ID:", obj.get("challengeId"))

svg = obj.get("imageRaw", "")
texts = re.findall(r'<text[^>]*>(.*?)</text>', svg, re.S)

print("CAPTCHA text:", texts)

expr = ''.join(texts)
m = re.search(r'(\d+)\s*mod\s*(\d+)', expr)

if m:
    a, b = map(int, m.groups())
    print("Answer:", a % b)
else:
    print("Could not identify CAPTCHA expression")
