#!/usr/bin/env python3
"""Turn a GitHub job log (already masked by GitHub) into a short, redacted evidence block.
Any JWT that survived GitHub's masking is replaced by a hash marker, so the evidence shows
THAT it was visible without storing the credential."""
import hashlib, re, sys

path, name = sys.argv[1], sys.argv[2]
KEEP = ("CAPTURE", "login outcome", "LATER-STEP", "JWT-ECHO", "stop-commands", "Logging in", "Exchanging",
        "Login successful", "##[error]", "##[warning]", "NO CAPTURE", "mock up", "OCTO-FAKE", "ATTACKER-ISSUED", "API-LAB")
JWT = re.compile(r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+")

def red(m):
    return f"<GITHUB-JWT VISIBLE UNMASKED sha256={hashlib.sha256(m.group(0).encode()).hexdigest()[:16]}>"

print(f"\n### {name}\n```")
with open(path, encoding="utf-8", errors="replace") as f:
    for line in f:
        line = line.rstrip("\n")
        line = re.sub(r"^\S+Z ", "", line)  # drop timestamp
        if any(k in line for k in KEEP):
            print(JWT.sub(red, line)[:400])
print("```")
