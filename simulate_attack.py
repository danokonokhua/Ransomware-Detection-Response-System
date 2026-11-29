"""
Safe Ransomware Behavior Simulator (Section 15 of PRD / Build Guide).
DEFENSIVE EDUCATIONAL USE ONLY.
Operates exclusively on throwaway files within data/sandbox/.
Never touches real user files, never spreads, and deletes nothing.
"""
import os
import pathlib
import time

sandbox = pathlib.Path("data/sandbox")
sandbox.mkdir(parents=True, exist_ok=True)

print(f"[+] Safe Attack Simulator initialized in dedicated sandbox: {sandbox.resolve()}")

# 1) Create 50 normal files
print("[1/2] Creating 50 benign baseline documents...")
for i in range(50):
    (sandbox / f"file_{i}.txt").write_text("normal document content for educational baseline testing.")
print("[+] Created 50 baseline files.")

print("[*] Waiting 2 seconds before executing simulated burst...")
time.sleep(2)

# 2) Simulate an attack: overwrite with random bytes + rename with .locked extension
print("[2/2] Simulating rapid encryption burst and mass extension rename...")
modified_count = 0
for f in list(sandbox.glob("*.txt")):
    f.write_bytes(os.urandom(20000))  # High-entropy random payload (looks encrypted)
    f.rename(f.with_suffix(".locked"))  # Mass extension change
    modified_count += 1
    time.sleep(0.02)

print(f"[+] Attack simulation complete: {modified_count} files encrypted & renamed to .locked")
