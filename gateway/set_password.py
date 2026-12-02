import os
import re
import getpass
from pathlib import Path
from argon2 import PasswordHasher

env_path = Path(os.environ.get("GPM_GATEWAY_ENV", r"C:\ProgramData\GPM-OAuth-MCP-Gateway\.env"))
if not env_path.exists():
    raise SystemExit(f".env not found: {env_path}")

password = getpass.getpass("Enter a fixed gateway password (minimum 16 characters): ")
confirm = getpass.getpass("Confirm gateway password: ")
if password != confirm:
    raise SystemExit("Passwords do not match.")
if len(password) < 16:
    raise SystemExit("Password must contain at least 16 characters.")
if len(password) > 256:
    raise SystemExit("Password is too long.")
hashed = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=2, hash_len=32, salt_len=16).hash(password)

text = env_path.read_text(encoding="utf-8") if env_path.exists() else ""
lines = text.splitlines()
updated = False
for i, line in enumerate(lines):
    if line.startswith("GATEWAY_PASSWORD_HASH="):
        lines[i] = "GATEWAY_PASSWORD_HASH=" + hashed
        updated = True
        break
if not updated:
    lines.append("GATEWAY_PASSWORD_HASH=" + hashed)
env_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
print("Gateway password hash saved. The plaintext password was not written to disk.")
