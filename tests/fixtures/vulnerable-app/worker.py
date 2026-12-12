"""INTENTIONALLY VULNERABLE TEST FIXTURE — DO NOT USE IN PRODUCTION."""

import hashlib
import subprocess

DEBUG = True


def lookup_user(cursor, username: str):
    # TSS-DB-001: SQL Injection
    cursor.execute(f"SELECT * FROM users WHERE name = '{username}'")
    # TSS-CRY-001: Weak cryptographic hash
    digest = hashlib.md5(username.encode()).hexdigest()
    # TSS-CMD-001: Command Injection
    subprocess.run(f"echo {username}", shell=True, check=False)
    return digest
