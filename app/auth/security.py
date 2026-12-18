"""Password hashing and verification with Argon2id and an HMAC pepper."""

import hashlib
import hmac
import os

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerifyMismatchError

# Minimum Argon2id parameters required by the guide.
_HASHER = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=4)

# Load the small list of common passwords once at import time.
_COMMON_PASSWORDS_PATH = os.path.join(os.path.dirname(__file__), "..", "common_passwords.txt")


def _load_common_passwords() -> set[str]:
    """Read the common password list into a lowercase set."""
    try:
        with open(_COMMON_PASSWORDS_PATH, "r", encoding="utf-8") as fh:
            return {line.strip().lower() for line in fh if line.strip()}
    except FileNotFoundError:
        return set()


_COMMON_PASSWORDS = _load_common_passwords()


def _peppered(password: str, pepper: str) -> str:
    """Return HMAC-SHA256(pepper, password) as a hex digest."""
    return hmac.new(pepper.encode("utf-8"), password.encode("utf-8"), hashlib.sha256).hexdigest()


def hash_password(password: str, pepper: str) -> str:
    """Hash a password with HMAC pepper + Argon2id."""
    return _HASHER.hash(_peppered(password, pepper))


def verify_password(password: str, stored_hash: str, pepper: str) -> bool:
    """Return True if the password matches the stored hash."""
    try:
        return _HASHER.verify(stored_hash, _peppered(password, pepper))
    except (VerifyMismatchError, InvalidHashError):
        return False


def needs_rehash(stored_hash: str) -> bool:
    """Return True if the stored hash uses weaker parameters than current ones."""
    try:
        return _HASHER.check_needs_rehash(stored_hash)
    except InvalidHashError:
        return True


def password_fingerprint(stored_hash: str) -> str:
    """Return a non-sensitive SHA-256 fingerprint for session invalidation on password change."""
    return hashlib.sha256(stored_hash.encode("utf-8")).hexdigest()


# Precomputed once at import time so unknown-user timing matches verify_password()
# without generating a fresh Argon2id hash on every request.
_DUMMY_HASH = _HASHER.hash("dummy-not-a-real-password")


def dummy_verify(pepper: str) -> None:
    """Verify against a precomputed Argon2id hash to equalise unknown-user response time."""
    try:
        _HASHER.verify(_DUMMY_HASH, _peppered("dummy-password", pepper))
    except (VerifyMismatchError, InvalidHashError):
        pass


def validate_password(password: str, username: str) -> str | None:
    """Return an error message, or None if the password is acceptable."""
    if len(password) < 12:
        return "Password must be at least 12 characters."
    if len(password) > 128:
        return "Password must be at most 128 characters."
    if password.lower() == username.lower():
        return "Password must not equal the username."
    if password.lower() in _COMMON_PASSWORDS:
        return "That password is too common."
    return None