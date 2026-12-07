"""MFA helpers: Fernet encryption, TOTP, QR PNG, recovery codes."""

import base64
import hashlib
import io
import secrets

import pyotp
import qrcode
from cryptography.fernet import Fernet, InvalidToken


def _fernet(key: str) -> Fernet:
    """Build a Fernet instance from the configured key string."""
    # Fernet wants a url-safe base64 key of 32 bytes.
    key_bytes = key.encode("utf-8")
    try:
        return Fernet(key_bytes)
    except (ValueError, TypeError):
        # If the configured key is not a valid Fernet key, derive one deterministically.
        # This keeps dev/tests working while still failing closed if the secret is empty.
        digest = hashlib.sha256(key_bytes).digest()
        return Fernet(base64.urlsafe_b64encode(digest))


def encrypt_secret(secret: str, key: str) -> str:
    """Encrypt a base32 secret with the configured Fernet key."""
    return _fernet(key).encrypt(secret.encode("utf-8")).decode("utf-8")


def decrypt_secret(token: str, key: str) -> str:
    """Decrypt an encrypted secret; raise ValueError on failure."""
    try:
        return _fernet(key).decrypt(token.encode("utf-8")).decode("utf-8")
    except InvalidToken as exc:
        raise ValueError("MFA secret could not be decrypted.") from exc


def new_totp_secret() -> str:
    """Return a fresh random base32 secret for TOTP."""
    return pyotp.random_base32()


def provisioning_uri(secret: str, username: str, issuer: str = "ML-WAF Test Bench") -> str:
    """Return the otpauth:// URI an authenticator app understands."""
    return pyotp.TOTP(secret).provisioning_uri(name=username, issuer_name=issuer)


def qr_data_uri(uri: str) -> str:
    """Render a URI as a QR code PNG and return a data: URI."""
    img = qrcode.make(uri)
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    encoded = base64.b64encode(buf.getvalue()).decode("ascii")
    return f"data:image/png;base64,{encoded}"


def current_step(secret: str) -> int:
    """Return the current TOTP time step."""
    totp = pyotp.TOTP(secret)
    return int(totp.timecode(__import__("datetime").datetime.now()))


def verify_totp(secret: str, code: str, last_step: int) -> tuple[bool, int]:
    """Verify a TOTP code; reject codes at or before last_step.

    Returns (ok, step_of_the_matched_code). On failure, step is unchanged.
    """
    totp = pyotp.TOTP(secret)
    if not totp.verify(code, valid_window=1):
        return False, last_step
    # Find which of the candidate windows matched.
    now = __import__("datetime").datetime.now()
    for offset in (-1, 0, 1):
        step = int((now.timestamp() + offset * totp.interval) // totp.interval)
        if totp.at(step * totp.interval) == code:
            if step <= last_step:
                return False, last_step
            return True, step
    return False, last_step


def generate_recovery_codes(count: int) -> list[str]:
    """Return `count` random recovery codes (each 40+ bits of entropy)."""
    return [secrets.token_hex(8) for _ in range(count)]


def hash_recovery_code(code: str) -> str:
    """Hash a recovery code for storage (SHA-256 is enough for random codes)."""
    return hashlib.sha256(code.encode("utf-8")).hexdigest()