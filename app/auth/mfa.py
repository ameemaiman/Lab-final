"""MFA helpers: Fernet encryption, TOTP, QR PNG, recovery codes."""

import base64
import hashlib
import hmac
import io
import secrets
from datetime import datetime, timezone

import pyotp
import qrcode
from cryptography.fernet import Fernet, InvalidToken


def _fernet(key: str) -> Fernet:
    """Build a Fernet instance from a valid Fernet key string."""
    if not key or not key.strip():
        raise ValueError("MFA_ENC_KEY is not configured.")
    # Fernet requires a valid 32-byte URL-safe base64 key.
    try:
        return Fernet(key.strip().encode("utf-8"))
    except (ValueError, TypeError) as exc:
        raise ValueError(
            "MFA_ENC_KEY must be a valid Fernet key. Generate one with: "
            'python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"'
        ) from exc


def encrypt_secret(secret: str, key: str) -> str:
    """Encrypt a base32 secret with the configured Fernet key."""
    return _fernet(key).encrypt(secret.encode("utf-8")).decode("utf-8")


def decrypt_secret(token: str, key: str) -> str:
    """Decrypt an encrypted secret; raise ValueError on invalid key or ciphertext."""
    fernet = _fernet(key)
    try:
        return fernet.decrypt(token.encode("utf-8")).decode("utf-8")
    except (InvalidToken, AttributeError, TypeError) as exc:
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
    """Return the current UTC TOTP time step."""
    totp = pyotp.TOTP(secret)
    return int(totp.timecode(datetime.now(timezone.utc)))


def verify_totp(secret: str, code: str, last_step: int) -> tuple[bool, int]:
    """Verify a TOTP code; reject codes at or before last_step.

    Returns (ok, step_of_the_matched_code). On failure, step is unchanged.
    """
    if not code or not code.isdigit() or len(code) != 6:
        return False, last_step
    totp = pyotp.TOTP(secret)
    now = datetime.now(timezone.utc)
    if not totp.verify(code, for_time=now, valid_window=1):
        return False, last_step
    # Find which of the candidate windows matched using the same UTC timestamp.
    base_step = int(totp.timecode(now))
    for offset in (-1, 0, 1):
        step = base_step + offset
        if hmac.compare_digest(totp.generate_otp(step), code):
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