"""Live ML-WAF gateway: request field inspection, forwarding, and safe event logging."""

import json
import logging
import re
import time
import uuid

import requests
from sqlalchemy.exc import SQLAlchemyError

from ..extensions import db
from ..models import LiveEvent, RegisteredModel
from ..registry.service import get_loaded_adapter
from .service import FirewallConfigSnapshot, get_firewall_snapshot

logger = logging.getLogger("mlwaf.gateway")

# Hard-coded bank URL (security requirement).
BANK_URL = "http://127.0.0.1:5001"
ALLOWED_ENDPOINTS = {"login", "search"}

# Fields excluded from SQL injection classification and redacted from logs.
SENSITIVE_FIELD_NAMES = frozenset(
    {
        "password",
        "passwd",
        "pwd",
        "pass",
        "confirm",
        "token",
        "access_token",
        "refresh_token",
        "csrf_token",
        "secret",
        "api_key",
        "authorization",
        "cookie",
        "session",
    }
)

# Defensive request-size bounds (avoid tokenizer/model DoS and oversized previews).
MAX_FIELDS = 20
MAX_FIELD_LENGTH = 4096
MAX_TOTAL_INPUT_BYTES = 16384
MAX_PREVIEW_LENGTH = 160
_CTRL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]+")


class GatewayInputError(ValueError):
    """Raised when incoming gateway input is malformed or exceeds size limits."""

    def __init__(self, message: str, status_code: int = 400) -> None:
        super().__init__(message)
        self.status_code = status_code


def _is_sensitive_field(name: str) -> bool:
    return name.strip().lower() in SENSITIVE_FIELD_NAMES


def _sanitize_preview(text: str, limit: int = MAX_PREVIEW_LENGTH) -> str:
    """Strip control characters and truncate text safely for previews/logs."""
    cleaned = _CTRL_CHARS_RE.sub(" ", text).strip()
    if len(cleaned) > limit:
        return cleaned[: limit - 3] + "..."
    return cleaned


def partition_fields(params: dict) -> tuple[list[tuple[str, str]], list[str]]:
    """Validate input bounds and split fields into (inspectable, excluded_sensitive)."""
    if not isinstance(params, dict):
        raise GatewayInputError("Request parameters must be a key-value mapping.", 400)
    if len(params) > MAX_FIELDS:
        raise GatewayInputError(f"Too many input fields (max {MAX_FIELDS}).", 413)

    inspectable: list[tuple[str, str]] = []
    excluded: list[str] = []
    total_bytes = 0

    for raw_key, raw_val in params.items():
        if not isinstance(raw_key, str) or not raw_key.strip():
            raise GatewayInputError("Invalid parameter name.", 400)
        key = raw_key.strip()
        if raw_val is None:
            continue
        if isinstance(raw_val, (dict, list)):
            raise GatewayInputError(f"Nested values are not supported for field '{key}'.", 400)
        val = str(raw_val)
        encoded_len = len(val.encode("utf-8"))
        if len(val) > MAX_FIELD_LENGTH:
            raise GatewayInputError(
                f"Field '{key}' exceeds maximum length of {MAX_FIELD_LENGTH} characters.",
                413,
            )
        total_bytes += encoded_len
        if total_bytes > MAX_TOTAL_INPUT_BYTES:
            raise GatewayInputError(
                f"Total request input exceeds maximum size of {MAX_TOTAL_INPUT_BYTES} bytes.",
                413,
            )
        if _is_sensitive_field(key):
            excluded.append(key)
        elif val:
            inspectable.append((key, val))

    return inspectable, excluded


def _build_safe_preview(
    endpoint: str,
    params: dict,
    request_id: str,
    worst_field: str | None = None,
    worst_text: str | None = None,
) -> str:
    """Build a sanitized, secret-free preview fitting inside LiveEvent.input_preview."""
    if worst_field and worst_text and not _is_sensitive_field(worst_field):
        body = f"{worst_field}={_sanitize_preview(worst_text)}"
    elif endpoint == "login" and "username" in params and params["username"] is not None:
        body = f"username={_sanitize_preview(str(params['username']))}"
    else:
        parts = []
        for k, v in params.items():
            if _is_sensitive_field(str(k)):
                parts.append(f"{k}=[REDACTED]")
            elif v is not None:
                parts.append(f"{k}={_sanitize_preview(str(v), limit=60)}")
        body = "; ".join(parts)
    preview = f"[{request_id}] {body}".strip()
    return preview[:255]


def _safe_error_message(exc: Exception) -> str:
    """Return a non-leaking user-facing message (no filesystem paths or stack traces)."""
    text = str(exc).lower()
    if "no active model" in text or "not found" in text or "disabled" in text:
        return "Firewall inspection unavailable: no active valid model is selected."
    if "changed on disk" in text or "missing on disk" in text or "invalid" in text:
        return "Firewall inspection unavailable: active model failed integrity validation."
    return "Firewall inspection failed."


def inspect_fields(
    params: dict,
    *,
    snapshot: FirewallConfigSnapshot | None = None,
) -> dict:
    """Score all non-sensitive SQL-relevant fields using one consistent config snapshot."""
    snap = snapshot if snapshot is not None else get_firewall_snapshot()
    if snap.config_error:
        raise ValueError(snap.config_error)
    if not snap.model_id:
        raise ValueError("No active model selected.")

    inspectable, excluded = partition_fields(params)
    model = db.session.get(RegisteredModel, snap.model_id)
    if model is None or model.status != "active":
        raise ValueError("No active model selected.")
    adapter = get_loaded_adapter(snap.model_id)

    if not inspectable:
        return {
            "max_score": 0.0,
            "worst_field": None,
            "worst_preview": "",
            "fields": [],
            "excluded_fields": excluded,
            "model_id": model.id,
            "model_name": model.name,
            "model_version": model.version,
            "threshold": snap.threshold,
        }

    names = [k for k, _ in inspectable]
    texts = [v for _, v in inspectable]
    preds = adapter.predict_batch(texts, snap.threshold)
    if len(preds) != len(texts):
        raise RuntimeError("Model returned mismatched prediction count.")

    field_results: list[dict] = []
    max_score = -1.0
    worst_field: str | None = None
    worst_text = ""
    for name, text, pred in zip(names, texts, preds):
        score = float(pred.score)
        sanitized = _sanitize_preview(text)
        field_results.append(
            {
                "field": name,
                "score": score,
                "label": int(pred.label),
                "blocked": score >= snap.threshold,
                "preview": sanitized,
            }
        )
        if score > max_score:
            max_score = score
            worst_field = name
            worst_text = text

    return {
        "max_score": max_score,
        "worst_field": worst_field,
        "worst_preview": _sanitize_preview(worst_text),
        "fields": field_results,
        "excluded_fields": excluded,
        "model_id": model.id,
        "model_name": model.name,
        "model_version": model.version,
        "threshold": snap.threshold,
    }


def inspect(params: dict) -> tuple[float, str]:
    """Backwards-compatible helper returning (max_score, worst_preview)."""
    report = inspect_fields(params)
    return report["max_score"], report["worst_preview"]


def forward(endpoint: str, params: dict) -> tuple[bool, dict | None, int | None]:
    """Forward a request to the hard-coded Demo Bank endpoint (no redirects)."""
    if endpoint not in ALLOWED_ENDPOINTS:
        raise ValueError(f"Endpoint {endpoint} not allowed.")

    url = f"{BANK_URL}/api/{endpoint}"
    try:
        if endpoint == "login":
            r = requests.post(url, data=params, timeout=3, allow_redirects=False)
        else:
            r = requests.get(url, params=params, timeout=3, allow_redirects=False)
        body: dict = {}
        if r.content:
            try:
                body = r.json()
            except ValueError:
                body = {}
        return True, body, r.status_code
    except requests.RequestException:
        return False, None, None


def handle_request(endpoint: str, params: dict, user_id: int | None) -> dict:
    """Inspect with a consistent config snapshot, decide allow/block/error, forward, and log."""
    request_id = uuid.uuid4().hex[:16]
    start = time.time()

    if endpoint not in ALLOWED_ENDPOINTS:
        return {
            "request_id": request_id,
            "verdict": "error",
            "status_code": 400,
            "message": "Endpoint not allowed.",
            "score": None,
            "forwarded": False,
            "fields": [],
            "excluded_fields": [],
        }

    # Validate input size/shape first (applies even when firewall is OFF).
    try:
        _, excluded = partition_fields(params)
    except GatewayInputError as exc:
        latency = int((time.time() - start) * 1000)
        _log_event(
            request_id=request_id,
            user_id=user_id,
            model_id=None,
            model_name=None,
            model_version=None,
            threshold=None,
            endpoint=endpoint,
            params={},
            preview=f"[{request_id}] rejected_input",
            verdict="error",
            forwarded=False,
            bank_status=None,
            latency=latency,
            score=None,
            fields=[],
            excluded_fields=[],
            error=str(exc),
        )
        return {
            "request_id": request_id,
            "verdict": "error",
            "status_code": exc.status_code,
            "message": str(exc),
            "score": None,
            "forwarded": False,
            "fields": [],
            "excluded_fields": [],
        }

    snapshot = get_firewall_snapshot()

    # 1. Explicit unprotected mode when firewall is turned OFF by an Admin.
    if not snapshot.firewall_on:
        success, body, status = forward(endpoint, params)
        latency = int((time.time() - start) * 1000)
        preview = _build_safe_preview(endpoint, params, request_id)
        _log_event(
            request_id=request_id,
            user_id=user_id,
            model_id=snapshot.model_id,
            model_name=None,
            model_version=None,
            threshold=snapshot.threshold,
            endpoint=endpoint,
            params=params,
            preview=preview,
            verdict="unprotected",
            forwarded=success,
            bank_status=status,
            latency=latency,
            score=None,
            fields=[],
            excluded_fields=excluded,
        )
        return {
            "request_id": request_id,
            "verdict": "unprotected",
            "status_code": 200,
            "firewall_enabled": False,
            "forwarded": success,
            "bank_unreachable": not success,
            "success": success,
            "bank_body": body,
            "score": None,
            "threshold": snapshot.threshold,
            "model": None,
            "fields": [],
            "excluded_fields": excluded,
            "status": status,
        }

    # 2. Inspect against the captured snapshot (fail closed on any error!).
    try:
        report = inspect_fields(params, snapshot=snapshot)
    except Exception as exc:
        latency = int((time.time() - start) * 1000)
        safe_msg = _safe_error_message(exc)
        logger.warning(
            "gateway_inspection_error %s",
            json.dumps(
                {
                    "request_id": request_id,
                    "user_id": user_id,
                    "endpoint": endpoint,
                    "model_id": snapshot.model_id,
                    "error_type": type(exc).__name__,
                    "error": str(exc),
                },
                sort_keys=True,
            ),
        )
        preview = _build_safe_preview(endpoint, params, request_id)
        _log_event(
            request_id=request_id,
            user_id=user_id,
            model_id=snapshot.model_id,
            model_name=None,
            model_version=None,
            threshold=snapshot.threshold,
            endpoint=endpoint,
            params=params,
            preview=preview,
            verdict="error",
            forwarded=False,
            bank_status=None,
            latency=latency,
            score=None,
            fields=[],
            excluded_fields=excluded,
            error=safe_msg,
        )
        return {
            "request_id": request_id,
            "verdict": "error",
            "status_code": 503,
            "firewall_enabled": True,
            "forwarded": False,
            "message": safe_msg,
            "score": None,
            "threshold": snapshot.threshold,
            "model": None,
            "fields": [],
            "excluded_fields": excluded,
        }

    max_score = report["max_score"]
    threshold = report["threshold"]
    preview = _build_safe_preview(
        endpoint,
        params,
        request_id,
        worst_field=report["worst_field"],
        worst_text=report["worst_preview"],
    )
    model_meta = {
        "id": report["model_id"],
        "name": report["model_name"],
        "version": report["model_version"],
    }

    # 3. Block if malicious (score >= threshold).
    if max_score >= threshold:
        latency = int((time.time() - start) * 1000)
        _log_event(
            request_id=request_id,
            user_id=user_id,
            model_id=report["model_id"],
            model_name=report["model_name"],
            model_version=report["model_version"],
            threshold=threshold,
            endpoint=endpoint,
            params=params,
            preview=preview,
            verdict="blocked",
            forwarded=False,
            bank_status=None,
            latency=latency,
            score=max_score,
            fields=report["fields"],
            excluded_fields=report["excluded_fields"],
        )
        return {
            "request_id": request_id,
            "verdict": "blocked",
            "status_code": 403,
            "firewall_enabled": True,
            "forwarded": False,
            "score": max_score,
            "threshold": threshold,
            "model": model_meta,
            "preview": report["worst_preview"],
            "fields": report["fields"],
            "excluded_fields": report["excluded_fields"],
        }

    # 4. Forward benign request.
    success, body, status = forward(endpoint, params)
    latency = int((time.time() - start) * 1000)
    _log_event(
        request_id=request_id,
        user_id=user_id,
        model_id=report["model_id"],
        model_name=report["model_name"],
        model_version=report["model_version"],
        threshold=threshold,
        endpoint=endpoint,
        params=params,
        preview=preview,
        verdict="allowed",
        forwarded=success,
        bank_status=status,
        latency=latency,
        score=max_score,
        fields=report["fields"],
        excluded_fields=report["excluded_fields"],
    )
    return {
        "request_id": request_id,
        "verdict": "allowed",
        "status_code": 200,
        "firewall_enabled": True,
        "forwarded": success,
        "bank_unreachable": not success,
        "success": success,
        "bank_body": body,
        "score": max_score,
        "threshold": threshold,
        "model": model_meta,
        "fields": report["fields"],
        "excluded_fields": report["excluded_fields"],
        "status": status,
    }


def _log_event(
    *,
    request_id: str,
    user_id: int | None,
    model_id: int | None,
    model_name: str | None,
    model_version: str | None,
    threshold: float | None,
    endpoint: str,
    params: dict,
    preview: str | None,
    verdict: str,
    forwarded: bool,
    bank_status: int | None,
    latency: int,
    score: float | None = None,
    fields: list[dict] | None = None,
    excluded_fields: list[str] | None = None,
    error: str | None = None,
) -> None:
    """Emit structured non-sensitive log and persist LiveEvent without altering decision."""
    safe_preview = (preview or "")[:255]
    logger.info(
        "gateway_event %s",
        json.dumps(
            {
                "request_id": request_id,
                "user_id": user_id,
                "endpoint": endpoint,
                "model_id": model_id,
                "model_name": model_name,
                "model_version": model_version,
                "threshold": threshold,
                "score": score,
                "verdict": verdict,
                "forwarded": forwarded,
                "bank_status": bank_status,
                "latency_ms": latency,
                "fields": [
                    {"field": f["field"], "score": f["score"], "blocked": f["blocked"]}
                    for f in (fields or [])
                ],
                "excluded_fields": excluded_fields or [],
                "error": error,
            },
            sort_keys=True,
        ),
    )
    if user_id is None:
        return
    try:
        valid_model_id = model_id if (model_id and db.session.get(RegisteredModel, model_id)) else None
        db.session.add(
            LiveEvent(
                user_id=user_id,
                model_id=valid_model_id,
                endpoint=endpoint,
                input_preview=safe_preview,
                score=score,
                verdict=verdict,
                forwarded=forwarded,
                bank_status=bank_status,
                latency_ms=latency,
            )
        )
        db.session.commit()
    except SQLAlchemyError:
        db.session.rollback()
        logger.exception("Failed to persist live firewall event request_id=%s", request_id)