"""Interacts with the demo bank and runs the model inspection."""
import time
from flask import current_app
import requests
from ..extensions import db
from ..models import LiveEvent
from ..registry.service import get_loaded_adapter
from .service import get_setting

# Hard-coded bank URL (security requirement).
BANK_URL = "http://127.0.0.1:5001"
ALLOWED_ENDPOINTS = {"login", "search"}


def inspect(params: dict) -> tuple[float, str]:
    """Score every parameter value with the active model. Return (max_score, worst_preview)."""
    model_id_str = get_setting("live_model_id")
    if not model_id_str:
        raise ValueError("No active model selected.")
        
    model_id = int(model_id_str)
    threshold = float(get_setting("live_threshold", "0.5"))
    adapter = get_loaded_adapter(model_id)
    
    texts = [str(v) for v in params.values() if v]
    if not texts:
        return 0.0, ""
        
    preds = adapter.predict_batch(texts, threshold)
    
    max_score = 0.0
    worst_text = ""
    for text, pred in zip(texts, preds):
        if pred.score > max_score:
            max_score = pred.score
            worst_text = text
            
    return max_score, worst_text[:200]


def forward(endpoint: str, params: dict) -> tuple[bool, dict | None, int | None]:
    """Forward a request to the bank. Returns (success, json_body, status_code)."""
    if endpoint not in ALLOWED_ENDPOINTS:
        raise ValueError(f"Endpoint {endpoint} not allowed.")
        
    url = f"{BANK_URL}/api/{endpoint}"
    try:
        if endpoint == "login":
            r = requests.post(url, data=params, timeout=3)
        else:
            r = requests.get(url, params=params, timeout=3)
        return True, r.json() if r.content else {}, r.status_code
    except requests.RequestException:
        return False, None, None


def handle_request(endpoint: str, params: dict, user_id: int) -> dict:
    """Inspect, block/forward, and log."""
    start = time.time()
    firewall_on = get_setting("live_firewall_on", "true") == "true"
    model_id_str = get_setting("live_model_id")
    model_id = int(model_id_str) if model_id_str else None
    
    # 1. If firewall is off, forward directly.
    if not firewall_on:
        success, body, status = forward(endpoint, params)
        latency = int((time.time() - start) * 1000)
        _log_event(user_id, model_id, endpoint, params, None, "unprotected", success, status, latency)
        return {"verdict": "unprotected", "success": success, "bank_body": body, "score": None, "status": status}

    # 2. Inspect
    try:
        max_score, preview = inspect(params)
    except Exception as e:
        return {"verdict": "error", "message": str(e)}
        
    threshold = float(get_setting("live_threshold", "0.5"))
    
    # 3. Block if malicious
    if max_score >= threshold:
        latency = int((time.time() - start) * 1000)
        _log_event(user_id, model_id, endpoint, params, preview, "blocked", False, None, latency, max_score)
        return {"verdict": "blocked", "score": max_score, "preview": preview}

    # 4. Forward if benign
    success, body, status = forward(endpoint, params)
    latency = int((time.time() - start) * 1000)
    _log_event(user_id, model_id, endpoint, params, preview, "allowed", success, status, latency, max_score)
    return {"verdict": "allowed", "success": success, "bank_body": body, "score": max_score, "status": status}


def _log_event(user_id, model_id, endpoint, params, preview, verdict, forwarded, bank_status, latency, score=None):
    # Don't log the password!
    safe_preview = preview
    if endpoint == "login" and "username" in params:
        safe_preview = f"username={params['username']}"
        
    db.session.add(LiveEvent(
        user_id=user_id,
        model_id=model_id,
        endpoint=endpoint,
        input_preview=safe_preview,
        score=score,
        verdict=verdict,
        forwarded=forwarded,
        bank_status=bank_status,
        latency_ms=latency
    ))
    db.session.commit()