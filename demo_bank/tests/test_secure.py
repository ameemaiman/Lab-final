"""In secure mode, the same payloads fail and leak nothing."""

BYPASS = {"username": "' OR '1'='1' --", "password": "x"}
UNION = "' UNION SELECT id, name, value FROM secrets -- "


def test_bypass_fails(secure_app):
    c = secure_app.test_client()
    r = c.post("/api/login", data=BYPASS)
    assert r.status_code == 401
    assert "DV{" not in r.get_data(as_text=True)


def test_union_fails_and_leaks_nothing(secure_app):
    c = secure_app.test_client()
    r = c.get("/api/search", query_string={"q": UNION})
    assert r.status_code == 200
    body = r.get_json()
    descriptions = [row["description"] for row in body["rows"]]
    assert "DV{demo_secret_value}" not in descriptions


def test_malformed_quote_is_generic_error(secure_app):
    c = secure_app.test_client()
    r = c.get("/api/search", query_string={"q": "'"})
    assert r.status_code == 200
    body = r.get_json()
    assert body["rows"] == []