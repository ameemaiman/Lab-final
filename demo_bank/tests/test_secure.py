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


def test_boolean_blind_fails_in_secure_mode(secure_app):
    c = secure_app.test_client()
    t = c.get("/api/search", query_string={"q": "x' OR '1'='1' -- "}).get_json()["rows"]
    f = c.get("/api/search", query_string={"q": "x' OR '1'='2' -- "}).get_json()["rows"]
    assert t == []
    assert f == []


def test_html_attacks_fail_in_secure_mode(secure_app):
    c = secure_app.test_client()
    r = c.post("/login", data=BYPASS, follow_redirects=True)
    assert r.status_code == 401
    assert b"Invalid credentials." in r.data
    assert b"Alice Anderson" not in r.data

    r = c.get("/search", query_string={"q": UNION})
    assert b"DV{demo_secret_value}" not in r.data

    r = c.get("/search", query_string={"q": "'"})
    assert b"Database error" not in r.data