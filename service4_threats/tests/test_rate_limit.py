def test_rate_limit_is_per_user_and_recovers(sandbox, auth, monkeypatch):
    monkeypatch.setenv("THREAT_RATE_LIMIT", "2")
    monkeypatch.setenv("THREAT_RATE_WINDOW_SECONDS", "10")
    service = sandbox.load("service4_threats")
    limiter = service.app.extensions["threat_rate_limiter"]
    now = [101]
    limiter.clock = lambda: now[0]
    client = service.app.test_client()
    search = "/Hussein-Chamseddine/threats/search?source=Fixture"
    admin = auth(service.app)
    analyst = auth(service.app, 2)

    assert client.get(search, headers=admin).status_code == 200
    assert client.get(search, headers=admin).status_code == 200
    rejected = client.get(search, headers=admin)
    assert rejected.status_code == 429
    assert rejected.json["message"] == "Request rate limit exceeded"
    assert rejected.headers["Retry-After"] == "9"
    assert client.get(search, headers=analyst).status_code == 200
    assert client.get("/Hussein-Chamseddine/threats", headers=admin).status_code == 200

    now[0] = 110
    assert client.get(search, headers=admin).status_code == 200
