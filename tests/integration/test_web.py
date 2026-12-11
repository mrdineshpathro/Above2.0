from __future__ import annotations

from fastapi.testclient import TestClient

from above.dashboard.web import create_app


def test_web_pages_render():
    app = create_app(demo=True)
    client = TestClient(app)
    for path in ["/", "/devices", "/findings", "/protocols", "/vlans", "/topology", "/sessions", "/ai", "/reports", "/notifications", "/rules", "/plugins", "/settings", "/health", "/docs", "/monitoring"]:
        r = client.get(path)
        assert r.status_code == 200, path


def test_web_api_summary():
    app = create_app(demo=True)
    client = TestClient(app)
    r = client.get("/api/summary")
    assert r.status_code == 200
    data = r.json()
    assert "packets" in data
    assert data["devices"] > 0


def test_web_api_health():
    app = create_app(demo=True)
    client = TestClient(app)
    r = client.get("/api/health")
    assert r.status_code == 200
    assert "checks" in r.json()
