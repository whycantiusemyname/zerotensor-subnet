"""Integration tests for the FastAPI ZeroTensor Enterprise Alpha-Burn Gateway."""

from __future__ import annotations

from fastapi.testclient import TestClient

from zerotensor.gateway.api import create_app


def test_gateway_prove_verify_and_alpha_burn() -> None:
    client = TestClient(create_app())

    r_status = client.get("/v1/status")
    assert r_status.status_code == 200
    status = TestClient(create_app(miner_urls=["http://user:example@localhost:8091/path?q=demo"])).get("/v1/status")
    assert status.json()["miner_endpoints"] == ["http://localhost:8091"]
    assert len(r_status.json()["models"]) == 3

    # Prove a confidential credit-risk inference (32 features: 24 German Credit + 8 zero-pad)
    private_features = [5, -3, 12, 0, 7, -2, 4, 1, -6, 9, 2, -1, 3, 8, -4, 6, 1, -2, 5, 0, 3, -1, 2, 4, 0, 0, 0, 0, 0, 0, 0, 0]
    r_prove = client.post(
        "/v1/prove",
        json={
            "client_id": "demo-enterprise",
            "model_id": "credit-risk-v1",
            "private_input": private_features,
        },
    )
    assert r_prove.status_code == 200
    body = r_prove.json()
    assert body["verified"] is True
    assert body["alpha_burned"] > 0.0
    assert "private_input" not in body["proof"]

    # Independent third-party verification WITHOUT private_input!
    r_ver = client.post("/v1/verify", json={"proof": body["proof"]})
    assert r_ver.status_code == 200
    assert r_ver.json()["valid"] is True

    assert not client.post("/v1/verify", json={
        "proof": body["proof"], "expected_netuid": 699
    }).json()["valid"]

    # Tampered proof rejected at /v1/verify
    tampered = dict(body["proof"])
    tampered["y"] = [v + 1 for v in body["proof"]["y"]]
    r_bad = client.post("/v1/verify", json={"proof": tampered})
    assert r_bad.status_code == 200
    assert r_bad.json()["valid"] is False

    # Confirm Alpha-burn counter incremented
    r_status2 = client.get("/v1/status")
    assert r_status2.json()["economics"]["total_alpha_burned"] > 0.0
    assert r_status2.json()["economics"]["total_jobs_proved"] == 1
