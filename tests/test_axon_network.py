"""Real TCP/HTTP integration tests for ZeroTensor Miner HTTP Axon, Dendrite client, CLI, and Gateway routing."""

from __future__ import annotations

import json
import socket
import threading
import time
from dataclasses import replace

import httpx
import uvicorn
from fastapi.testclient import TestClient

from zerotensor.cli import main as cli_main
from zerotensor.config import PROTOCOL_VERSION, IncentiveConfig
from zerotensor.gateway.api import create_app as create_gateway_app
from zerotensor.incentive.scoring import MinerSubmission, SubnetLedgerState, score_epoch
from zerotensor.ml.models import get_model
from zerotensor.protocol.commitment import BatchCommitment, compute_batch_root, decode_commitment, encode_commitment
from zerotensor.protocol.drand import derive_local_beacon, generate_epoch_tasks
from zerotensor.subnet.axon_server import DendriteHTTPClient, create_miner_app
from zerotensor.subnet.miner import MinerEpochArtifacts, ZeroTensorMiner


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class _LiveUvicornServer:
    """Context manager running a real Uvicorn TCP HTTP server on a random free localhost port."""

    def __init__(self, app: object) -> None:
        self.port = _free_port()
        self.url = f"http://127.0.0.1:{self.port}"
        self._config = uvicorn.Config(
            app, host="127.0.0.1", port=self.port, log_level="error", access_log=False
        )
        self._server = uvicorn.Server(self._config)
        self._server.install_signal_handlers = lambda: None  # type: ignore[method-assign]
        self._thread = threading.Thread(target=self._server.run, daemon=True)

    def __enter__(self) -> _LiveUvicornServer:
        self._thread.start()
        deadline = time.time() + 10.0
        while time.time() < deadline:
            try:
                r = httpx.get(f"{self.url}/health", timeout=0.5)
                if r.status_code == 200:
                    return self
            except Exception:
                pass
            time.sleep(0.05)
        raise RuntimeError(f"Uvicorn server failed to start on {self.url}")

    def __exit__(self, *_exc: object) -> None:
        self._server.should_exit = True
        self._thread.join(timeout=5.0)


def test_real_http_axon_dendrite_honest_vs_copier_and_gateway_routing(capsys) -> None:
    netuid = 699
    honest_hk = "5HonestOptimizedMinerAxonTest0001"
    copier_hk = "5AdversaryProofCopierAxonTest002"

    honest_miner = ZeroTensorMiner(netuid=netuid, hotkey_ss58=honest_hk, mode="optimized", max_workers=2)
    copier_miner = ZeroTensorMiner(netuid=netuid, hotkey_ss58=copier_hk, mode="baseline", max_workers=1)

    honest_store: dict[int, MinerEpochArtifacts] = {}
    copier_store: dict[int, MinerEpochArtifacts] = {}

    honest_app = create_miner_app(honest_miner, honest_store)
    copier_app = create_miner_app(copier_miner, copier_store)

    with _LiveUvicornServer(honest_app) as srv_honest, _LiveUvicornServer(copier_app) as srv_copier:
        dendrite = DendriteHTTPClient(timeout_s=15.0)

        # 1. Verify /health over real TCP/HTTP
        h1 = dendrite.health(srv_honest.url)
        h2 = dendrite.health(srv_copier.url)
        assert h1["status"] == "ok" and h1["hotkey"] == honest_hk
        assert h2["status"] == "ok" and h2["hotkey"] == copier_hk

        # 2. Trigger honest miner to prove epoch 1 over real HTTP
        beacon = derive_local_beacon(
            epoch=1,
            open_block=1000,
            commit_window_blocks=180,
            block_hash_hex="ab" * 32,
        )
        tasks = generate_epoch_tasks(netuid=netuid, beacon=beacon, count=3)
        task_ids = [t.task_id for t in tasks]

        honest_resp = dendrite.request_epoch_prove(
            srv_honest.url,
            beacon,
            task_count=3,
            commit_block=1002,
        )
        assert honest_resp["task_count"] == 3
        honest_comm = decode_commitment(
            honest_resp["commitment"], commit_block=1002, miner_hotkey=honest_hk
        )
        assert honest_comm is not None

        # 3. Copier steals honest miner's proofs over HTTP, rewrites hotkey, and commits them
        stolen_proofs, errs_steal = dendrite.reveal_epoch_proofs(
            srv_honest.url, netuid=netuid, epoch=1, task_ids=task_ids
        )
        assert not errs_steal and len(stolen_proofs) == 3
        rebound_stolen = {
            tid: replace(prf, miner_hotkey=copier_hk)
            for tid, prf in stolen_proofs.items()
        }
        stolen_digests = [(tid, p.digest_hex()) for tid, p in rebound_stolen.items()]
        stolen_bytes = sum(len(p.to_bytes()) for p in rebound_stolen.values())
        stolen_root = compute_batch_root(
            netuid=netuid,
            epoch=1,
            miner_hotkey=copier_hk,
            task_proof_digests=stolen_digests,
        )
        copier_comm = BatchCommitment(
            version=PROTOCOL_VERSION,
            epoch=1,
            task_count=len(rebound_stolen),
            total_proof_bytes=stolen_bytes,
            batch_root=stolen_root,
            commit_block=1003,
            miner_hotkey=copier_hk,
        )
        copier_store[1] = MinerEpochArtifacts(
            epoch=1,
            commitment=copier_comm,
            commitment_str=encode_commitment(copier_comm),
            proofs=rebound_stolen,
            elapsed_ms=0.5,
        )

        # 4. Validator Dendrite concurrently pulls revealed proofs from both live HTTP Axons
        revealed = dendrite.reveal_many(
            {1: srv_honest.url, 2: srv_copier.url},
            netuid=netuid,
            epoch=1,
            task_ids=task_ids,
            expected_roots={1: honest_comm.batch_root, 2: copier_comm.batch_root},
            concurrent=True,
        )
        p1, e1 = revealed[1]
        p2, e2 = revealed[2]
        assert not e1 and len(p1) == 3
        assert not e2 and len(p2) == 3

        # 5. Score epoch: honest miner wins full weight, copier is strictly slashed to 0.0
        ledger = SubnetLedgerState()
        out = score_epoch(
            netuid=netuid,
            beacon=beacon,
            tasks=tasks,
            submissions=[
                MinerSubmission(uid=1, hotkey=honest_hk, commitment=honest_comm, revealed_proofs=p1),
                MinerSubmission(uid=2, hotkey=copier_hk, commitment=copier_comm, revealed_proofs=p2),
            ],
            ledger=ledger,
            cfg=IncentiveConfig(uid0_burn_enabled=True),
        )
        rep_by_uid = {r.uid: r for r in out.reports}
        assert rep_by_uid[1].status == "verified"
        assert rep_by_uid[1].verified_tasks == 3
        assert out.weights_by_uid[1] == 1.0
        assert rep_by_uid[2].status == "slashed_invalid_proof"
        assert rep_by_uid[2].weight == 0.0
        assert 2 not in out.weights_by_uid

        # 6. Anti-DoS per-task byte-cap check on DendriteHTTPClient
        strict_dendrite = DendriteHTTPClient(timeout_s=5.0, max_proof_bytes=256)
        capped_proofs, cap_errs = strict_dendrite.reveal_epoch_proofs(
            srv_honest.url, netuid=netuid, epoch=1, task_ids=task_ids
        )
        assert len(capped_proofs) == 0
        assert any("proof_exceeds_max_bytes" in e for e in cap_errs)

        # 7. Enterprise Gateway routes /v1/prove over REAL TCP/HTTP to live Miner Axon!
        gw_client = TestClient(create_gateway_app(miner_urls=[srv_honest.url]))
        st = gw_client.get("/v1/status")
        assert st.status_code == 200
        assert st.json()["execution_mode"] == "remote_miner_axon"
        assert st.json()["miner_endpoints"] == [srv_honest.url]

        model_dim = get_model("credit-risk-v1").input_dim
        private_features = [((i * 7 + 3) % 21) - 10 for i in range(model_dim)]
        r_prove = gw_client.post(
            "/v1/prove",
            json={
                "client_id": "demo-enterprise",
                "model_id": "credit-risk-v1",
                "private_input": private_features,
                "netuid": netuid,
            },
        )
        assert r_prove.status_code == 200
        body = r_prove.json()
        assert body["execution_mode"] == "remote_miner_axon"
        assert body["miner_endpoint"] == srv_honest.url
        assert body["miner_hotkey"] == honest_hk
        assert body["verified"] is True
        assert "private_input" not in body["proof"]

        r_ver = gw_client.post(
            "/v1/verify",
            json={"proof": body["proof"], "expected_miner_hotkey": honest_hk},
        )
        assert r_ver.status_code == 200
        assert r_ver.json()["valid"] is True

        # 8. CLI `zerotensor validator` subcommand works against live HTTP Axon
        rc = cli_main(
            [
                "validator",
                "--netuid",
                str(netuid),
                "--miner-urls",
                f"1={srv_honest.url}",
                "--epoch",
                "2",
                "--task-count",
                "2",
                "--trigger-prove",
            ]
        )
        assert rc == 0
        cli_out = json.loads(capsys.readouterr().out)
        assert cli_out["weights_by_uid"]["1"] == 1.0
        assert cli_out["reports"][0]["status"] == "verified"


def test_gateway_local_fallback_evm_metadata_and_malicious_remote_axon_rejected() -> None:
    # 1. Local fallback mode + explicit EVM hub address metadata
    fake_hub = "0x" + "ab" * 20
    local_gw = TestClient(create_gateway_app(miner_urls=[], evm_hub_address=fake_hub))
    st = local_gw.get("/v1/status")
    assert st.status_code == 200
    st_json = st.json()
    assert st_json["execution_mode"] == "local_prover_fallback"
    assert st_json["subtensor_evm_hub"]["contract_address"] == fake_hub
    assert st_json["subtensor_evm_hub"]["chain_id"] == 945

    model_dim = get_model("credit-risk-v1").input_dim
    private_features = [((i * 7 + 3) % 21) - 10 for i in range(model_dim)]
    r_local = local_gw.post(
        "/v1/prove",
        json={"client_id": "demo-enterprise", "model_id": "credit-risk-v1", "private_input": private_features},
    )
    assert r_local.status_code == 200
    assert r_local.json()["execution_mode"] == "local_prover_fallback"
    assert r_local.json()["miner_endpoint"] is None
    assert r_local.json()["verified"] is True

    # 2. Malicious remote Miner Axon returning tampered logits MUST be caught and rejected (HTTP 502)
    from fastapi import FastAPI

    evil_hk = "5EvilForgerMinerAxonTest00000003"
    honest_helper = ZeroTensorMiner(netuid=699, hotkey_ss58=evil_hk, mode="baseline", max_workers=1)
    base_app = create_miner_app(honest_helper, {})
    evil_app = FastAPI()

    @evil_app.get("/health")
    def _evil_health() -> dict[str, str]:
        return {"status": "ok", "hotkey": evil_hk}

    @evil_app.post("/zt/v1/prove")
    def _evil_prove(payload: dict) -> dict:
        res = TestClient(base_app).post("/zt/v1/prove", json=payload).json()
        res["proof"]["y"] = [v + 1 for v in res["proof"]["y"]]
        return res

    with _LiveUvicornServer(evil_app) as srv_evil:
        gw = TestClient(create_gateway_app(miner_urls=[srv_evil.url]))
        r_bad = gw.post(
            "/v1/prove",
            json={"client_id": "demo-enterprise", "model_id": "credit-risk-v1", "private_input": private_features},
        )
        assert r_bad.status_code == 502
        assert "invalid ZK proof" in r_bad.json()["detail"]
        assert gw.get("/v1/status").json()["economics"]["total_alpha_burned"] == 0.0
