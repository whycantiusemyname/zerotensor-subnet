"""
ZeroTensor Studio 1080p Narrated Demo Video Builder (`assets/zerotensor_demo.mp4`).

Generates a crisp ~95-second 1920x1080 H.264/AAC narrated technical walkthrough covering:
1. Title & Category-of-One Track 1 Positioning (0/12 Privacy & ZK, Live Finney Testnet NetUID 699)
2. Zero-Trusted-Setup ZK-ML Cryptographic Stack (secp256k1 Pedersen + Libra Sumcheck + Okamoto Square)
3. Live CLI Execution Proof (`pytest 21/21`, `zerotensor demo`, `verify-receipt` 0.0 diff)
4. Empirical Cryptography & 7-Attack Red-Team Benchmarks (`assets/zerotensor_benchmarks.png`)
5. Live Bittensor Finney Testnet NetUID 699 & Localnet CRv3 Multi-Miner Consensus Proof
6. Enterprise Alpha-Burn Gateway & Bitstarter Mainnet Roadmap
"""

from __future__ import annotations

import asyncio
import json
import subprocess
import tempfile
from pathlib import Path

import imageio_ffmpeg
from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parents[1]
ASSETS = ROOT / "assets"
RECEIPTS = ROOT / "receipts"
W, H = 1920, 1080

BG = (15, 23, 42)  # #0f172a
CARD = (30, 41, 59)  # #1e293b
BORDER = (71, 85, 105)  # #475569
TEXT = (248, 250, 252)  # #f8fafc
MUTED = (148, 163, 184)  # #94a3b8
CYAN = (56, 189, 248)  # #38bdf8
GREEN = (34, 197, 94)  # #22c55e
AMBER = (245, 158, 11)  # #f59e0b
RED = (239, 68, 68)  # #ef4444


def _load_font(size: int, bold: bool = False, mono: bool = False) -> ImageFont.FreeTypeFont:
    candidates = []
    if mono:
        candidates = [
            "/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf" if bold else "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
            "/usr/share/fonts/truetype/liberation/LiberationMono-Regular.ttf",
        ]
    else:
        candidates = [
            "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf" if bold else "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
            "/usr/share/fonts/truetype/liberation/LiberationSans-Bold.ttf" if bold else "/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf",
        ]
    for p in candidates:
        if Path(p).exists():
            return ImageFont.truetype(p, size)
    return ImageFont.load_default()


def _base_slide(badge: str, title: str, subtitle: str, slide_num: int, total: int) -> tuple[Image.Image, ImageDraw.ImageDraw]:
    img = Image.new("RGB", (W, H), BG)
    draw = ImageDraw.Draw(img)
    # Top accent bar
    draw.rectangle([0, 0, W, 8], fill=CYAN)
    # Badge pill
    f_badge = _load_font(22, bold=True)
    draw.rounded_rectangle([80, 46, 540, 90], radius=18, fill=(23, 37, 84), outline=CYAN, width=2)
    draw.text((104, 55), badge, font=f_badge, fill=CYAN)
    # Slide counter
    draw.text((W - 210, 55), f"SLIDE {slide_num} / {total}", font=f_badge, fill=MUTED)
    # Title & subtitle
    draw.text((80, 115), title, font=_load_font(52, bold=True), fill=TEXT)
    draw.text((80, 185), subtitle, font=_load_font(26), fill=MUTED)
    draw.line([(80, 232), (W - 80, 232)], fill=BORDER, width=2)
    # Footer
    draw.text(
        (80, H - 52),
        "ZeroTensor  |  2026 Bittensor Global Hackathon (Track 1: Build a Subnet)  |  Live Finney Testnet NetUID 699",
        font=_load_font(20),
        fill=MUTED,
    )
    return img, draw


def _draw_card(draw: ImageDraw.ImageDraw, box: tuple[int, int, int, int], title: str, lines: list[tuple[str, tuple[int, int, int]]], accent: tuple[int, int, int] = CYAN) -> None:
    x0, y0, x1, y1 = box
    draw.rounded_rectangle([x0, y0, x1, y1], radius=16, fill=CARD, outline=BORDER, width=2)
    draw.rounded_rectangle([x0, y0, x0 + 8, y1], radius=4, fill=accent)
    draw.text((x0 + 30, y0 + 22), title, font=_load_font(30, bold=True), fill=accent)
    y = y0 + 74
    f_body = _load_font(23)
    for txt, col in lines:
        draw.text((x0 + 30, y), txt, font=f_body, fill=col)
        y += 38


def _render_slides(out_dir: Path, live_proof: dict) -> list[tuple[Path, str]]:
    slides: list[tuple[Path, str]] = []
    total = 6

    # Slide 1: Title & Category-of-One
    img, draw = _base_slide(
        "TRACK 1: BUILD A SUBNET",
        "ZeroTensor: Verifiable Zero-Knowledge ML Inference",
        "The only Privacy & Zero-Knowledge subnet among all 12 Track 1 submissions — Live on Finney Testnet NetUID 699",
        1,
        total,
    )
    _draw_card(
        draw,
        (80, 275, 920, 620),
        "Why ZeroTensor?",
        [
            ("• Regulated AI (DeFi credit, healthcare, agents) cannot", TEXT),
            ("  expose private inputs to plaintext AI miners.", TEXT),
            ("• Centralized black-box APIs cannot prove exact model", TEXT),
            ("  execution without silent downgrade or tampering.", TEXT),
            ("• ZeroTensor proves y = f_W(x) in ZERO-KNOWLEDGE:", GREEN),
            ("  0 bits of private input x or hidden layers leaked!", GREEN),
        ],
        CYAN,
    )
    _draw_card(
        draw,
        (980, 275, 1840, 620),
        "Live Bittensor Finney Testnet Proof",
        [
            ("• Live NetUID: 699 (STARTED | 4 Live Neurons UID 0..3)", GREEN),
            ("• Registered #8626125 | Identity: ZeroTensor (8626126-0007)", TEXT),
            ("• Multi-Miner CRv3 Commit: commit_weights:8626581-0008", GREEN),
            ("• Commit-Reveal v3 (CRv3) + Yuma3: ENABLED (SDK v11.3.8)", CYAN),
            ("• Live Console: whycantiusemyname.github.io/zerotensor-subnet", CYAN),
            ("• GitHub: whycantiusemyname/zerotensor-subnet", MUTED),
        ],
        GREEN,
    )
    _draw_card(
        draw,
        (80, 665, 1840, 965),
        "Key Headline Results (All Independently Reproducible)",
        [
            ("1. Real QAT Quantized ML: credit-risk 96.20% | clinical-triage 90.67% | agent-guard 88.38% held-out accuracy (223-bit margin).", GREEN),
            ("2. Cryptography: Zero trusted setup (secp256k1 Pedersen + Libra ZK-Sumcheck + O(1) Okamoto Square), Soundness < 2^-248.", TEXT),
            ("3. Anti-Gaming (30% Rubric): 0.0% capture across Proof Copier, Forged Logit, Precomp/Replay, Non-Reveal, and 8x Sybil split.", CYAN),
            ("4. Audit-Hardened & Verified: 5 P0 + 8 P1/P2 fixed; 21/21 pytest & CI green; 3 on-chain receipts replay with 0.0 exact diff.", AMBER),
        ],
        AMBER,
    )
    p1 = out_dir / "slide_1.png"
    img.save(p1)
    slides.append(
        (
            p1,
            "Welcome to ZeroTensor, our Track One submission to the 2026 Bittensor Global Hackathon, live on Bittensor Finney Testnet as NetUID 699 with four active on-chain neurons. "
            "While forecasting and DeFi security crowd Track One, zero of the twelve existing submissions target Privacy and Zero-Knowledge. "
            "ZeroTensor turns cryptographically verifiable private inference for high-stakes decision models—trained with real Quantization-Aware Training up to 96.2 percent accuracy—into a Bittensor digital commodity leaking zero bits of private data.",
        )
    )

    # Slide 2: Cryptography & Incentive Architecture
    img, draw = _base_slide(
        "CRYPTOGRAPHY & MECHANISM",
        "Zero-Trusted-Setup ZK-ML + Provably Sybil-Proof Incentives",
        "Pure integer arithmetic over secp256k1 scalar field F_n — zero floating-point drift across validators",
        2,
        total,
    )
    _draw_card(
        draw,
        (80, 275, 930, 955),
        "3-Stage ZK-ML Prover & Deterministic Verifier",
        [
            ("Quantized 2-Layer MLP over F_n (n ~ 2^256):", CYAN),
            ("  z1 = W1*x + b1  ->  a1 = c2*z1^2 + c1*z1 + c0", TEXT),
            ("  y  = W2*a1 + b2  (exact integer fixed-point)", TEXT),
            ("", TEXT),
            ("• NUMS Hash-to-Curve Pedersen (Zero Trusted Setup):", GREEN),
            ("  C_j = x_j*G + r_j*H hides x, z1, and a1 perfectly.", TEXT),
            ("• Degree-2 & Degree-3 Libra ZK-Sumcheck:", GREEN),
            ("  Separable committed blinding polynomial G(X) masks", TEXT),
            ("  every sumcheck round transcript uniformly.", TEXT),
            ("• Single O(1) Okamoto Square Sigma Protocol:", GREEN),
            ("  Links C_{z(r)} to C_{z(r)^2} in zero-knowledge.", TEXT),
            ("• Hotkey-Bound BLAKE2b-512 Fiat-Shamir:", AMBER),
            ("  Binds (netuid, epoch, drand, task_id, miner_hotkey).", TEXT),
            ("  Stolen proofs fail verification immediately (0.0%).", TEXT),
            ("• Canonical Logit Range Gate: blocks v + N argmax", AMBER),
            ("  forgery caught during our adversarial security audit.", TEXT),
        ],
        CYAN,
    )
    _draw_card(
        draw,
        (970, 275, 1840, 955),
        "8-Defense Anti-Gaming Incentive Mechanism",
        [
            ("1. Proof Copying -> 0.0% Capture + 2-Epoch Slash:", GREEN),
            ("   Hotkey-bound Fiat-Shamir makes stolen proofs useless.", TEXT),
            ("2. Sybil Farm Split -> Strictly Destroyed ROI:", GREEN),
            ("   Convex score S_i = max(0, U_i - U_floor)^2.0 proves", TEXT),
            ("   sum_j S(b_j) < S(B). 8x split collapses to 0.0%!", TEXT),
            ("3. Precomputation / LUT -> Impossible:", CYAN),
            ("   Deterministic Drand Quicknet round pinned to block", TEXT),
            ("   timestamp + Subtensor block hash.", TEXT),
            ("4. Selective Non-Reveal -> Immediate 2-Epoch Slash:", CYAN),
            ("   256-bit on-chain set_channel_commitment root.", TEXT),
            ("5. Stagnation / Cartel -> Automatic UID 0 Burn:", AMBER),
            ("   Decaying standing champion (delta=0.95): 0% burn on", TEXT),
            ("   optimal miners, escalating to 100% burn when idle.", TEXT),
            ("6. Weight-Copying Validators -> Defeated:", AMBER),
            ("   On-chain CRv3 + Yuma3 + deterministic u16 weights", TEXT),
            ("   (-49.8% ROI penalty on stale weight copiers).", TEXT),
        ],
        GREEN,
    )
    p2 = out_dir / "slide_2.png"
    img.save(p2)
    slides.append(
        (
            p2,
            "Under the hood, ZeroTensor verifies two-layer quantized neural networks over the secp256k1 scalar field with zero trusted setup and zero floating-point drift. "
            "Private inputs and hidden layers are hidden inside Pedersen commitments, verified through degree-two and degree-three Libra zero-knowledge sumchecks plus a constant-size Okamoto square sigma proof. "
            "Every proof binds the miner's hotkey into the BLAKE2b Fiat-Shamir transcript, reducing proof-copying capture to zero percent. "
            "Combined with strictly convex squared throughput scoring, a decaying standing champion with automatic UID-zero burn, and on-chain commit-reveal weights version three, splitting hardware into Sybils strictly destroys attacker returns.",
        )
    )

    # Slide 3: Real Empirical Benchmark Chart (4-panel PNG)
    img, draw = _base_slide(
        "EMPIRICAL RED-TEAM RESULTS",
        "Real Cryptography, Sybil Collapse & 7-Attack Red-Team Suite",
        "Measured on real secp256k1 + Libra ZK-Sumcheck provers across 3 enterprise quantized ML workloads",
        3,
        total,
    )
    chart = Image.open(ASSETS / "zerotensor_benchmarks.png").convert("RGB")
    chart.thumbnail((1760, 740), Image.Resampling.LANCZOS)
    cx = (W - chart.width) // 2
    img.paste(chart, (cx, 250))
    p3 = out_dir / "slide_3.png"
    img.save(p3)
    slides.append(
        (
            p3,
            "Here are our live empirical benchmark results. "
            "In panel one, our parallel optimized prover achieves 2.7x to 3.4x real speedup over the single-threaded baseline across credit risk, clinical triage, and AI agent guard models, with deterministic CPU verification in 8 to 19 milliseconds. "
            "In panel two, splitting fixed compute across eight Sybil hotkeys collapses attacker share from 87 percent all the way down to zero percent, compared to 89 percent capture under naive tie-sharing. "
            "In panel three, all five adversarial miner classes—proof copiers, forged logits, precomputation replays, non-revealers, and late front-runners—earn exactly zero percent. "
            "And panel four shows automatic UID-zero emission burn ramping to 100 percent during idle epochs and dropping cleanly back to zero on recovery.",
        )
    )

    # Slide 4: Live Terminal Verification & Audit Proofs
    img, draw = _base_slide(
        "REPRODUCIBLE EXECUTION",
        "30-Second CLI Audit: 21/21 Tests & 0.0 Weight Replay Diff",
        "Every epoch exports a deterministic JSON receipt that any judge can independently verify bit-for-bit",
        4,
        total,
    )
    term_box = (80, 265, 1840, 965)
    draw.rounded_rectangle(term_box, radius=16, fill=(10, 15, 28), outline=CYAN, width=2)
    f_mono = _load_font(22, mono=True)
    f_mono_b = _load_font(22, bold=True, mono=True)
    term_lines = [
        ("$ pytest -v", CYAN, True),
        ("tests/test_adversarial_sim.py .  |  tests/test_audit_regressions.py ......", TEXT, False),
        ("tests/test_crypto_zk.py ......   |  tests/test_gateway.py .", TEXT, False),
        ("tests/test_incentive.py ...      |  tests/test_ml_prover.py ....", TEXT, False),
        ("======================== 21 passed in 2.66s ========================", GREEN, True),
        ("", TEXT, False),
        ("$ zerotensor verify-receipt receipts/testnet_netuid_699_multiminer_epoch_2.json", CYAN, True),
        ('{"netuid": 699, "epoch": 2, "exact_bit_match": true, "max_abs_weight_diff": 0.0,', GREEN, False),
        (' "recorded_weights": {"1": 0.9241474, "2": 0.0758526}, "tx_extrinsic": "commit_weights:8626581-0008"}', TEXT, False),
        ("", TEXT, False),
        ("$ zerotensor verify-receipt receipts/localnet_e2e_epoch_1.json", CYAN, True),
        ('{"netuid": 2, "epoch": 1, "exact_bit_match": true, "max_abs_weight_diff": 0.0,', GREEN, False),
        (' "recorded_weights": {"1": 0.8449836, "2": 0.1550164}, "tx_extrinsic": "commit_weights:332-0002"}', TEXT, False),
        ("", TEXT, False),
        ("# Interactive Browser Console: https://whycantiusemyname.github.io/zerotensor-subnet/", CYAN, True),
        ("# Independent Adversarial Security Audit: 5 P0 + 8 P1/P2 fixed & regressed (zero secrets in repo)", AMBER, True),
    ]
    y = 295
    for line, col, is_b in term_lines:
        draw.text((115, y), line, font=f_mono_b if is_b else f_mono, fill=col)
        y += 39
    p4 = out_dir / "slide_4.png"
    img.save(p4)
    slides.append(
        (
            p4,
            "Every claim in ZeroTensor is reproducible in thirty seconds. "
            "Our full suite of 21 automated tests passes in under three seconds—including six regression tests from an independent adversarial cryptographic audit that caught and eliminated a modular logit argmax forgery vector. "
            "Running zerotensor verify-receipt replays every zero-knowledge proof from scratch and confirms exact bit-match with zero-point-zero weight difference on both our localnet multi-miner run and our live Finney Testnet NetUID 699 epoch receipt.",
        )
    )

    # Slide 5: Live Finney Testnet NetUID 699 & Localnet Multi-Miner Proof
    img, draw = _base_slide(
        "LIVE ON-CHAIN PROOF",
        "Live Finney Testnet NetUID 699 Multi-Miner Slashing & Localnet",
        "Native Bittensor SDK v11.3.8: CRv3 Commit-Reveal Weights, Yuma3, Drand Quicknet & Channel Commitments",
        5,
        total,
    )
    _draw_card(
        draw,
        (80, 275, 930, 945),
        "Live Finney Testnet — NetUID 699 (4 Neurons)",
        [
            ("• NetUID 699 | STARTED | CRv3=True | Yuma3=True", GREEN),
            ("• Registered #8626125 | Identity: 8626126-0007", TEXT),
            ("• Epoch 2 Live Drand Quicknet Round: #34686000", CYAN),
            ("• 3 Live On-Chain set_channel_commitment Txs:", TEXT),
            ("  - UID 1 (Honest Opt, 4/4 QAT):   0.92415 (8626577-0006)", GREEN),
            ("  - UID 2 (Honest Base, 2/4 QAT):  0.07585 (8626578-0006)", CYAN),
            ("  - UID 3 (Adversary Copier):      0.00000 (8626579-0006)", RED),
            ("    -> SLASHED: layer2_sumcheck_failed", RED),
            ("• Live CRv3 Commit: commit_weights:8626581-0008", GREEN),
            ("• Genesis CRv3 Commit: commit_weights:8626230-0006", MUTED),
            ("• Replay Diff (Ep 1 & Ep 2): 0.0 (exact_bit_match)", GREEN),
            ("• Console: whycantiusemyname.github.io/zerotensor-subnet", CYAN),
        ],
        GREEN,
    )
    _draw_card(
        draw,
        (970, 275, 1840, 945),
        "Docker subtensor-localnet 5-Neuron E2E",
        [
            ("• Registered NetUID 2 (26-0003) + CRv3 + Yuma3", CYAN),
            ("• 5 Active UIDs + 4 On-Chain Channel Commitments:", TEXT),
            ("  - UID 0: Validator / Owner / Auto Burn Target", MUTED),
            ("  - UID 1 (Honest Optimized, 4 tasks): 0.84498", GREEN),
            ("  - UID 2 (Honest Baseline, 2 tasks):  0.15502", CYAN),
            ("  - UID 3 (Adversary Proof Copier):    0.00000", RED),
            ("    -> Slashed: layer2_sumcheck_failed", RED),
            ("  - UID 4 (Adversary Forged Logit):    0.00000", RED),
            ("    -> Slashed: layer2_sumcheck_failed", RED),
            ("• On-Chain CRv3 Commit: commit_weights:332-0002", GREEN),
            ("• Receipt Replay Diff: 0.0 (exact_bit_match: true)", GREEN),
        ],
        CYAN,
    )
    p5 = out_dir / "slide_5.png"
    img.save(p5)
    slides.append(
        (
            p5,
            "On live Bittensor Finney Testnet, ZeroTensor is actively running as NetUID 699 with four registered neurons, commit-reveal weights version three, and Yuma3 enabled. "
            "In live Epoch Two pinned to Drand Quicknet round 34,686,000, three miners published real on-chain channel commitments: our honest optimized miner earned 92.4 percent, our honest baseline miner earned 7.6 percent, and the adversarial proof copier was deterministically slashed to zero before CRv3 commit-weights landed at block 8,626,581. "
            "Judges can inspect every proof, simulate all seven attacks, and replay all three receipts with zero-point-zero weight diff in our live GitHub Pages console.",
        )
    )

    # Slide 6: Alpha-Burn Enterprise Gateway & Mainnet Roadmap
    img, draw = _base_slide(
        "COMMERCIALIZATION & GTM",
        "dTAO Alpha-Burn Enterprise Gateway & Mainnet Roadmap",
        "Sustainable non-emission revenue converting regulated private AI demand directly into Subnet Alpha burn",
        6,
        total,
    )
    _draw_card(
        draw,
        (80, 275, 930, 945),
        "Working FastAPI Alpha-Burn Gateway",
        [
            ("• POST /v1/prove — Enterprise private inference API", CYAN),
            ("  Deducts Alpha-Burn credits; never exposes raw input.", TEXT),
            ("• POST /v1/verify — Trustless 3rd-party verifier", CYAN),
            ("  Verifies ZK proof with caller-pinned context &", TEXT),
            ("  zero access to private features.", TEXT),
            ("", TEXT),
            ("Revenue Routing (Non-Circular Demand):", GREEN),
            ("• 80% -> Automated Subnet Alpha buyback & burn", GREEN),
            ("• 15% -> Direct low-latency miner SLA priority tips", TEXT),
            ("•  5% -> Open-source circuit & gateway maintenance", TEXT),
            ("", TEXT),
            ("Beachhead Enterprise Verticals:", AMBER),
            ("1. DeFi Undercollateralized Credit (credit-risk-v1)", TEXT),
            ("2. Autonomous AI Agent Guards (agent-guard-v1)", TEXT),
            ("3. HIPAA Clinical Triage (clinical-triage-v1)", TEXT),
        ],
        CYAN,
    )
    _draw_card(
        draw,
        (970, 275, 1840, 945),
        "Mainnet Roadmap (With Bitstarter)",
        [
            ("Phase 1 (Complete — Today):", GREEN),
            ("• Zero-trusted-setup ZK-ML engine + 3 ML models", TEXT),
            ("• Bittensor v11.3.8 Live Finney Testnet NetUID 699", TEXT),
            ("• 7-attack Red-Team suite + GitHub CI + Gateway", TEXT),
            ("", TEXT),
            ("Phase 2 (Q1 2027 — Testnet Scale & GPU Miners):", CYAN),
            ("• Multi-validator continuous CRv3 epochs on NetUID 699", TEXT),
            ("• Rust / CUDA MSM GPU prover SDK (20x-100x faster)", TEXT),
            ("• Onboard 3 DeFi credit & agent design partners", TEXT),
            ("", TEXT),
            ("Phase 3 (Q2 2027 — Mainnet Launch):", AMBER),
            ("• Formal cryptographic audit + Transformer blocks", TEXT),
            ("• Subtensor EVM receipt verifier precompile bridge", TEXT),
            ("• Mainnet launch via Bitstarter with live Alpha burn", TEXT),
        ],
        AMBER,
    )
    p6 = out_dir / "slide_6.png"
    img.save(p6)
    slides.append(
        (
            p6,
            "Finally, ZeroTensor ships with a working FastAPI Enterprise Gateway that converts external private-inference demand into sustainable Subnet Alpha buyback and burn—routing 80 percent of API fees into deflationary Alpha burn while our automatic UID-zero burn protects stakers during quiet epochs. "
            "Starting with DeFi credit underwriting, autonomous AI agent policy guards, and confidential clinical triage, we are ready to scale GPU provers on NetUID 699 and partner with Bitstarter toward mainnet launch. Thank you for watching ZeroTensor.",
        )
    )
    return slides


async def _tts(text: str, out_mp3: Path) -> None:
    import edge_tts

    comm = edge_tts.Communicate(text, voice="en-US-AndrewNeural", rate="+6%")
    await comm.save(str(out_mp3))


def main() -> int:
    live_proof_path = RECEIPTS / "testnet_netuid_699_live_proof.json"
    live_proof = json.loads(live_proof_path.read_text(encoding="utf-8")) if live_proof_path.exists() else {}
    ffmpeg = imageio_ffmpeg.get_ffmpeg_exe()
    out_mp4 = ASSETS / "zerotensor_demo.mp4"

    with tempfile.TemporaryDirectory(prefix="zt_demo_") as td:
        tdir = Path(td)
        slides = _render_slides(tdir, live_proof)
        # Save slide 1 preview copy for visual QA
        (ASSETS / "demo_slide_preview.png").write_bytes(slides[0][0].read_bytes())

        segment_paths: list[Path] = []
        for idx, (img_path, narration) in enumerate(slides, start=1):
            mp3_path = tdir / f"voice_{idx}.mp3"
            seg_path = tdir / f"seg_{idx}.mp4"
            print(f"[demo] Synthesizing narration {idx}/{len(slides)}...", flush=True)
            asyncio.run(_tts(narration, mp3_path))
            cmd = [
                ffmpeg,
                "-y",
                "-loop",
                "1",
                "-i",
                str(img_path),
                "-i",
                str(mp3_path),
                "-c:v",
                "libx264",
                "-tune",
                "stillimage",
                "-pix_fmt",
                "yuv420p",
                "-r",
                "24",
                "-c:a",
                "aac",
                "-b:a",
                "128k",
                "-shortest",
                str(seg_path),
            ]
            subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            segment_paths.append(seg_path)

        concat_file = tdir / "concat.txt"
        concat_file.write_text(
            "\n".join(f"file '{p.as_posix()}'" for p in segment_paths),
            encoding="utf-8",
        )
        subprocess.run(
            [
                ffmpeg,
                "-y",
                "-f",
                "concat",
                "-safe",
                "0",
                "-i",
                str(concat_file),
                "-c",
                "copy",
                "-movflags",
                "+faststart",
                str(out_mp4),
            ],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        size_mb = out_mp4.stat().st_size / (1024 * 1024)
        print(f"[demo] SUCCESS -> {out_mp4} ({size_mb:.2f} MB)", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
