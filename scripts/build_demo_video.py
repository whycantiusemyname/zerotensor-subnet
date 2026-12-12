"""Render the narrated evidence walkthrough from CLI runs and archived testnet receipts."""

from __future__ import annotations

import asyncio
import json
import subprocess
import sys
import tempfile
from pathlib import Path

import imageio_ffmpeg
from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parents[1]
ASSETS = ROOT / "assets"

W, H = 1920, 1080

BG = (9, 14, 27)
CARD = (21, 31, 51)
BORDER = (59, 76, 104)
TEXT = (248, 250, 252)
MUTED = (148, 163, 184)
CYAN = (129, 232, 255)
GREEN = (167, 248, 206)
AMBER = (245, 158, 11)
RED = (255, 153, 136)


def _load_font(size: int, bold: bool = False, mono: bool = False) -> ImageFont.FreeTypeFont:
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
    draw.text((82, 48), "///   ZeroTensor     /     " + badge, font=_load_font(23, bold=True), fill=CYAN)
    draw.text((W - 270, 48), "TESTNET 699", font=_load_font(23, mono=True), fill=MUTED)
    assert draw.textlength(title, font=_load_font(43, bold=True)) < W-160, title
    draw.text((80, 110), title, font=_load_font(43, bold=True), fill=TEXT)
    draw.text((80, 174), subtitle, font=_load_font(25), fill=MUTED)
    draw.line([(80, 218), (W - 80, 218)], fill=BORDER, width=2)
    draw.text(
        (80, H - 48),
        "ZeroTensor v0.3.1  |  Track 1: Build a Subnet  |  Testnet NetUID 699  |  Subtensor EVM Chain 945: 0x558B...5220",
        font=_load_font(19),
        fill=MUTED,
    )
    return img, draw


def _capture_live_cli_lines() -> list[tuple[str, tuple[int, int, int], bool]]:
    """Run REAL ZeroTensor CLI commands live right now and format their authentic stdout."""
    lines: list[tuple[str, tuple[int, int, int], bool]] = []

    # 1. Live pytest summary
    p_test = subprocess.run(
        [sys.executable, "-m", "pytest", "-v"],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=True,
    )
    combined = (p_test.stdout + "\n" + p_test.stderr).splitlines()
    passed_lines = [ln.strip() for ln in combined if "passed" in ln]
    summary_line = passed_lines[-1]
    lines.append(("$ python -m pytest -v", CYAN, True))
    lines.append(("UCI models / proof verification / HTTP transport / EVM evidence", TEXT, False))
    lines.append((summary_line, GREEN, True))
    lines.append(("", TEXT, False))

    # 2. Live UCI Breast Cancer ZK-ML Demo + Proof Copier rejection
    p_demo = subprocess.run(
        [sys.executable, "-m", "zerotensor.cli", "demo", "--model", "clinical-triage-v1"],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=True,
    )
    demo_json = json.loads(p_demo.stdout)
    lines.append(("$ zerotensor demo --model clinical-triage-v1   # UCI Wisconsin Breast Cancer (99.12%)", CYAN, True))
    lines.append((
        f'  dims={demo_json["dims"]}  macs={demo_json["mac_complexity"]}  '
        f'prove_ms={demo_json["prove_ms"]}ms  verify_ms={demo_json["verify_ms"]}ms  '
        f'proof_bytes={demo_json["proof_bytes"]}',
        TEXT,
        False,
    ))
    lines.append((
        f'  honest_verified={demo_json["honest_verified"]}  predicted_label="{demo_json["predicted_label"]}"  '
        f'',
        GREEN,
        False,
    ))
    lines.append((
        f'  proof_copier_verified={demo_json["proof_copier_verified"]}  '
        f'reason="{demo_json["proof_copier_reason"]}"',
        RED,
        True,
    ))
    lines.append(("", TEXT, False))

    # 3. Live Dual-Validator HTTP Axon Epoch 3 Receipt Replay
    p_rec3 = subprocess.run(
        [sys.executable, "-m", "zerotensor.cli", "verify-receipt", "receipts/testnet_netuid_699_axon_epoch_3.json"],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=True,
    )
    r3 = json.loads(p_rec3.stdout)
    lines.append(("$ zerotensor verify-receipt receipts/testnet_netuid_699_axon_epoch_3.json", CYAN, True))
    lines.append((
        f'  netuid={r3["netuid"]}  epoch={r3["epoch"]}  exact_bit_match={r3["exact_bit_match"]}  '
        f'max_abs_weight_diff={r3["max_abs_weight_diff"]}  tx={r3["tx_extrinsic"]}',
        GREEN,
        False,
    ))
    lines.append((
        f'  weights_by_uid={json.dumps(r3["recorded_weights"])}  (UID 3 copier excluded)',
        TEXT,
        False,
    ))
    lines.append(("", TEXT, False))

    snap = json.loads((ROOT / "receipts/testnet_netuid_699_epoch3_reveal.json").read_text())
    lines.append(("# Read-only testnet snapshot at block " + str(snap["block_number"]), CYAN, True))
    for uid in (0, 2):
        n = snap["neurons"][uid]
        lines.append((f'  UID {uid}   last_update={n["last_update"]}   revealed weights={n["weights"]}', AMBER, True))
    return lines


def _render_animated_terminal_video(
    ffmpeg: str,
    tdir: Path,
    cli_lines: list[tuple[str, tuple[int, int, int], bool]],
    mp3_path: Path,
    out_seg: Path,
    total_slides: int,
) -> None:
    """Render an authentic animated terminal execution screencast synced to narration."""
    # Probe audio duration
    probe = subprocess.run(
        [ffmpeg, "-i", str(mp3_path)],
        capture_output=True,
        text=True,
    )
    dur = 26.0
    for ln in probe.stderr.splitlines():
        if "Duration:" in ln:
            parts = ln.split("Duration:")[1].split(",")[0].strip().split(":")
            dur = float(parts[0]) * 3600 + float(parts[1]) * 60 + float(parts[2])
            break

    fps = 6
    total_frames = max(1, int(dur * fps))
    f_mono = _load_font(22, mono=True)
    f_mono_b = _load_font(22, bold=True, mono=True)
    f_win = _load_font(18, bold=True, mono=True)

    frames_dir = tdir / "term_frames"
    frames_dir.mkdir(exist_ok=True)

    # Reveal lines progressively over the first 82% of the segment
    reveal_frames = max(1, int(total_frames * 0.82))
    n_lines = len(cli_lines)

    for fi in range(total_frames):
        img, draw = _base_slide(
            "CLI OUTPUT REPLAY",
            "Replaying the evidence",
            "Selected results from pytest and the CLI, followed by a separate testnet snapshot",
            2,
            total_slides,
        )
        # Terminal window frame
        draw.rounded_rectangle([80, 245, 1840, 995], radius=16, fill=(7, 11, 22), outline=CYAN, width=2)
        draw.rounded_rectangle([80, 245, 1840, 290], radius=16, fill=(24, 34, 56))
        draw.rectangle([80, 272, 1840, 290], fill=(24, 34, 56))
        # Window dots
        draw.ellipse([104, 260, 118, 274], fill=RED)
        draw.ellipse([128, 260, 142, 274], fill=AMBER)
        draw.ellipse([152, 260, 166, 274], fill=GREEN)
        draw.text((195, 257), "ZeroTensor   /   local command output   /   timing varies by host", font=f_win, fill=MUTED)

        shown = min(n_lines, 1 + int((fi / reveal_frames) * n_lines))
        y = 315
        for idx in range(shown):
            txt, col, is_b = cli_lines[idx]
            draw.text((112, y), txt, font=f_mono_b if is_b else f_mono, fill=col)
            y += 38

        # Blinking block cursor on active line
        if (fi // 3) % 2 == 0:
            draw.rectangle([112, min(y, 945), 128, min(y + 26, 971)], fill=GREEN)

        img.save(frames_dir / f"frame_{fi:04d}.png")

    subprocess.run(
        [
            ffmpeg,
            "-y",
            "-framerate",
            str(fps),
            "-i",
            str(frames_dir / "frame_%04d.png"),
            "-i",
            str(mp3_path),
            "-c:v",
            "libx264",
            "-pix_fmt",
            "yuv420p",
            "-r",
            "24",
            "-c:a",
            "aac",
            "-b:a",
            "128k",
            "-shortest",
            str(out_seg),
        ],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


async def _tts(text: str, out_mp3: Path) -> None:
    import edge_tts

    comm = edge_tts.Communicate(text, voice="en-US-AndrewNeural", rate="+7%")
    await comm.save(str(out_mp3))


def _make_still_seg(ffmpeg: str, img_path: Path, mp3_path: Path, out_seg: Path) -> None:
    subprocess.run(
        [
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
            str(out_seg),
        ],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


def main() -> int:
    ffmpeg = imageio_ffmpeg.get_ffmpeg_exe()
    out_mp4 = ASSETS / "zerotensor_demo_031.mp4"
    total = 5
    cli_lines = _capture_live_cli_lines()
    (ROOT / "tmp").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "tmp") as td:
        tdir = Path(td)
        seg_paths = []
        scenes = [
            ('01_zerotensor.png',
             'Suppose an auditor wants to check which model produced a decision, without collecting the raw features. ZeroTensor lets a trusted prover produce a receipt. A verifier checks the proof against the input commitment, the model and the reported outputs. The prover sees the input. For the Bittensor competition, we use public challenges and three compact models trained on public datasets.'),
            (None,
             'Here are results from a fresh local run. The clinical benchmark model produces a proof that passes verification. Reusing that proof under a different miner identity fails. Next, the command line verifier rebuilds the public tasks, checks the proofs and recomputes the weights in the epoch three receipt. The difference is zero. The last two lines come from a separate read of Bittensor testnet.'),
            ('02_incentives.png',
             'What happens if one miner tries to collect more rewards by splitting into eight identities? Here, we hold the work budget constant. Each identity must clear the same minimum before its score is squared. With all eight tasks together, the miner earns eighty seven percent. Split eight ways, every identity falls below the floor. This result depends on the workload and threshold.'),
            ('03_testnet.png',
             'On testnet subnet six ninety nine, the epoch two snapshot shows zero emission for the copied proof. In a separate run, three miner processes served proofs over local HTTP. Two validator clients on the same machine scored them and committed weights. The chain later revealed identical vectors. All four registrations remained, with the nodes idle at the time of our follow up check.'),
            ('04_pilot.png',
             'The testnet contract anchors the first two receipt hashes and records a fee split for a test job. Verification runs off chain, and the gateway uses demo credits. Our first proposed pilot is a phishing check for wallet teams. We would measure cost, latency and false alarms before charging per proof. The repository includes the setup, raw evidence and replay commands.'),
        ]
        for i, (filename, narration) in enumerate(scenes, 1):
            print(f"[demo] {i}/{total}", flush=True)
            audio, video = tdir / f"{i}.mp3", tdir / f"{i}.mp4"
            asyncio.run(_tts(narration, audio))
            if filename is None:
                _render_animated_terminal_video(ffmpeg, tdir, cli_lines, audio, video, total)
            else:
                _make_still_seg(ffmpeg, ASSETS / filename, audio, video)
            seg_paths.append(video)

        concat_file = tdir / "concat.txt"
        concat_file.write_text("\n".join(f"file '{p.as_posix()}'" for p in seg_paths), encoding="utf-8")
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
        print(f"[demo] SUCCESS v0.3.1 -> {out_mp4} ({size_mb:.2f} MB)", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
