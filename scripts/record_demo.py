"""Automated 1080p/4K walkthrough recorder for TrailGuard.

Uses Playwright Chromium + edge-tts (en-US-AndrewMultilingualNeural) + FFmpeg
to record the live dashboard walkthrough at http://127.0.0.1:8765/.

Usage:
    python scripts/record_demo.py --dry-check
    python scripts/record_demo.py --resolution 1080p
    python scripts/record_demo.py --resolution 4k --url http://127.0.0.1:8765/
"""

from __future__ import annotations

import argparse
import asyncio
import importlib.util
import shutil
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
from pathlib import Path
from typing import Dict, List, Optional, Tuple

REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_URL = "http://127.0.0.1:8765/"
VOICE = "en-US-AndrewMultilingualNeural"
RESOLUTIONS: Dict[str, Tuple[int, int]] = {
    "1080p": (1920, 1080),
    "4k": (3840, 2160),
}

SEGMENTS: List[Dict[str, object]] = [
    {
        "id": "01_hook",
        "text": (
            "Account takeover is rarely a single bad event. Attackers chain small steps across "
            "login, device, support, and wire channels. TrailGuard correlates them through four "
            "channel specialists, one policy orchestrator, and Meko Shared Memory."
        ),
        "actions": [("wait", 2.0)],
    },
    {
        "id": "02_ab_toggle",
        "text": (
            "In Mode A siloed baseline, twelve of eighteen campaigns reach the Step-5 wire, losing "
            "over two hundred twelve thousand dollars with forty hard-negative false positives. "
            "Switching to Mode B with Meko Shared Memory stops all eighteen pre-takeover with zero "
            "dollars lost and zero false positives."
        ),
        "actions": [("key", "a"), ("wait", 4.0), ("key", "l"), ("wait", 2.0), ("key", "l"), ("key", "b"), ("wait", 3.0)],
    },
    {
        "id": "03_case1",
        "text": (
            "Case 1 spotlights ATO-009. Mode B correlates Login, Device, and Support in 120 minutes, "
            "blocks pre-takeover at Step 3, and promotes the ring pattern to ato-confirmed-patterns."
        ),
        "actions": [("key", "1"), ("wait", 6.0)],
    },
    {
        "id": "04_case2_case3",
        "text": (
            "Case 2 shows ATO-011 intercepted immediately on Step 1 via collective learning memory. "
            "Case 3 verifies a legitimate travel login and allows it with zero false positives across "
            "all sixty hard negatives."
        ),
        "actions": [("key", "2"), ("wait", 4.5), ("key", "3"), ("wait", 4.5), ("key", "r"), ("wait", 1.5)],
    },
    {
        "id": "05_tamper",
        "text": (
            "Clicking Simulate Tamper Attack copies the SQLite audit chain into memory, flips one "
            "receipt decision, and proves SHA-256 verification catches the tamper immediately while "
            "leaving the disk database untouched."
        ),
        "actions": [("click", "#tamperBtn"), ("wait", 5.5)],
    },
    {
        "id": "06_smoke",
        "text": (
            "Finally, our live Meko smoke proof confirms real MCP writes to both datapacks under a "
            "hard ten-call cap with zero secrets exposed. TrailGuard is ready for judging."
        ),
        "actions": [("click", "#smokePill"), ("wait", 5.0), ("key", "Escape"), ("wait", 1.5)],
    },
]


def _check_url(url: str) -> bool:
    try:
        with urllib.request.urlopen(url, timeout=3) as resp:
            return 200 <= resp.status < 400
    except Exception:
        return False


def dry_check(url: str) -> Dict[str, object]:
    has_playwright = importlib.util.find_spec("playwright") is not None
    has_edge_tts = importlib.util.find_spec("edge_tts") is not None or shutil.which("edge-tts") is not None
    ffmpeg_path = shutil.which("ffmpeg")
    ffprobe_path = shutil.which("ffprobe")
    chromium_found = False
    if has_playwright:
        try:
            from playwright.sync_api import sync_playwright  # type: ignore

            with sync_playwright() as p:
                exe = Path(p.chromium.executable_path)
                chromium_found = exe.is_file()
        except Exception:
            chromium_found = False
    server_up = _check_url(url)
    return {
        "playwright": has_playwright,
        "chromium": chromium_found,
        "edge_tts": has_edge_tts,
        "ffmpeg": bool(ffmpeg_path),
        "ffprobe": bool(ffprobe_path),
        "ffmpeg_path": ffmpeg_path,
        "server_reachable": server_up,
        "target_url": url,
        "ready_for_full_render": bool(has_playwright and chromium_found and has_edge_tts and ffmpeg_path),
    }


async def _synthesize_tts(segments: List[Dict[str, object]], out_dir: Path) -> List[Path]:
    try:
        import edge_tts  # type: ignore

        files: List[Path] = []
        for seg in segments:
            out_path = out_dir / ("%s.mp3" % seg["id"])
            comm = edge_tts.Communicate(str(seg["text"]), VOICE)
            await comm.save(str(out_path))
            files.append(out_path)
        return files
    except Exception as exc:
        print("edge-tts unavailable (%s); falling back to Windows SAPI5 TTS" % type(exc).__name__,
              file=sys.stderr)
        return _synthesize_sapi5(segments, out_dir)


def _synthesize_sapi5(segments: List[Dict[str, object]], out_dir: Path) -> List[Path]:
    ps_script = out_dir / "tts_sapi5.ps1"
    lines = [
        "Add-Type -AssemblyName System.Speech",
        "$synth = New-Object System.Speech.Synthesis.SpeechSynthesizer",
        "$synth.Rate = 1",
    ]
    files: List[Path] = []
    for seg in segments:
        wav_path = out_dir / ("%s.wav" % seg["id"])
        txt_path = out_dir / ("%s.txt" % seg["id"])
        txt_path.write_text(str(seg["text"]), encoding="utf-8")
        lines.append("$synth.SetOutputToWaveFile('%s')" % str(wav_path).replace("'", "''"))
        lines.append("$synth.Speak([System.IO.File]::ReadAllText('%s'))" % str(txt_path).replace("'", "''"))
        files.append(wav_path)
    lines.append("$synth.SetOutputToNull()")
    lines.append("$synth.Dispose()")
    ps_script.write_text("\n".join(lines) + "\n", encoding="utf-8")
    subprocess.run(
        ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(ps_script)],
        check=True,
    )
    return files


def _media_duration(path: Path) -> float:
    out = subprocess.check_output(
        ["ffprobe", "-v", "error", "-show_entries", "format=duration",
         "-of", "default=noprint_wrappers=1:nokey=1", str(path)],
        text=True,
    ).strip()
    return float(out)


def record_walkthrough(url: str, resolution: str, output_mp4: Path) -> Path:
    from playwright.sync_api import sync_playwright  # type: ignore

    width, height = RESOLUTIONS[resolution]
    with tempfile.TemporaryDirectory() as tmp_name:
        tmp = Path(tmp_name)
        audio_dir = tmp / "audio"
        video_dir = tmp / "video"
        audio_dir.mkdir()
        video_dir.mkdir()

        audio_files = asyncio.run(_synthesize_tts(SEGMENTS, audio_dir))
        concat_list = tmp / "audio_concat.txt"
        concat_lines = ["file '%s'" % p.as_posix() for p in audio_files]
        concat_list.write_text("\n".join(concat_lines) + "\n", encoding="utf-8")
        merged_audio = tmp / "narration.m4a"
        subprocess.run(
            ["ffmpeg", "-y", "-f", "concat", "-safe", "0", "-i", str(concat_list),
             "-c:a", "aac", "-b:a", "192k", str(merged_audio)],
            check=True,
        )

        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            context = browser.new_context(
                viewport={"width": width, "height": height},
                record_video_dir=str(video_dir),
                record_video_size={"width": width, "height": height},
            )
            page = context.new_page()
            page.goto(url, wait_until="networkidle")
            page.wait_for_timeout(1500)
            for seg, af in zip(SEGMENTS, audio_files):
                target_dur = _media_duration(af)
                elapsed = 0.0
                for kind, val in seg["actions"]:  # type: ignore[attr-defined]
                    if kind == "wait":
                        ms = int(float(val) * 1000)
                        page.wait_for_timeout(ms)
                        elapsed += float(val)
                    elif kind == "key":
                        page.keyboard.press(str(val))
                        page.wait_for_timeout(250)
                        elapsed += 0.25
                    elif kind == "click":
                        page.locator(str(val)).scroll_into_view_if_needed()
                        page.locator(str(val)).click()
                        page.wait_for_timeout(350)
                        elapsed += 0.35
                if target_dur > elapsed:
                    page.wait_for_timeout(int((target_dur - elapsed) * 1000))
            video_path = Path(page.video.path())
            context.close()
            browser.close()

        output_mp4.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run(
            ["ffmpeg", "-y", "-i", str(video_path), "-i", str(merged_audio),
             "-c:v", "libx264", "-pix_fmt", "yuv420p", "-crf", "18",
             "-c:a", "aac", "-shortest", str(output_mp4)],
            check=True,
        )
    return output_mp4


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Record TrailGuard 1080p/4K demo walkthrough")
    parser.add_argument("--resolution", choices=sorted(RESOLUTIONS), default="1080p")
    parser.add_argument("--url", default=DEFAULT_URL)
    parser.add_argument("--output", type=Path, default=None)
    parser.add_argument("--dry-check", action="store_true", help="check Playwright, Chromium, edge-tts, FFmpeg")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    if args.dry_check:
        status = dry_check(args.url)
        print("TrailGuard demo recorder --dry-check")
        for k, v in status.items():
            print("  %-22s: %s" % (k, v))
        return 0

    status = dry_check(args.url)
    missing = [k for k in ("playwright", "chromium", "edge_tts", "ffmpeg") if not status[k]]
    if missing:
        print("Missing required tools for video render: %s" % ", ".join(missing), file=sys.stderr)
        return 2
    if not status["server_reachable"]:
        print("Dashboard not reachable at %s; start backend.app.server first" % args.url, file=sys.stderr)
        return 2

    out = args.output or (REPO_ROOT / "docs" / ("trailguard_demo_%s.mp4" % args.resolution))
    result = record_walkthrough(args.url, args.resolution, out)
    print("Recorded demo video: %s" % result)
    return 0


if __name__ == "__main__":
    sys.exit(main())
