"""Hardened offline packet-sandbox supervisor for Zeek and Suricata.

Security invariants:
- ZERO shell=True calls; explicit argument lists only.
- Starts each parser in its own process group (`start_new_session=True`) and
  terminates the entire group on timeout so no orphan child processes survive.
- Minimal controlled environment (no inherited app/DB/JWT secrets).
- Sequential execution in BOTH mode (respects constrained edge RAM/CPU).
- Treats input manifest and capture strictly as untrusted read-only inputs.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import signal
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path

_SAFE_ID_RE = re.compile(r"^[a-fA-F0-9-]{36}$")
_SAFE_PCAP_RE = re.compile(r"^[a-zA-Z0-9._-]+\.(pcap|pcapng)$")
_ALLOWED_MODES = frozenset({"ZEEK", "SURICATA", "BOTH"})
SPOOL_PROTOCOL_VERSION = "spool_v1"
HEARTBEAT_FILENAME = ".supervisor_heartbeat.json"
_STOP_DAEMON = False


def _atomic_write_json(target: Path, payload: dict) -> None:
    """Write JSON atomically using sibling .tmp file + flush + fsync + os.replace."""
    data = json.dumps(payload, indent=2).encode("utf-8")
    tmp = target.parent / f".{target.name}.{os.getpid()}.tmp"
    try:
        with open(tmp, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, target)
    except Exception:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _write_heartbeat(spool_out: Path) -> None:
    spool_out.mkdir(parents=True, exist_ok=True)
    _atomic_write_json(
        spool_out / HEARTBEAT_FILENAME,
        {
            "protocol_version": SPOOL_PROTOCOL_VERSION,
            "pid": os.getpid(),
            "ts_utc": datetime.now(UTC).isoformat(),
        },
    )

DEFAULT_SPOOL_IN = Path("/spool/in")
DEFAULT_SPOOL_OUT = Path("/spool/out")
DEFAULT_ZEEK_POLICY = Path("/app/zeek/offline.zeek")
DEFAULT_SURICATA_CFG = Path("/app/suricata/suricata-offline.yaml")
DEFAULT_SURICATA_RULES = Path("/etc/suricata/rules/local-mvp.rules")


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while chunk := fh.read(65_536):
            h.update(chunk)
    return h.hexdigest()


def _dir_size_bytes(path: Path) -> int:
    total = 0
    for p in path.rglob("*"):
        if p.is_file() and not p.is_symlink():
            total += p.stat().st_size
    return total


def _controlled_env() -> dict[str, str]:
    return {
        "PATH": "/usr/local/bin:/usr/bin:/bin:/opt/zeek/bin",
        "HOME": "/tmp",
        "TMPDIR": "/tmp",
        "LC_ALL": "C.UTF-8",
    }


def run_bounded_command(
    args: list[str],
    *,
    cwd: Path,
    timeout_seconds: int,
) -> tuple[int, str]:
    """Run an explicit argument list without shell=True, killing process group on timeout."""
    proc = subprocess.Popen(
        args,
        cwd=str(cwd),
        env=_controlled_env(),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        start_new_session=(os.name != "nt"),
        text=True,
    )
    try:
        _stdout, stderr = proc.communicate(timeout=timeout_seconds)
        return proc.returncode, (stderr or "")[:1000]
    except subprocess.TimeoutExpired:
        if os.name != "nt":
            try:
                os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
            except ProcessLookupError:
                pass
        else:
            proc.kill()
        proc.wait(timeout=5)
        return 124, f"Parser exceeded timeout ({timeout_seconds}s); process group terminated"


def _detect_version(cmd: list[str]) -> str | None:
    try:
        res = subprocess.run(
            cmd,
            env=_controlled_env(),
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        out = (res.stdout or res.stderr or "").strip()
        return out.splitlines()[0][:120] if out else None
    except (OSError, subprocess.SubprocessError):
        return None


def _validate_manifest(manifest_path: Path, expected_job_id: str) -> dict:
    if manifest_path.is_symlink() or not manifest_path.is_file():
        raise ValueError("Manifest missing or is a symlink")
    if manifest_path.stat().st_size > 65_536:
        raise ValueError("Manifest exceeds 64 KiB bound")
    doc = json.loads(manifest_path.read_text(encoding="utf-8"))
    if doc.get("sandbox_job_id") != expected_job_id:
        raise ValueError("Manifest sandbox_job_id mismatch")
    mode = doc.get("engine_mode")
    if mode not in _ALLOWED_MODES:
        raise ValueError(f"Unsupported engine_mode: {mode}")
    proto = doc.get("protocol_version", SPOOL_PROTOCOL_VERSION)
    if proto != SPOOL_PROTOCOL_VERSION:
        raise ValueError(f"Unsupported protocol_version: {proto}")
    name = doc.get("input_filename", "")
    if not _SAFE_PCAP_RE.match(name) or ".." in name or "/" in name or "\\" in name:
        raise ValueError("Invalid input_filename in manifest")
    return doc


def execute_sandbox_job(
    sandbox_job_id: str,
    *,
    spool_in: Path = DEFAULT_SPOOL_IN,
    spool_out: Path = DEFAULT_SPOOL_OUT,
    zeek_policy: Path = DEFAULT_ZEEK_POLICY,
    suricata_cfg: Path = DEFAULT_SURICATA_CFG,
    suricata_rules: Path = DEFAULT_SURICATA_RULES,
) -> int:
    if not _SAFE_ID_RE.match(sandbox_job_id):
        print(json.dumps({"status": "error", "reason": "invalid_sandbox_job_id"}), file=sys.stderr)
        return 2

    started = datetime.now(UTC).isoformat()
    out_dir = spool_out / sandbox_job_id
    out_dir.mkdir(parents=True, exist_ok=True)
    status_path = out_dir / "status.json"

    try:
        manifest = _validate_manifest(spool_in / f"{sandbox_job_id}.manifest.json", sandbox_job_id)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        doc = {
            "sandbox_job_id": sandbox_job_id,
            "input_sha256": "",
            "status": "failed",
            "exit_code": 2,
            "failure_reason": f"invalid_manifest: {exc}",
            "started_at_utc": started,
            "completed_at_utc": datetime.now(UTC).isoformat(),
        }
        _atomic_write_json(status_path, doc)
        return 2

    input_path = spool_in / manifest["input_filename"]
    if input_path.is_symlink() or not input_path.is_file():
        return _write_fail(status_path, manifest, started, 3, "input_missing_or_symlink")

    actual_sha = _sha256_file(input_path)
    if actual_sha != manifest.get("input_sha256"):
        return _write_fail(status_path, manifest, started, 3, "input_sha256_mismatch")

    mode = manifest["engine_mode"]
    timeout_sec = int(manifest.get("timeout_seconds", 120))
    max_out_bytes = int(manifest.get("max_output_bytes", 524_288_000))
    versions: list[str] = []
    exit_code = 0
    failure_reason: str | None = None

    # Sequential execution in BOTH mode to respect constrained host memory/CPU
    if mode in {"ZEEK", "BOTH"}:
        zeek_out = out_dir / "zeek"
        zeek_out.mkdir(parents=True, exist_ok=True)
        zver = _detect_version(["zeek", "--version"])
        if not zver:
            return _write_fail(status_path, manifest, started, 127, "zeek_binary_unavailable")
        versions.append(zver)
        rc, err = run_bounded_command(
            [
                "zeek",
                "-C",
                "-r",
                str(input_path),
                str(zeek_policy),
                f"Log::default_logdir={zeek_out}",
            ],
            cwd=zeek_out,
            timeout_seconds=timeout_sec,
        )
        if rc != 0:
            exit_code = rc
            failure_reason = f"zeek_exit_{rc}: {err}"

    if exit_code == 0 and mode in {"SURICATA", "BOTH"}:
        suri_out = out_dir / "suricata"
        suri_out.mkdir(parents=True, exist_ok=True)
        if not suricata_rules.is_file():
            return _write_fail(status_path, manifest, started, 4, "suricata_ruleset_missing")
        sver = _detect_version(["suricata", "-V"])
        if not sver:
            return _write_fail(status_path, manifest, started, 127, "suricata_binary_unavailable")
        versions.append(sver)
        rc, err = run_bounded_command(
            [
                "suricata",
                "-c",
                str(suricata_cfg),
                "-r",
                str(input_path),
                "-l",
                str(suri_out),
                "--runmode",
                "single",
            ],
            cwd=suri_out,
            timeout_seconds=timeout_sec,
        )
        if rc != 0:
            exit_code = rc
            failure_reason = f"suricata_exit_{rc}: {err}"

    if exit_code == 0 and _dir_size_bytes(out_dir) > max_out_bytes:
        return _write_fail(status_path, manifest, started, 122, "output_size_limit_exceeded")

    status_doc = {
        "protocol_version": SPOOL_PROTOCOL_VERSION,
        "sandbox_job_id": sandbox_job_id,
        "input_sha256": actual_sha,
        "engine_mode": mode,
        "engine_version": " | ".join(versions) if versions else None,
        "ruleset_version": manifest.get("ruleset_version"),
        "status": "completed" if exit_code == 0 else "failed",
        "exit_code": exit_code,
        "failure_reason": failure_reason,
        "started_at_utc": started,
        "completed_at_utc": datetime.now(UTC).isoformat(),
    }
    _atomic_write_json(status_path, status_doc)
    return exit_code


def _write_fail(
    status_path: Path,
    manifest: dict,
    started: str,
    code: int,
    reason: str,
) -> int:
    doc = {
        "protocol_version": SPOOL_PROTOCOL_VERSION,
        "sandbox_job_id": manifest["sandbox_job_id"],
        "input_sha256": manifest.get("input_sha256", ""),
        "engine_mode": manifest.get("engine_mode"),
        "engine_version": None,
        "ruleset_version": manifest.get("ruleset_version"),
        "status": "failed",
        "exit_code": code,
        "failure_reason": reason,
        "started_at_utc": started,
        "completed_at_utc": datetime.now(UTC).isoformat(),
    }
    _atomic_write_json(status_path, doc)
    return code


def _handle_stop(_signum: int, _frame) -> None:
    global _STOP_DAEMON
    _STOP_DAEMON = True


def run_daemon(
    *,
    spool_in: Path = DEFAULT_SPOOL_IN,
    spool_out: Path = DEFAULT_SPOOL_OUT,
    poll_seconds: float = 1.0,
    max_iterations: int | None = None,
    zeek_policy: Path = DEFAULT_ZEEK_POLICY,
    suricata_cfg: Path = DEFAULT_SURICATA_CFG,
    suricata_rules: Path = DEFAULT_SURICATA_RULES,
) -> int:
    """Poll read-only spool_in sequentially and publish atomic results to spool_out."""
    import time

    global _STOP_DAEMON
    _STOP_DAEMON = False
    signal.signal(signal.SIGINT, _handle_stop)
    signal.signal(signal.SIGTERM, _handle_stop)

    seen: set[str] = set()
    iters = 0
    _write_heartbeat(spool_out)

    while not _STOP_DAEMON:
        iters += 1
        _write_heartbeat(spool_out)
        if spool_in.is_dir():
            for entry in sorted(spool_in.iterdir()):
                if _STOP_DAEMON:
                    break
                if entry.is_symlink() or not entry.is_file():
                    continue
                if entry.name.startswith(".") or not entry.name.endswith(".manifest.json"):
                    continue
                jid = entry.name[: -len(".manifest.json")]
                if not _SAFE_ID_RE.match(jid) or jid in seen:
                    continue
                if (spool_out / jid / "status.json").is_file():
                    seen.add(jid)
                    continue
                seen.add(jid)
                execute_sandbox_job(
                    jid,
                    spool_in=spool_in,
                    spool_out=spool_out,
                    zeek_policy=zeek_policy,
                    suricata_cfg=suricata_cfg,
                    suricata_rules=suricata_rules,
                )
                _write_heartbeat(spool_out)

        if max_iterations is not None and iters >= max_iterations:
            break
        time.sleep(max(0.1, poll_seconds))
    return 0


def main() -> None:
    if len(sys.argv) >= 2 and sys.argv[1] == "--daemon":
        import argparse

        parser = argparse.ArgumentParser(prog="supervisor.py --daemon")
        parser.add_argument("--daemon", action="store_true")
        parser.add_argument("--poll-seconds", type=float, default=1.0)
        parser.add_argument("--spool-in", type=Path, default=DEFAULT_SPOOL_IN)
        parser.add_argument("--spool-out", type=Path, default=DEFAULT_SPOOL_OUT)
        args = parser.parse_args()
        sys.exit(
            run_daemon(
                spool_in=args.spool_in,
                spool_out=args.spool_out,
                poll_seconds=args.poll_seconds,
            )
        )
    if len(sys.argv) != 2:
        print("Usage: supervisor.py <sandbox_job_uuid> | --daemon [--poll-seconds N]", file=sys.stderr)
        sys.exit(2)
    sys.exit(execute_sandbox_job(sys.argv[1]))


if __name__ == "__main__":
    main()
