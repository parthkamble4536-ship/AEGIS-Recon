"""
Nmap subprocess runner for AEGIS-Recon.

Security & reliability design:
- NEVER uses shell=True.
- Arguments come ONLY from validated profiles (frozen tuples) via resolve_profile_arguments().
- Target comes ONLY from the validator (allowlist-checked).
- Detects raw-socket privileges and safely downgrades -sS -> -sT (and drops -O)
  when running unprivileged (e.g., default non-root Docker container).
- Strips conflicting port flags (-p-, --top-ports) when custom ports are provided.
- Validates XML completeness (</nmaprun>) before marking non-zero exit scans completed.
- Never deletes a caller-supplied output_dir.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from app.core.errors import NmapNotFoundError, ScannerError
from app.core.logging import get_logger
from app.scanner.profiles import get_profile, resolve_profile_arguments

logger = get_logger(__name__)

_PRIV_ERROR_HINTS = (
    "requires root privileges",
    "you requested a scan type which requires root",
    "failed to open device",
    "cap_net_raw",
    "pcap_open_live",
)


@dataclass
class ScanResult:
    """Result of an Nmap scan execution."""

    scan_id: str
    target: str
    profile: str
    status: str  # "completed", "failed", "timeout"
    xml_output: str | None = None
    error_message: str | None = None
    start_time: datetime = field(default_factory=lambda: datetime.now(UTC))
    end_time: datetime | None = None
    nmap_version: str | None = None
    command_args: list[str] = field(default_factory=list)
    exit_code: int | None = None
    effective_mode: str = "syn_privileged"


def _resolve_nmap(nmap_path: str = "nmap") -> str | None:
    """Resolve nmap binary path, checking PATH and Windows default locations."""
    resolved = shutil.which(nmap_path)
    if resolved:
        return resolved
    if nmap_path == "nmap" and os.name == "nt":
        for candidate in (
            r"C:\Program Files (x86)\Nmap\nmap.exe",
            r"C:\Program Files\Nmap\nmap.exe",
        ):
            cand_resolved = shutil.which(candidate)
            if cand_resolved:
                return cand_resolved
    return None


def check_nmap(nmap_path: str = "nmap") -> str:
    """Verify that Nmap is installed and return its version string."""
    resolved = _resolve_nmap(nmap_path)
    if resolved is None:
        raise NmapNotFoundError(
            f"Nmap not found at '{nmap_path}'.",
            detail="Install Nmap: https://nmap.org/download.html",
        )

    try:
        result = subprocess.run(  # nosec B603
            [resolved, "--version"],
            capture_output=True,
            text=True,
            timeout=10,
            shell=False,
        )
        version_line = result.stdout.strip().split("\n")[0] if result.stdout else "unknown"
        logger.info("nmap_found", path=resolved, version=version_line)
        return version_line
    except subprocess.TimeoutExpired:
        raise NmapNotFoundError("Nmap --version timed out.")
    except OSError as e:
        raise NmapNotFoundError(f"Cannot execute Nmap: {e}")


def run_scan(
    target: str,
    profile_name: str,
    *,
    nmap_path: str = "nmap",
    timeout: int = 300,
    ports: str | None = None,
    output_dir: Path | None = None,
    unprivileged_fallback: bool = True,
) -> ScanResult:
    """
    Execute an Nmap scan against a validated target.

    IMPORTANT: Assumes `target`, `profile_name`, and `ports` have already passed
    validation and allowlist checks.
    """
    scan_id = str(uuid.uuid4())
    start_time = datetime.now(UTC)

    resolved_nmap = _resolve_nmap(nmap_path)
    if resolved_nmap is None:
        raise NmapNotFoundError(f"Nmap not found at '{nmap_path}'.")

    profile = get_profile(profile_name)
    if profile is None:
        raise ScannerError(f"Unknown scan profile: {profile_name}")

    created_temp_dir = output_dir is None
    if output_dir is None:
        output_dir = Path(tempfile.mkdtemp(prefix="aegis_scan_"))
    xml_path = output_dir / f"scan_{scan_id}.xml"

    profile_args, effective_mode = resolve_profile_arguments(
        profile,
        unprivileged_fallback=unprivileged_fallback,
        custom_ports=ports,
    )
    if effective_mode == "tcp_connect_unprivileged":
        logger.info(
            "scan_unprivileged_fallback",
            scan_id=scan_id,
            profile=profile_name,
            detail="Running TCP connect scan (-sT) without -O due to missing raw-socket privileges.",
        )

    cmd: list[str] = [resolved_nmap, *profile_args]
    if ports:
        cmd.extend(["-p", ports])
    cmd.extend(["-oX", str(xml_path)])
    cmd.append(target)

    logger.info(
        "scan_starting",
        scan_id=scan_id,
        target=target,
        profile=profile_name,
        effective_mode=effective_mode,
        timeout=timeout,
        command=cmd,
    )

    try:
        proc = subprocess.run(  # nosec B603
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            shell=False,
        )

        end_time = datetime.now(UTC)

        xml_content: str | None = None
        if xml_path.exists():
            xml_content = xml_path.read_text(encoding="utf-8")

        xml_complete = bool(xml_content and "</nmaprun>" in xml_content)

        if proc.returncode == 0:
            logger.info(
                "scan_completed",
                scan_id=scan_id,
                target=target,
                effective_mode=effective_mode,
                duration_s=(end_time - start_time).total_seconds(),
            )
            return ScanResult(
                scan_id=scan_id,
                target=target,
                profile=profile_name,
                status="completed",
                xml_output=xml_content,
                start_time=start_time,
                end_time=end_time,
                nmap_version=_extract_nmap_version(xml_content),
                command_args=cmd[1:],
                exit_code=0,
                effective_mode=effective_mode,
            )

        error_msg = (
            proc.stderr.strip() if proc.stderr else f"Nmap exited with code {proc.returncode}"
        )
        if any(hint in error_msg.lower() for hint in _PRIV_ERROR_HINTS):
            error_msg = (
                f"{error_msg} | Hint: Enable NMAP_UNPRIVILEGED_FALLBACK=true for non-root "
                f"TCP connect scanning (-sT), or grant CAP_NET_RAW/admin privileges."
            )
        logger.warning(
            "scan_non_zero_exit",
            scan_id=scan_id,
            exit_code=proc.returncode,
            stderr=error_msg[:500],
        )
        return ScanResult(
            scan_id=scan_id,
            target=target,
            profile=profile_name,
            status="completed" if xml_complete else "failed",
            xml_output=xml_content if xml_complete else None,
            error_message=error_msg,
            start_time=start_time,
            end_time=end_time,
            nmap_version=_extract_nmap_version(xml_content),
            command_args=cmd[1:],
            exit_code=proc.returncode,
            effective_mode=effective_mode,
        )

    except subprocess.TimeoutExpired:
        end_time = datetime.now(UTC)
        logger.error("scan_timeout", scan_id=scan_id, target=target, timeout=timeout)
        xml_content = None
        if xml_path.exists():
            try:
                xml_content = xml_path.read_text(encoding="utf-8")
            except Exception as e:
                logger.debug("partial_xml_read_failed", error=str(e))

        return ScanResult(
            scan_id=scan_id,
            target=target,
            profile=profile_name,
            status="timeout",
            xml_output=xml_content,
            error_message=f"Scan timed out after {timeout} seconds.",
            start_time=start_time,
            end_time=end_time,
            command_args=cmd[1:],
            effective_mode=effective_mode,
        )

    except OSError as e:
        raise ScannerError(
            f"Failed to execute Nmap: {e}",
            detail="Check that Nmap is installed and the path is correct.",
        ) from e

    finally:
        try:
            if xml_path.exists():
                xml_path.unlink()
            if (
                created_temp_dir
                and output_dir
                and output_dir.exists()
                and not any(output_dir.iterdir())
            ):
                output_dir.rmdir()
        except OSError:
            pass


def _extract_nmap_version(xml_content: str | None) -> str | None:
    """Extract Nmap version from XML output for reproducibility metadata."""
    if not xml_content:
        return None
    match = re.search(r'scanner="nmap"[^>]*version="([^"]+)"', xml_content)
    return match.group(1) if match else None
