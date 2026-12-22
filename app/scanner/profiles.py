"""
Fixed Nmap scan profiles for AEGIS-Recon.

Each profile defines a safe, pre-validated set of Nmap arguments.
Users select a profile name; they never supply raw Nmap flags.

Privilege reliability:
- Profiles default to `-sS` (SYN scan) when running with raw-socket privileges
  (root, CAP_NET_RAW on Linux, or Administrator on Windows).
- When running unprivileged (e.g., default non-root Docker container `USER aegis`),
  `resolve_profile_arguments()` automatically downgrades `-sS` -> `-sT`
  (TCP connect scan) and omits `-O` (OS detection requires raw sockets) so scans
  succeed reliably without forcing the container to run as root.
"""

from __future__ import annotations

import os
from dataclasses import dataclass


@dataclass(frozen=True)
class ScanProfile:
    """A fixed set of Nmap scan arguments."""

    name: str
    description: str
    arguments: tuple[str, ...]
    requires_privileged: bool = False
    time_factor: float = 1.0


QUICK = ScanProfile(
    name="quick",
    description="Fast TCP scan of top 100 ports with service version detection.",
    arguments=(
        "-sS",
        "-sV",
        "--top-ports",
        "100",
        "-T4",
        "--open",
        "--max-retries",
        "1",
        "--host-timeout",
        "60s",
    ),
    requires_privileged=True,
    time_factor=1.0,
)

STANDARD = ScanProfile(
    name="standard",
    description="TCP scan of top 1000 ports with version detection and default scripts.",
    arguments=(
        "-sS",
        "-sV",
        "-sC",
        "--top-ports",
        "1000",
        "-T3",
        "--open",
        "--max-retries",
        "2",
        "--host-timeout",
        "120s",
    ),
    requires_privileged=True,
    time_factor=3.0,
)

THOROUGH = ScanProfile(
    name="thorough",
    description="Full TCP port scan with version, OS detection (when privileged), and safe scripts.",
    arguments=(
        "-sS",
        "-sV",
        "-sC",
        "-O",
        "-p-",
        "-T3",
        "--open",
        "--max-retries",
        "3",
        "--host-timeout",
        "300s",
        "--version-intensity",
        "5",
    ),
    requires_privileged=True,
    time_factor=10.0,
)

PROFILES: dict[str, ScanProfile] = {
    "quick": QUICK,
    "standard": STANDARD,
    "thorough": THOROUGH,
}


def has_raw_socket_privileges() -> bool:
    """
    Detect whether the current process has privileges for raw-socket scans (-sS / -O).

    - POSIX (Linux/macOS): root (`geteuid() == 0`) or Linux `CAP_NET_RAW` (bit 13)
      in `/proc/self/status` `CapEff`.
    - Windows: administrator token check (`ctypes.windll.shell32.IsUserAnAdmin()`).
    """
    if hasattr(os, "geteuid"):
        try:
            if os.geteuid() == 0:
                return True
        except OSError:
            pass
        # Check Linux effective capabilities for CAP_NET_RAW (bit 13)
        try:
            with open("/proc/self/status", encoding="utf-8") as f:
                for line in f:
                    if line.startswith("CapEff:"):
                        cap_eff = int(line.split(":", 1)[1].strip(), 16)
                        return bool(cap_eff & (1 << 13))
        except OSError:
            pass
        return False

    if os.name == "nt":
        try:
            import ctypes

            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:  # noqa: BLE001
            return False

    return False


def resolve_profile_arguments(
    profile: ScanProfile,
    *,
    privileged: bool | None = None,
    unprivileged_fallback: bool = True,
    custom_ports: str | None = None,
) -> tuple[list[str], str]:
    """
    Resolve effective Nmap CLI arguments for a profile safely.

    - Downgrades `-sS` -> `-sT` and strips `-O` when unprivileged and fallback enabled.
    - Strips `-p-` and `--top-ports N` when custom `ports` are supplied (avoids
      Nmap's "Only one -p option allowed" error).

    Returns:
        (arg_list, effective_mode)
    """
    is_priv = has_raw_socket_privileges() if privileged is None else privileged
    args: list[str] = []
    mode = "syn_privileged" if is_priv else "unprivileged"

    raw_args = list(profile.arguments)
    i = 0
    while i < len(raw_args):
        arg = raw_args[i]

        # Strip conflicting port selection flags when caller specifies custom ports
        if custom_ports:
            if arg == "-p-":
                i += 1
                continue
            if arg == "--top-ports":
                i += 2  # skip flag + count value
                continue

        # Safe non-root fallback: replace SYN scan with TCP connect scan, omit -O
        if not is_priv and unprivileged_fallback:
            if arg == "-sS":
                args.append("-sT")
                mode = "tcp_connect_unprivileged"
                i += 1
                continue
            if arg == "-O":
                i += 1
                continue

        args.append(arg)
        i += 1

    return args, mode


def get_profile(name: str) -> ScanProfile | None:
    """Look up a scan profile by name (case-insensitive)."""
    return PROFILES.get(name.lower())
