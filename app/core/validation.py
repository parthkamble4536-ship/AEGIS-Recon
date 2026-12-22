"""
Target validation and allowlist enforcement for AEGIS-Recon.

This module is the FIRST security boundary: no input reaches the scanner
without passing through these validators. Every target, port, and profile
is checked against strict rules and the allowlist.

Design decisions:
- Allowlist is loaded from YAML at startup/request time, never from user input.
- IP validation & allowlist matching use canonical stdlib ipaddress objects
  (eliminates string-encoding mismatches and IPv4-mapped IPv6 bypasses).
- Hostnames are validated against a strict RFC-style pattern (no wildcards, no URLs).
- Cloud metadata (169.254.0.0/16), unspecified (0.0.0.0/::), and multicast targets
  are rejected even if a broad CIDR is misconfigured.
- Shell metacharacters are rejected before any other check.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from app.core.errors import AllowlistError, AllowlistLoadError, ValidationError
from app.core.logging import get_logger

logger = get_logger(__name__)

# Characters that must NEVER appear in any user-supplied target string.
DANGEROUS_CHARS = set(";|&`$(){}[]!#><\\\"'^%")

# Hostname pattern: labels separated by dots, each 1-63 chars, alphanumeric + hyphens.
_HOSTNAME_RE = re.compile(r"^(?!-)[a-zA-Z0-9-]{1,63}(?<!-)(\.[a-zA-Z0-9-]{1,63})*$")

# Maximum target string length (DNS max hostname length)
MAX_TARGET_LENGTH = 253

# Always-prohibited special networks (cloud metadata / link-local / unspecified / multicast)
_LINK_LOCAL_V4 = ipaddress.ip_network("169.254.0.0/16")
_METADATA_V6 = ipaddress.ip_network("fe80::/10")

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address


def _canonicalize_ip(addr: IPAddress) -> IPAddress:
    """Unwrap IPv4-mapped IPv6 addresses (e.g., ::ffff:192.168.56.101 -> 192.168.56.101)."""
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return addr.ipv4_mapped
    return addr


@dataclass(frozen=True)
class AllowlistEntry:
    """A single entry in the target allowlist."""

    entry_type: str  # "ip", "cidr", "hostname"
    value: str
    description: str = ""
    network: ipaddress.IPv4Network | ipaddress.IPv6Network | None = field(default=None, repr=False)


@dataclass
class Allowlist:
    """Loaded allowlist configuration."""

    entries: list[AllowlistEntry] = field(default_factory=list)
    allowed_profiles: list[str] = field(default_factory=lambda: ["quick", "standard", "thorough"])
    max_concurrent_scans: int = 2

    @classmethod
    def from_yaml(cls, path: Path) -> Allowlist:
        """Load and validate an allowlist from a YAML file."""
        if not path.exists():
            raise AllowlistLoadError(
                f"Allowlist file not found: {path}",
                detail="Create config/allowlist.yaml with your authorized targets.",
            )

        try:
            with open(path, encoding="utf-8") as f:
                data = yaml.safe_load(f)
        except yaml.YAMLError as e:
            raise AllowlistLoadError(
                f"Failed to parse allowlist YAML: {e}",
                detail="Check config/allowlist.yaml syntax.",
            ) from e

        if not isinstance(data, dict):
            raise AllowlistLoadError("Allowlist YAML must be a mapping at the top level.")

        entries: list[AllowlistEntry] = []
        for item in data.get("targets", []) or []:
            if not isinstance(item, dict):
                continue

            desc = str(item.get("description", ""))

            if "ip" in item:
                ip_str = str(item["ip"]).strip()
                try:
                    parsed_ip = _canonicalize_ip(ipaddress.ip_address(ip_str))
                except ValueError as e:
                    raise AllowlistLoadError(f"Invalid IP in allowlist: {ip_str}") from e
                entries.append(AllowlistEntry("ip", str(parsed_ip), desc))

            elif "cidr" in item:
                cidr_str = str(item["cidr"]).strip()
                try:
                    network = ipaddress.ip_network(cidr_str, strict=False)
                except ValueError as e:
                    raise AllowlistLoadError(f"Invalid CIDR in allowlist: {cidr_str}") from e
                entries.append(AllowlistEntry("cidr", str(network), desc, network=network))

            elif "hostname" in item:
                hostname = str(item["hostname"]).strip().lower()
                if not _HOSTNAME_RE.match(hostname):
                    raise AllowlistLoadError(f"Invalid hostname in allowlist: {hostname}")
                entries.append(AllowlistEntry("hostname", hostname, desc))

        allowed_profiles = data.get("allowed_profiles", ["quick", "standard", "thorough"])
        if not isinstance(allowed_profiles, list) or not allowed_profiles:
            raise AllowlistLoadError("allowed_profiles must be a non-empty list.")

        raw_max_conc = data.get("max_concurrent_scans", 2)
        try:
            max_concurrent = int(raw_max_conc)
        except (TypeError, ValueError) as e:
            raise AllowlistLoadError(f"Invalid max_concurrent_scans: {raw_max_conc}") from e
        if max_concurrent < 1:
            raise AllowlistLoadError("max_concurrent_scans must be >= 1.")

        logger.info(
            "allowlist_loaded",
            entry_count=len(entries),
            profiles=allowed_profiles,
            max_concurrent_scans=max_concurrent,
        )

        return cls(
            entries=entries,
            allowed_profiles=[str(p).strip().lower() for p in allowed_profiles],
            max_concurrent_scans=max_concurrent,
        )


def validate_target(target: str, allowlist: Allowlist) -> str:
    """
    Validate and authorize a scan target.

    Checks in order:
    1. Not empty, not too long
    2. No dangerous shell metacharacters or whitespace control chars
    3. Valid IP address, CIDR range, or hostname format
    4. Target is explicitly authorized in the allowlist (raises AllowlistError)
    5. Target is not a prohibited special address (metadata/unspecified/multicast)
    """
    if not target or not target.strip():
        raise ValidationError("Target must not be empty.")

    target = target.strip()

    if len(target) > MAX_TARGET_LENGTH:
        raise ValidationError(f"Target too long ({len(target)} chars, max {MAX_TARGET_LENGTH}).")

    found_dangerous = DANGEROUS_CHARS.intersection(target)
    if found_dangerous or any(c.isspace() for c in target):
        logger.warning(
            "dangerous_chars_in_target",
            target_preview=target[:20],
            chars=sorted(found_dangerous),
        )
        raise ValidationError(
            "Target contains invalid characters.",
            detail=f"Characters not allowed: {sorted(found_dangerous) or ['whitespace']}",
        )

    target_type = _classify_target(target)
    _check_allowlist(target, target_type, allowlist)
    _check_prohibited_special_target(target, target_type)

    logger.info("target_validated", target=target, target_type=target_type)
    return target


def _classify_target(target: str) -> str:
    """Determine if target is an IP, CIDR, or hostname and validate format."""
    try:
        ipaddress.ip_address(target)
        return "ip"
    except ValueError:
        pass

    if "/" in target:
        try:
            network = ipaddress.ip_network(target, strict=False)
            min_prefix = 24 if network.version == 4 else 120
            if network.prefixlen < min_prefix:
                raise ValidationError(
                    f"CIDR range too broad: /{network.prefixlen}. Minimum prefix is /{min_prefix}.",
                    detail=f"Narrow your scan scope to a /{min_prefix} or smaller.",
                )
            return "cidr"
        except ValueError:
            raise ValidationError(f"Invalid CIDR notation: {target}")

    target_lower = target.lower()
    if _HOSTNAME_RE.match(target_lower):
        if target_lower in ("localhost", "127.0.0.1") or target_lower.endswith(".localhost"):
            raise ValidationError("Cannot scan localhost.")
        return "hostname"

    raise ValidationError(f"Target '{target}' is not a valid IP address, CIDR range, or hostname.")


def _check_prohibited_special_target(target: str, target_type: str) -> None:
    """
    Block cloud metadata, link-local, unspecified, and multicast targets even if
    accidentally covered by a misconfigured allowlist CIDR.
    """
    if target_type == "ip":
        addr = _canonicalize_ip(ipaddress.ip_address(target))
        if addr.is_unspecified or addr.is_multicast:
            raise ValidationError(f"Scanning special address '{target}' is not allowed.")
        if (isinstance(addr, ipaddress.IPv4Address) and addr in _LINK_LOCAL_V4) or (
            isinstance(addr, ipaddress.IPv6Address) and addr in _METADATA_V6
        ):
            raise ValidationError(
                f"Scanning link-local / cloud metadata address '{target}' is forbidden."
            )
    elif target_type == "cidr":
        net = ipaddress.ip_network(target, strict=False)
        if net.is_unspecified or net.is_multicast:
            raise ValidationError(f"Scanning special subnet '{target}' is not allowed.")
        if (isinstance(net, ipaddress.IPv4Network) and net.overlaps(_LINK_LOCAL_V4)) or (
            isinstance(net, ipaddress.IPv6Network) and net.overlaps(_METADATA_V6)
        ):
            raise ValidationError(
                f"Scanning link-local / cloud metadata subnet '{target}' is forbidden."
            )


def _check_allowlist(target: str, target_type: str, allowlist: Allowlist) -> None:
    """Verify the target is authorized in the allowlist using canonical IP comparison."""
    if not allowlist.entries:
        raise AllowlistError(
            "Allowlist is empty — no targets are authorized.",
            detail="Add targets to config/allowlist.yaml.",
        )

    target_lower = target.lower()

    for entry in allowlist.entries:
        if target_type == "ip" and entry.entry_type == "ip":
            try:
                t_ip = _canonicalize_ip(ipaddress.ip_address(target))
                e_ip = _canonicalize_ip(ipaddress.ip_address(entry.value))
                if t_ip == e_ip:
                    return
            except ValueError:
                continue

        elif target_type == "ip" and entry.entry_type == "cidr":
            if entry.network is not None:
                try:
                    t_ip = _canonicalize_ip(ipaddress.ip_address(target))
                    if t_ip.version == entry.network.version and t_ip in entry.network:
                        return
                except ValueError:
                    continue

        elif target_type == "cidr" and entry.entry_type == "cidr":
            if entry.network is not None:
                try:
                    target_net = ipaddress.ip_network(target, strict=False)
                    if (
                        target_net.version == entry.network.version
                        and target_net.subnet_of(entry.network)  # type: ignore[arg-type]
                    ):
                        return
                except (ValueError, TypeError):
                    continue

        elif target_type == "hostname" and entry.entry_type == "hostname":
            if target_lower == entry.value:
                return

    raise AllowlistError(
        f"Target '{target}' is not in the allowlist.",
        detail="Add this target to config/allowlist.yaml if you are authorized to scan it.",
    )


def validate_ports(ports: str | None) -> str | None:
    """Validate a port specification string (e.g., '22,80,443', '1-1024', 'T:80,U:53')."""
    if ports is None:
        return None

    ports = ports.strip()
    if not ports:
        return None

    if not re.match(r"^[TU:,\d\-\s]+$", ports):
        raise ValidationError(
            "Port specification contains invalid characters.",
            detail="Use formats like '22,80,443' or '1-1024' or 'T:80,U:53'.",
        )

    clean = re.sub(r"[TU]:", "", ports)
    raw_parts = clean.split(",")
    if not any(p.strip() for p in raw_parts):
        raise ValidationError("Port specification must include at least one valid port.")

    for part in raw_parts:
        part = part.strip()
        if not part:
            raise ValidationError(
                "Port specification contains empty entry.",
                detail="Avoid leading, trailing, or consecutive commas.",
            )
        if "-" in part:
            bounds = part.split("-")
            if len(bounds) != 2 or not bounds[0].strip() or not bounds[1].strip():
                raise ValidationError(f"Invalid port range: {part}")
            try:
                low, high = int(bounds[0]), int(bounds[1])
            except ValueError:
                raise ValidationError(f"Invalid port range: {part}")
            if not (1 <= low <= 65535 and 1 <= high <= 65535 and low <= high):
                raise ValidationError(f"Port range out of bounds: {part}")
        else:
            try:
                port = int(part)
            except ValueError:
                raise ValidationError(f"Invalid port number: {part}")
            if not 1 <= port <= 65535:
                raise ValidationError(f"Port out of range: {port}")

    return ports


def validate_profile(profile: str, allowlist: Allowlist) -> str:
    """Validate a scan profile name against allowed profiles."""
    profile = profile.strip().lower()

    if not profile:
        raise ValidationError("Scan profile must not be empty.")

    if DANGEROUS_CHARS.intersection(profile):
        raise ValidationError("Profile name contains invalid characters.")

    if profile not in allowlist.allowed_profiles:
        raise ValidationError(
            f"Profile '{profile}' is not allowed.",
            detail=f"Allowed profiles: {', '.join(allowlist.allowed_profiles)}",
        )

    return profile
