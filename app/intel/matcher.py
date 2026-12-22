"""
CVE matcher and Correlation Engine V2 for AEGIS-Recon.

Matches discovered services against CVE data from NVD using a deterministic
5-level hierarchy with strict false-positive reduction:

1. Exact CPE match (concrete version match; skips range-bearing entries) -> HIGH
2. CPE version-range match (patch-suffix & pre-release aware)            -> HIGH
3. Vendor + Product + Version (word-boundary token match)                -> MEDIUM
4. Product + Version (word-boundary token match)                         -> MEDIUM
5. Product Only (word-boundary token match; hypothesis only)             -> LOW

Key accuracy & safety invariants:
- Mismatched concrete CPE versions NEVER produce a match (fixes legacy FP bug).
- When a CVE has vulnerable CPE entries for the service's vendor+product and
  ALL of them explicitly exclude the service's version, the CVE is suppressed
  instead of falling through to noisy keyword/text levels.
- Every vulnerability is evaluated independently at its highest matching level
  so one Level-1 hit never masks a distinct Level-2 hit.
- Distro packaging suffixes (e.g., `-3ubuntu5`, `Debian 8ubuntu1`) are stripped
  for upstream comparison while flagging possible backported patches.
- Every correlation result carries verification_required=True: a version match
  is NEVER a confirmed vulnerability.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from app.core.errors import IntelUnavailableError
from app.core.logging import get_logger
from app.intel.cache import cache_get, cache_get_stale, cache_set, get_cache_timestamp
from app.intel.kev import KEVCatalog, is_in_kev
from app.intel.match_result import MatchConfidence, MatchMethod, MatchResult
from app.intel.models import NormalizedService
from app.intel.nvd import (
    NVDVulnerability,
    search_cves_by_cpe,
    search_cves_by_keyword,
)

logger = get_logger(__name__)

# Matches distro packaging suffixes attached to upstream version strings
_DISTRO_SUFFIX_RE = re.compile(
    r"(?:-\d*(?:ubuntu|debian|el|fc|centos|rhel|deb|bpo|lts|suse|alpine).*|"
    r"\s+(?:ubuntu|debian|red\s*hat|centos|fedora|alpine).*)$",
    re.IGNORECASE,
)

# Pre-release identifiers ordered below stable releases
_PRERELEASE_ORDER = {
    "dev": -4,
    "alpha": -3,
    "a": -3,
    "beta": -2,
    "b": -2,
    "rc": -1,
    "pre": -1,
}

# Known CPE vendor alias normalization (Nmap vs NVD 2.0 dictionary)
_CPE_VENDOR_ALIASES: dict[tuple[str, str], tuple[str, str]] = {
    ("vsftpd", "vsftpd"): ("vsftpd_project", "vsftpd"),
}

_VERSION_TOKEN_RE = re.compile(
    r"(?P<nums>\d+(?:\.\d+)*)"
    r"(?:(?P<patch_kind>p)(?P<patch_num>\d+)|"
    r"[-._]?(?P<pre>dev|alpha|beta|rc|pre)[-_.]?(?P<pre_num>\d*)|"
    r"(?P<letter>[a-z]))?",
    re.IGNORECASE,
)

_MIN_PRODUCT_ONLY_LEN = 3


@dataclass
class CVEMatch:
    """A matched CVE with confidence metadata."""

    cve_id: str
    title: str = ""
    description: str = ""
    cvss_score: float | None = None
    cvss_vector: str | None = None
    severity: str = "unknown"
    confidence: str = "low"  # high, medium, low
    evidence_type: str = "hypothesis"  # external_intelligence or hypothesis
    evidence_detail: str = ""
    match_method: str = ""  # cpe_exact, cpe_range, keyword, product_only
    source: str = "NVD"
    source_url: str = ""
    references: list[str] = field(default_factory=list)
    has_exploit_ref: bool = False
    is_kev: bool = False
    kev_due_date: str = ""
    kev_detail: str = ""
    intel_timestamp: str = ""


# ─────────────────────────────────────────────────────────────────────────────
# Public API — live service matching (with NVD cache + KEV enrichment)
# ─────────────────────────────────────────────────────────────────────────────


def match_service_cves(
    product: str,
    version: str,
    cpe_list: list[str],
    *,
    api_key: str = "",
    rate_limit: int = 5,
    nvd_cache_ttl: int = 86400,
    kev_catalog: KEVCatalog | None = None,
) -> list[CVEMatch]:
    """
    Find CVEs matching a discovered service.

    Tries CPE-based matching first (including known NVD vendor aliases), then
    falls back to keyword search with strict version/token filtering.
    """
    matches: dict[str, CVEMatch] = {}

    # Strategy 1: CPE-based search (highest confidence)
    for cpe in cpe_list:
        cpe_matches = _search_by_cpe(
            cpe,
            product,
            version,
            api_key=api_key,
            rate_limit=rate_limit,
            cache_ttl=nvd_cache_ttl,
        )
        for m in cpe_matches:
            if m.cve_id not in matches or _confidence_rank(m.confidence) > _confidence_rank(
                matches[m.cve_id].confidence
            ):
                matches[m.cve_id] = m

    # Strategy 2: Keyword fallback (only if no CPE results and we have product+version)
    if not matches and product and version:
        try:
            keyword_matches = _search_by_keyword(
                product,
                version,
                api_key=api_key,
                rate_limit=rate_limit,
                cache_ttl=nvd_cache_ttl,
            )
        except IntelUnavailableError:
            logger.warning("keyword_search_unavailable", product=product, version=version)
            keyword_matches = []
        for m in keyword_matches:
            if m.cve_id not in matches:
                matches[m.cve_id] = m

    # Enrich with KEV data
    if kev_catalog:
        for cve_id, match in matches.items():
            kev_entry = is_in_kev(cve_id, kev_catalog)
            if kev_entry:
                match.is_kev = True
                match.kev_due_date = kev_entry.due_date
                match.kev_detail = (
                    f"Listed in CISA KEV catalog. "
                    f"Ransomware use: {kev_entry.known_ransomware_use}. "
                    f"Action: {kev_entry.required_action[:200]}"
                )
                if match.evidence_type == "hypothesis":
                    match.evidence_type = "external_intelligence"
                    match.evidence_detail += " Confirmed actively exploited (CISA KEV)."

    result = sorted(
        matches.values(),
        key=lambda m: (1 if m.is_kev else 0, m.cvss_score or 0.0),
        reverse=True,
    )

    logger.info(
        "cve_matching_complete",
        product=product,
        version=version,
        matches_found=len(result),
        kev_matches=sum(1 for m in result if m.is_kev),
    )

    return result


def _search_by_cpe(
    cpe: str,
    product: str,
    version: str,
    *,
    api_key: str,
    rate_limit: int,
    cache_ttl: int,
) -> list[CVEMatch]:
    """Search NVD by CPE (with alias check and caching) and filter out false positives."""
    cache_key = f"nvd:cpe:{cpe}"

    cached = cache_get(cache_key)
    if cached is not None:
        vulns = _deserialize_vulns(cached)
        intel_ts = get_cache_timestamp(cache_key) or ""
    else:
        try:
            vulns = search_cves_by_cpe(cpe, api_key=api_key, rate_limit=rate_limit)
            cache_set(cache_key, "nvd", _serialize_vulns(vulns), cache_ttl)
            intel_ts = datetime.now(UTC).isoformat()
        except IntelUnavailableError:
            stale_data, stale_ts = cache_get_stale(cache_key)
            if stale_data:
                logger.warning("nvd_using_stale_cache", cpe=cpe)
                vulns = _deserialize_vulns(stale_data)
                intel_ts = stale_ts or ""
            else:
                logger.warning("nvd_unavailable_no_cache", cpe=cpe)
                return []

    matches: list[CVEMatch] = []
    for vuln in vulns:
        assessment = _assess_cpe_confidence(cpe, version, vuln)
        if assessment is None:
            # Explicitly excluded by NVD vulnerable version/range criteria
            continue
        confidence, method, detail = assessment
        matches.append(
            CVEMatch(
                cve_id=vuln.cve_id,
                title=vuln.description[:200] if vuln.description else vuln.cve_id,
                description=vuln.description,
                cvss_score=vuln.cvss_v3_score
                if vuln.cvss_v3_score is not None
                else vuln.cvss_v2_score,
                cvss_vector=vuln.cvss_v3_vector,
                severity=vuln.severity,
                confidence=confidence,
                evidence_type="external_intelligence" if confidence == "high" else "hypothesis",
                evidence_detail=detail,
                match_method=method,
                source="NVD",
                source_url=vuln.source_url,
                references=vuln.references,
                has_exploit_ref=vuln.has_exploit_ref,
                intel_timestamp=intel_ts,
            )
        )

    return matches


def _search_by_keyword(
    product: str,
    version: str,
    *,
    api_key: str,
    rate_limit: int,
    cache_ttl: int,
) -> list[CVEMatch]:
    """Search NVD by keyword with caching and token-level filtering."""
    keyword = f"{product} {version}"
    cache_key = f"nvd:keyword:{keyword}"

    cached = cache_get(cache_key)
    if cached is not None:
        vulns = _deserialize_vulns(cached)
        intel_ts = get_cache_timestamp(cache_key) or ""
    else:
        try:
            vulns = search_cves_by_keyword(keyword, api_key=api_key, rate_limit=rate_limit)
            cache_set(cache_key, "nvd", _serialize_vulns(vulns), cache_ttl)
            intel_ts = datetime.now(UTC).isoformat()
        except IntelUnavailableError:
            stale_data, stale_ts = cache_get_stale(cache_key)
            if stale_data:
                vulns = _deserialize_vulns(stale_data)
                intel_ts = stale_ts or ""
            else:
                return []

    matches: list[CVEMatch] = []
    upstream_version, has_distro = _strip_distro_suffix(version)
    distro_note = (
        " Note: distro package suffix detected; verify backported patches." if has_distro else ""
    )

    for vuln in vulns:
        # Filter out keyword results that contradict structured CPE ranges
        if _explicitly_excluded_by_cpe(
            product=product,
            vendor="",
            service_cpe="",
            version=version,
            vuln=vuln,
        ):
            continue
        # Require product & version token presence in description or CPE criteria
        if not _text_contains_product_version(vuln.description, product, upstream_version):
            cpe_hit = any(
                _token_in_text(m.get("criteria", ""), product)
                and _version_in_text(m.get("criteria", ""), upstream_version)
                for m in vuln.cpe_matches
                if m.get("vulnerable", False)
            )
            if not cpe_hit:
                continue

        matches.append(
            CVEMatch(
                cve_id=vuln.cve_id,
                title=vuln.description[:200] if vuln.description else vuln.cve_id,
                description=vuln.description,
                cvss_score=vuln.cvss_v3_score
                if vuln.cvss_v3_score is not None
                else vuln.cvss_v2_score,
                cvss_vector=vuln.cvss_v3_vector,
                severity=vuln.severity,
                confidence="medium",
                evidence_type="hypothesis",
                evidence_detail=(
                    f"Keyword match for '{keyword}'. Version not confirmed against CPE ranges.{distro_note}"
                ),
                match_method="keyword",
                source="NVD",
                source_url=vuln.source_url,
                references=vuln.references,
                has_exploit_ref=vuln.has_exploit_ref,
                intel_timestamp=intel_ts,
            )
        )

    return matches


def _assess_cpe_confidence(
    cpe: str, version: str, vuln: NVDVulnerability
) -> tuple[str, str, str] | None:
    """
    Assess confidence that a CPE-returned CVE actually affects the given service version.

    Returns:
        (confidence, match_method, evidence_detail) or None if explicitly excluded.
    """
    upstream_ver, has_distro = _strip_distro_suffix(version or _parse_cpe_parts(cpe)["version"])
    distro_note = (
        " Distro packaging suffix detected — verify backported patches." if has_distro else ""
    )

    saw_matching_vp_criteria = False
    saw_decidable_constraint = False

    for match in vuln.cpe_matches:
        criteria = match.get("criteria", "")
        if not match.get("vulnerable", False):
            continue

        if not _cpe_vendor_product_match(cpe, criteria):
            continue
        saw_matching_vp_criteria = True

        v_start_inc = match.get("versionStartIncluding", "")
        v_start_exc = match.get("versionStartExcluding", "")
        v_end_inc = match.get("versionEndIncluding", "")
        v_end_exc = match.get("versionEndExcluding", "")
        has_range = any([v_start_inc, v_start_exc, v_end_inc, v_end_exc])

        if has_range:
            if upstream_ver:
                saw_decidable_constraint = True
                in_range = _check_version_range(
                    upstream_ver, v_start_inc, v_start_exc, v_end_inc, v_end_exc
                )
                if in_range is True:
                    range_desc = _describe_range(v_start_inc, v_start_exc, v_end_inc, v_end_exc)
                    return (
                        "high",
                        "cpe_range",
                        f"Version {upstream_ver} falls within affected range {range_desc} for {vuln.cve_id}.{distro_note}",
                    )
            continue

        crit_parts = _parse_cpe_parts(criteria)
        crit_ver = crit_parts["version"]
        if crit_ver and crit_ver not in ("*", "-"):
            saw_decidable_constraint = True
            if _cpe_matches_criteria(cpe, criteria):
                return (
                    "high",
                    "cpe_exact",
                    f"Exact CPE match: {cpe} matches {vuln.cve_id} affected configuration.{distro_note}",
                )
        elif _cpe_matches_criteria(cpe, criteria):
            # Wildcard version without range bounds: broad match (hypothesis only)
            return (
                "medium",
                "cpe_wildcard",
                f"CPE {cpe} matched wildcard criteria '{criteria}' without version bounds.{distro_note}",
            )

    # All matching vulnerable CPE entries had explicit version/range constraints
    # and NONE matched our version -> reject as false positive.
    if saw_matching_vp_criteria and saw_decidable_constraint:
        return None

    # No matching vulnerable criteria found at all (e.g., non-vulnerable/AND-only noise)
    if vuln.cpe_matches and not saw_matching_vp_criteria:
        return None

    return (
        "medium",
        "cpe_search",
        f"CPE-based search result. Service CPE {cpe} returned this CVE; version range not confirmed.{distro_note}",
    )


# ─────────────────────────────────────────────────────────────────────────────
# CPE parsing, alias normalization, and version comparison
# ─────────────────────────────────────────────────────────────────────────────


def _parse_cpe_parts(cpe: str) -> dict[str, str]:
    """
    Parse a CPE 2.2 URI or CPE 2.3 WFN into {type, vendor, product, version}.

    Handles missing fields and malformed inputs gracefully; never raises.
    """
    result = {"type": "", "vendor": "", "product": "", "version": ""}
    if not cpe:
        return result

    try:
        cpe_norm = cpe.strip()
        if cpe_norm.startswith("cpe:/"):
            parts = cpe_norm[len("cpe:/") :].split(":")
            if len(parts) >= 1:
                result["type"] = parts[0].lower()
            if len(parts) >= 2:
                result["vendor"] = parts[1].lower()
            if len(parts) >= 3:
                result["product"] = parts[2].lower()
            if len(parts) >= 4:
                ver = parts[3]
                result["version"] = "" if ver in ("*", "-") else ver
        elif cpe_norm.startswith("cpe:2.3:"):
            parts = cpe_norm.split(":")
            if len(parts) >= 3:
                result["type"] = parts[2].lower()
            if len(parts) >= 4:
                result["vendor"] = parts[3].lower()
            if len(parts) >= 5:
                result["product"] = parts[4].lower()
            if len(parts) >= 6:
                ver = parts[5]
                result["version"] = "" if ver in ("*", "-") else ver
    except Exception:
        logger.debug("cpe_parse_failed", cpe=cpe)

    return result


def _canonical_vendor_product(vendor: str, product: str) -> tuple[str, str]:
    """Normalize known Nmap-vs-NVD vendor/product aliases."""
    key = (vendor.lower(), product.lower())
    return _CPE_VENDOR_ALIASES.get(key, key)


def _strip_distro_suffix(version: str) -> tuple[str, bool]:
    """
    Strip Debian/Ubuntu/RHEL distro packaging suffix from a version string.

    Returns:
        (upstream_version, had_distro_suffix)
    """
    if not version:
        return "", False
    cleaned = version.strip()
    stripped = _DISTRO_SUFFIX_RE.sub("", cleaned).strip()
    if stripped and stripped != cleaned:
        return stripped, True
    return cleaned, False


def _cpe_vendor_product_match(svc_cpe: str, vuln_cpe: str) -> bool:
    """Return True if two CPE strings share compatible part type, vendor, and product."""
    s = _parse_cpe_parts(svc_cpe)
    v = _parse_cpe_parts(vuln_cpe)
    if not s["vendor"] or not v["vendor"] or not s["product"] or not v["product"]:
        return False
    # Prevent app CPE from matching OS/hardware CPE (unless type missing)
    if s["type"] and v["type"] and s["type"] != v["type"]:
        return False
    sv, sp = _canonical_vendor_product(s["vendor"], s["product"])
    vv, vp = _canonical_vendor_product(v["vendor"], v["product"])
    return sv == vv and sp == vp


def _versions_equal(svc_version: str, crit_version: str) -> bool:
    """Compare two concrete versions, honoring distro suffix stripping and letter patches."""
    if not svc_version or not crit_version:
        return False
    s_clean, _ = _strip_distro_suffix(svc_version)
    c_clean, _ = _strip_distro_suffix(crit_version)
    if s_clean.lower() == c_clean.lower():
        return True
    s_key = _parse_version_key(s_clean)
    c_key = _parse_version_key(c_clean)
    if s_key is not None and c_key is not None:
        return s_key == c_key
    return False


def _cpe_matches_criteria(service_cpe: str, criteria_cpe: str) -> bool:
    """
    Check if a service CPE matches a vulnerability criteria CPE.

    Strictly checks part type, vendor, product, AND version. If criteria_cpe
    specifies a concrete version, mismatched versions return False.
    """
    if not _cpe_vendor_product_match(service_cpe, criteria_cpe):
        return False
    s = _parse_cpe_parts(service_cpe)
    c = _parse_cpe_parts(criteria_cpe)
    if not c["version"]:
        # Criteria applies to all versions (wildcard)
        return True
    return _versions_equal(s["version"], c["version"])


def _cpe_exact_match(svc_cpe: str, vuln_cpe: str) -> bool:
    """Return True if two CPE strings match exactly (type, vendor, product, version)."""
    return _cpe_matches_criteria(svc_cpe, vuln_cpe)


def _parse_version_key(
    version: str,
) -> tuple[tuple[int, ...], int, int, int, int] | None:
    """
    Parse a version string into a comparable key preserving patch & pre-release ordering.

    Key tuple structure:
        (normalized_numeric_tuple, release_stage, pre_num, patch_num, letter_ord)

    Examples:
        "1.0.2k"  -> ((1, 0, 2, 0), 0, 0, 0, 11)
        "1.0.2u"  -> ((1, 0, 2, 0), 0, 0, 0, 21)   (> 1.0.2k!)
        "4.7p1"   -> ((4, 7, 0, 0), 0, 0, 1, 0)
        "4.7p2"   -> ((4, 7, 0, 0), 0, 0, 2, 0)    (> 4.7p1!)
        "2.4.0rc1"-> ((2, 4, 0, 0), -1, 1, 0, 0)
        "2.4.0"   -> ((2, 4, 0, 0), 0, 0, 0, 0)    (> 2.4.0rc1!)
        "7.2"     == "7.2.0"
    """
    if not version:
        return None
    cleaned, _ = _strip_distro_suffix(version)
    m = _VERSION_TOKEN_RE.match(cleaned.strip())
    if not m:
        return None

    nums = [int(p) for p in m.group("nums").split(".")[:4]]
    while len(nums) < 4:
        nums.append(0)

    stage = 0
    pre_num = 0
    patch_num = 0
    letter_ord = 0

    if m.group("pre"):
        stage = _PRERELEASE_ORDER.get(m.group("pre").lower(), -1)
        pre_num = int(m.group("pre_num")) if m.group("pre_num") else 0
    elif m.group("patch_num"):
        patch_num = int(m.group("patch_num"))
    elif m.group("letter"):
        letter_ord = ord(m.group("letter").lower()) - ord("a") + 1

    return (tuple(nums), stage, pre_num, patch_num, letter_ord)


def _parse_version_tuple(version: str) -> tuple[int, ...] | None:
    """Backward-compatible helper returning raw numeric version parts (up to 4)."""
    if not version:
        return None
    parts = re.findall(r"\d+", version)
    if not parts:
        return None
    try:
        return tuple(int(p) for p in parts[:4])
    except ValueError:
        return None


def _check_version_range(
    version: str,
    start_inc: str,
    start_exc: str,
    end_inc: str,
    end_exc: str,
) -> bool | None:
    """
    Check if a version falls within a specified range.

    Returns True if in range, False if outside, None if unable to compare.
    """
    try:
        v = _parse_version_key(version)
        if v is None:
            return None

        if start_inc:
            lower = _parse_version_key(start_inc)
            if lower is None:
                return None
            if v < lower:
                return False
        if start_exc:
            lower = _parse_version_key(start_exc)
            if lower is None:
                return None
            if v <= lower:
                return False
        if end_inc:
            upper = _parse_version_key(end_inc)
            if upper is None:
                return None
            if v > upper:
                return False
        if end_exc:
            upper = _parse_version_key(end_exc)
            if upper is None:
                return None
            if v >= upper:
                return False

        return True
    except Exception:
        return None


def _describe_range(start_inc: str, start_exc: str, end_inc: str, end_exc: str) -> str:
    """Create a human-readable version range description."""
    parts = []
    if start_inc:
        parts.append(f">= {start_inc}")
    if start_exc:
        parts.append(f"> {start_exc}")
    if end_inc:
        parts.append(f"<= {end_inc}")
    if end_exc:
        parts.append(f"< {end_exc}")
    return " and ".join(parts) if parts else "unspecified range"


def _confidence_rank(confidence: str) -> int:
    """Numeric rank for confidence comparison."""
    return {"high": 3, "medium": 2, "low": 1}.get(confidence.lower(), 0)


# ─────────────────────────────────────────────────────────────────────────────
# Word-boundary token matching helpers
# ─────────────────────────────────────────────────────────────────────────────


def _build_token_pattern(token: str) -> re.Pattern[str]:
    """
    Build a word-boundary regex for product/vendor tokens.

    Treats `_`, `-`, and whitespace interchangeably while preventing substring
    collisions (e.g., `ssh` will NOT match `openssh`).
    """
    parts = [re.escape(p) for p in re.split(r"[\s_\-]+", token.strip()) if p]
    if not parts:
        return re.compile(r"(?!x)x")
    body = r"[\s_\-]*".join(parts)
    return re.compile(rf"(?<![a-z0-9]){body}(?![a-z0-9])", re.IGNORECASE)


def _token_in_text(text: str, token: str) -> bool:
    if not text or not token or not token.strip():
        return False
    return bool(_build_token_pattern(token).search(text))


def _version_in_text(text: str, version: str) -> bool:
    """Check if an exact version token appears in text (prevents `1.2` matching `1.20`)."""
    if not text or not version:
        return False
    clean, _ = _strip_distro_suffix(version)
    pattern = re.compile(rf"(?<![0-9a-zA-Z.]){re.escape(clean)}(?![0-9a-zA-Z.])", re.IGNORECASE)
    return bool(pattern.search(text))


def _text_contains_product_version(text: str, product: str, version: str) -> bool:
    """Check if text contains both the product token and exact version token."""
    return _token_in_text(text, product) and _version_in_text(text, version)


def _explicitly_excluded_by_cpe(
    *,
    product: str,
    vendor: str,
    service_cpe: str,
    version: str,
    vuln: NVDVulnerability,
) -> bool:
    """
    Return True if vuln defines vulnerable CPE version/range constraints for this
    service's vendor/product and ALL of them explicitly exclude `version`.
    """
    if not version or not vuln.cpe_matches:
        return False
    upstream_ver, _ = _strip_distro_suffix(version)
    if not upstream_ver:
        return False

    saw_vp_match = False
    saw_decidable = False

    for cpe_match in vuln.cpe_matches:
        if not cpe_match.get("vulnerable", True):
            continue
        criteria = cpe_match.get("criteria", "")
        parts = _parse_cpe_parts(criteria)

        if service_cpe:
            vp_hit = _cpe_vendor_product_match(service_cpe, criteria)
        else:
            _, norm_p = _canonical_vendor_product(vendor, product)
            _, crit_p = _canonical_vendor_product(parts["vendor"], parts["product"])
            vp_hit = bool(norm_p and crit_p and norm_p == crit_p)

        if not vp_hit:
            continue
        saw_vp_match = True

        v_start_inc = cpe_match.get("versionStartIncluding", "")
        v_start_exc = cpe_match.get("versionStartExcluding", "")
        v_end_inc = cpe_match.get("versionEndIncluding", "")
        v_end_exc = cpe_match.get("versionEndExcluding", "")
        has_range = any([v_start_inc, v_start_exc, v_end_inc, v_end_exc])

        if has_range:
            saw_decidable = True
            if (
                _check_version_range(upstream_ver, v_start_inc, v_start_exc, v_end_inc, v_end_exc)
                is True
            ):
                return False
        elif parts["version"]:
            saw_decidable = True
            if _versions_equal(upstream_ver, parts["version"]):
                return False
        else:
            # Unbounded wildcard applies to all versions
            return False

    return saw_vp_match and saw_decidable


def _has_conflicting_cpe_metadata(
    *,
    service_cpe: str,
    vuln: NVDVulnerability,
) -> bool:
    """
    Return True when a vulnerability carries structured CPE metadata referencing
    the service's vendor/product ONLY as non-vulnerable (`vulnerable=False`) or
    under a different CPE part type (e.g., OS `o` vs application `a`).
    """
    if not service_cpe or not vuln.cpe_matches:
        return False
    svc_parts = _parse_cpe_parts(service_cpe)
    if not svc_parts["vendor"] or not svc_parts["product"]:
        return False
    sv, sp = _canonical_vendor_product(svc_parts["vendor"], svc_parts["product"])

    saw_vulnerable_compatible = False
    saw_nonvuln_or_type_mismatch = False

    for cpe_match in vuln.cpe_matches:
        criteria = cpe_match.get("criteria", "")
        c_parts = _parse_cpe_parts(criteria)
        if not c_parts["vendor"] or not c_parts["product"]:
            continue
        cv, cp = _canonical_vendor_product(c_parts["vendor"], c_parts["product"])
        if sv != cv or sp != cp:
            continue
        type_matches = not (
            svc_parts["type"] and c_parts["type"] and svc_parts["type"] != c_parts["type"]
        )
        if cpe_match.get("vulnerable", True) and type_matches:
            saw_vulnerable_compatible = True
        else:
            saw_nonvuln_or_type_mismatch = True

    return saw_nonvuln_or_type_mismatch and not saw_vulnerable_compatible


def _description_has_contradicting_version(description: str, upstream_ver: str) -> bool:
    """
    Return True if description cites concrete dotted version numbers (e.g., 8.0.33)
    none of which match `upstream_ver` (prevents Level-5 product_only FPs when the
    service version IS known).
    """
    if not description or not upstream_ver:
        return False
    cited = re.findall(r"\b\d+\.\d+(?:\.\d+)*(?:[a-z]\d*|\w)?\b", description)
    if not cited:
        return False
    return not any(_versions_equal(upstream_ver, v) for v in cited)


# ─────────────────────────────────────────────────────────────────────────────
# Correlation Engine V2 — per-CVE deterministic 5-level hierarchy
# ─────────────────────────────────────────────────────────────────────────────


def correlate_service(
    service: NormalizedService,
    nvd_vulns: list[NVDVulnerability],
) -> list[MatchResult]:
    """
    Correlate a NormalizedService against a list of NVDVulnerability records.

    Evaluates EACH vulnerability independently across the 5-level hierarchy,
    selecting the highest-confidence matching level per CVE (so one Level-1 hit
    never hides a separate Level-2 CVE). Suppresses CVEs whose structured CPE
    configurations explicitly exclude the detected service version.
    """
    if not nvd_vulns:
        return []

    results: list[MatchResult] = []
    all_service_cpes = [c for c in ([service.cpe] + service.extra_cpes) if c]
    upstream_ver, has_distro = _strip_distro_suffix(service.version)
    distro_note = (
        " Distro packaging suffix detected — verify backported patches." if has_distro else ""
    )

    for vuln in nvd_vulns:
        match = _correlate_single_vuln(
            service,
            vuln,
            all_service_cpes=all_service_cpes,
            upstream_ver=upstream_ver,
            distro_note=distro_note,
        )
        if match is not None:
            results.append(match)

    return results


def _correlate_single_vuln(
    service: NormalizedService,
    vuln: NVDVulnerability,
    *,
    all_service_cpes: list[str],
    upstream_ver: str,
    distro_note: str,
) -> MatchResult | None:
    """Evaluate a single vulnerability against the 5-level matching hierarchy."""
    # Level 1: CPE Exact (skip entries with versionStart*/versionEnd* range bounds)
    if all_service_cpes:
        for cpe_match in vuln.cpe_matches:
            if not cpe_match.get("vulnerable", True):
                continue
            has_range = any(
                cpe_match.get(k, "")
                for k in (
                    "versionStartIncluding",
                    "versionStartExcluding",
                    "versionEndIncluding",
                    "versionEndExcluding",
                )
            )
            if has_range:
                continue
            criteria = cpe_match.get("criteria", "")
            for svc_cpe in all_service_cpes:
                if _cpe_exact_match(svc_cpe, criteria):
                    svc_parts = _parse_cpe_parts(svc_cpe)
                    return MatchResult(
                        cve_id=vuln.cve_id,
                        match_method=MatchMethod.CPE_EXACT,
                        matched_vendor=svc_parts["vendor"],
                        matched_product=svc_parts["product"],
                        matched_version=service.version,
                        matched_cpe=svc_cpe,
                        confidence=MatchConfidence.HIGH,
                        evidence=[
                            f"Service CPE '{svc_cpe}' matches affected configuration '{criteria}' in {vuln.cve_id}.{distro_note}",
                        ],
                        reason=(
                            f"Exact CPE match: {svc_cpe} found in {vuln.cve_id} "
                            f"affected configuration list.{distro_note}"
                        ),
                        verification_required=True,
                    )

    # Level 2: CPE Version Range
    if all_service_cpes and upstream_ver:
        for cpe_match in vuln.cpe_matches:
            if not cpe_match.get("vulnerable", True):
                continue
            criteria = cpe_match.get("criteria", "")
            v_start_inc = cpe_match.get("versionStartIncluding", "")
            v_start_exc = cpe_match.get("versionStartExcluding", "")
            v_end_inc = cpe_match.get("versionEndIncluding", "")
            v_end_exc = cpe_match.get("versionEndExcluding", "")
            if not any([v_start_inc, v_start_exc, v_end_inc, v_end_exc]):
                continue

            for svc_cpe in all_service_cpes:
                if not _cpe_vendor_product_match(svc_cpe, criteria):
                    continue
                if (
                    _check_version_range(
                        upstream_ver, v_start_inc, v_start_exc, v_end_inc, v_end_exc
                    )
                    is True
                ):
                    range_desc = _describe_range(v_start_inc, v_start_exc, v_end_inc, v_end_exc)
                    svc_parts = _parse_cpe_parts(svc_cpe)
                    return MatchResult(
                        cve_id=vuln.cve_id,
                        match_method=MatchMethod.CPE_VERSION_RANGE,
                        matched_vendor=svc_parts["vendor"],
                        matched_product=svc_parts["product"],
                        matched_version=service.version,
                        matched_cpe=svc_cpe,
                        confidence=MatchConfidence.HIGH,
                        evidence=[
                            f"Service CPE vendor/product matches '{criteria}'.",
                            f"Version {upstream_ver} falls within affected range {range_desc}.{distro_note}",
                        ],
                        reason=(
                            f"Matched {service.product} {service.version} against an NVD CPE "
                            f"affected-version range ({range_desc}) for {vuln.cve_id}.{distro_note}"
                        ),
                        verification_required=True,
                    )

    # Negative filters: if structured CPE entries explicitly exclude our version,
    # mark our product as non-vulnerable, or mismatch part type (a vs o), NEVER
    # allow noisy description-based fallback levels to create a false positive.
    primary_cpe = all_service_cpes[0] if all_service_cpes else ""
    if _explicitly_excluded_by_cpe(
        product=service.product,
        vendor=service.vendor,
        service_cpe=primary_cpe,
        version=upstream_ver,
        vuln=vuln,
    ) or _has_conflicting_cpe_metadata(service_cpe=primary_cpe, vuln=vuln):
        return None

    # Level 3: Vendor + Product + Version (word-boundary match)
    if service.vendor and service.product and upstream_ver:
        vendor_match = _token_in_text(vuln.description, service.vendor)
        product_match = _token_in_text(vuln.description, service.product)
        version_match = _version_in_text(vuln.description, upstream_ver)

        cpe_vendor_product = any(
            cpe_match.get("vulnerable", True)
            and _parse_cpe_parts(cpe_match.get("criteria", ""))["vendor"] == service.vendor.lower()
            and _parse_cpe_parts(cpe_match.get("criteria", ""))["product"]
            == service.product.lower()
            for cpe_match in vuln.cpe_matches
        )

        if (vendor_match or cpe_vendor_product) and product_match and version_match:
            return MatchResult(
                cve_id=vuln.cve_id,
                match_method=MatchMethod.VENDOR_PRODUCT_VERSION,
                matched_vendor=service.vendor,
                matched_product=service.product,
                matched_version=service.version,
                matched_cpe=service.cpe,
                confidence=MatchConfidence.MEDIUM,
                evidence=[
                    f"Vendor '{service.vendor}' found in CVE data.",
                    f"Product '{service.product}' found in CVE data.",
                    f"Version '{upstream_ver}' found in CVE description.{distro_note}",
                ],
                reason=(
                    f"Vendor '{service.vendor}', product '{service.product}', and "
                    f"version '{upstream_ver}' all match {vuln.cve_id}. "
                    f"Manual verification required.{distro_note}"
                ),
                verification_required=True,
            )

    # Level 4: Product + Version (word-boundary match)
    if service.product and upstream_ver:
        if _text_contains_product_version(vuln.description, service.product, upstream_ver):
            return MatchResult(
                cve_id=vuln.cve_id,
                match_method=MatchMethod.PRODUCT_VERSION,
                matched_vendor="",
                matched_product=service.product,
                matched_version=service.version,
                matched_cpe=service.cpe,
                confidence=MatchConfidence.MEDIUM,
                evidence=[
                    f"Product '{service.product}' and version '{upstream_ver}' "
                    f"both appear in {vuln.cve_id} description.{distro_note}",
                ],
                reason=(
                    f"Product '{service.product}' and version '{upstream_ver}' "
                    f"found in {vuln.cve_id} description. Vendor not confirmed. "
                    f"Manual verification required.{distro_note}"
                ),
                verification_required=True,
            )

    # Level 5: Product Only (word-boundary match; ignore ultra-short generic tokens)
    # Skip when we know the service version AND the CVE description explicitly cites
    # different concrete version(s) — avoids turning version mismatches into FPs.
    if service.product and len(service.product.strip()) >= _MIN_PRODUCT_ONLY_LEN:
        if upstream_ver and _description_has_contradicting_version(vuln.description, upstream_ver):
            return None
        product_in_desc = _token_in_text(vuln.description, service.product)
        in_cpe = any(
            cpe_match.get("vulnerable", True)
            and _token_in_text(cpe_match.get("criteria", ""), service.product)
            for cpe_match in vuln.cpe_matches
        )
        if product_in_desc or in_cpe:
            return MatchResult(
                cve_id=vuln.cve_id,
                match_method=MatchMethod.PRODUCT_ONLY,
                matched_vendor="",
                matched_product=service.product,
                matched_version="",
                matched_cpe=service.cpe,
                confidence=MatchConfidence.LOW,
                evidence=[
                    f"Product name '{service.product}' found in {vuln.cve_id} data.",
                    "Version not confirmed — treat as hypothesis only.",
                ],
                reason=(
                    f"Product name '{service.product}' appears in {vuln.cve_id} data "
                    f"but version could not be matched. Low-confidence hypothesis. "
                    f"Manual verification required."
                ),
                verification_required=True,
            )

    return None


def _serialize_vulns(vulns: list[NVDVulnerability]) -> str:
    """Serialize NVDVulnerability list to JSON for caching."""
    return json.dumps(
        [
            {
                "cve_id": v.cve_id,
                "description": v.description,
                "cvss_v3_score": v.cvss_v3_score,
                "cvss_v3_vector": v.cvss_v3_vector,
                "cvss_v2_score": v.cvss_v2_score,
                "severity": v.severity,
                "published": v.published,
                "modified": v.modified,
                "references": v.references,
                "reference_tags": v.reference_tags,
                "cpe_matches": v.cpe_matches,
                "weaknesses": v.weaknesses,
                "source_url": v.source_url,
                "has_exploit_ref": v.has_exploit_ref,
            }
            for v in vulns
        ]
    )


def _deserialize_vulns(data: str) -> list[NVDVulnerability]:
    """Deserialize cached JSON back to NVDVulnerability list."""
    items: list[dict[str, Any]] = json.loads(data)
    return [
        NVDVulnerability(
            cve_id=item["cve_id"],
            description=item.get("description", ""),
            cvss_v3_score=item.get("cvss_v3_score"),
            cvss_v3_vector=item.get("cvss_v3_vector"),
            cvss_v2_score=item.get("cvss_v2_score"),
            severity=item.get("severity", "unknown"),
            published=item.get("published", ""),
            modified=item.get("modified", ""),
            references=item.get("references", []),
            reference_tags=item.get("reference_tags", []),
            cpe_matches=item.get("cpe_matches", []),
            weaknesses=item.get("weaknesses", []),
            source_url=item.get("source_url", ""),
            has_exploit_ref=bool(item.get("has_exploit_ref", False)),
        )
        for item in items
    ]
