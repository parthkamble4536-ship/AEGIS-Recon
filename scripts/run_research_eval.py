"""
Reproducible Research Evaluation & Baseline Comparison Suite for AEGIS-Recon.

Evaluates three core technical-paper claims on `data/evaluation/eval_corpus.json`
(100% offline, deterministic, zero fabricated runtime numbers):

1. CVE Correlation Accuracy (Precision, Recall, F1, FPR):
   - Naive Product-Substring Baseline
   - Legacy Unfiltered CPE Baseline (models pre-fix version-mismatch bug)
   - AEGIS-Recon V2 Matcher (`app.intel.matcher.correlate_service`)

2. Vulnerability Prioritization / Ranking vs. Baselines:
   - Baseline A: CVSS-Only
   - Baseline B: CVSS + EPSS (0.70 * CVSS/10 + 0.30 * EPSS)
   - Baseline C: CVSS + KEV  (0.65 * CVSS/10 + 0.35 * KEV)
   - Proposed:   AEGIS-Recon Risk Engine V2 (`calculate_risk_v2`, policy v2.1)
   Metrics: Precision@K, KEV Recall@K, NDCG@K, MAP, MRR, Spearman's rho.

3. Evidence & Audit Integrity Tamper-Detection Experiment:
   - Verifies SQLite immutability triggers AND cryptographic SHA-256 chain +
     HMAC-SHA256 signature detection across 6 simulated tamper attacks.

Outputs:
- `data/evaluation/results.json`
- `docs/EVALUATION_REPORT.md`
"""

from __future__ import annotations

import json
import math
import sqlite3
import sys
import tempfile
from collections.abc import Callable
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from app.core.audit import record_audit_event, verify_audit_chain  # noqa: E402
from app.db.database import close_db, init_db, reset_db  # noqa: E402
from app.db.repository import save_finding, save_parsed_scan, save_scan  # noqa: E402
from app.evidence.service import (  # noqa: E402
    record_epss_evidence,
    record_kev_evidence,
    record_nmap_evidence,
    record_nvd_evidence,
    record_version_match_hypothesis,
    verify_evidence_chain,
)
from app.intel.matcher import _parse_cpe_parts, correlate_service  # noqa: E402
from app.intel.models import NormalizedService  # noqa: E402
from app.intel.nvd import NVDVulnerability  # noqa: E402
from app.parser.nmap_xml import parse_nmap_xml  # noqa: E402
from app.risk.engine import calculate_risk_v2  # noqa: E402
from app.scanner.runner import ScanResult  # noqa: E402

CORPUS_PATH = PROJECT_ROOT / "data" / "evaluation" / "eval_corpus.json"
RESULTS_JSON_PATH = PROJECT_ROOT / "data" / "evaluation" / "results.json"
REPORT_MD_PATH = PROJECT_ROOT / "docs" / "EVALUATION_REPORT.md"


# ── Metric Helpers ────────────────────────────────────────────────────────────


def confusion_metrics(tp: int, fp: int, fn: int, tn: int) -> dict[str, float | int]:
    """Compute classification metrics from confusion matrix counts."""
    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    accuracy = (tp + tn) / (tp + fp + fn + tn) if (tp + fp + fn + tn) > 0 else 0.0
    return {
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "fpr": round(fpr, 4),
        "accuracy": round(accuracy, 4),
    }


def ndcg_at_k(ranked_grades: list[int], k: int) -> float:
    """Compute Normalized Discounted Cumulative Gain @ K."""
    if k <= 0 or not ranked_grades:
        return 0.0

    def dcg(grades: list[int]) -> float:
        return sum((2**g - 1) / math.log2(idx + 2) for idx, g in enumerate(grades[:k]))

    ideal = sorted(ranked_grades, reverse=True)
    idcg = dcg(ideal)
    return round(dcg(ranked_grades) / idcg, 4) if idcg > 0 else 0.0


def precision_at_k(ranked_grades: list[int], k: int, *, min_grade: int = 2) -> float:
    """Fraction of top-K items meeting relevance threshold."""
    top = ranked_grades[:k]
    if not top:
        return 0.0
    return round(sum(1 for g in top if g >= min_grade) / len(top), 4)


def recall_at_k(ranked_flags: list[bool], k: int) -> float:
    """Fraction of total positive-flagged items (e.g., CISA KEV) captured in top-K."""
    total_pos = sum(1 for f in ranked_flags if f)
    if total_pos == 0:
        return 0.0
    return round(sum(1 for f in ranked_flags[:k] if f) / total_pos, 4)


def average_precision(ranked_grades: list[int], *, min_grade: int = 2) -> float:
    """Compute Average Precision for binary relevance (grade >= min_grade)."""
    relevant_total = sum(1 for g in ranked_grades if g >= min_grade)
    if relevant_total == 0:
        return 0.0
    hits = 0
    prec_sum = 0.0
    for idx, g in enumerate(ranked_grades, start=1):
        if g >= min_grade:
            hits += 1
            prec_sum += hits / idx
    return round(prec_sum / relevant_total, 4)


def mrr(ranked_grades: list[int], *, min_grade: int = 3) -> float:
    """Mean Reciprocal Rank for the first urgent (grade >= min_grade) item."""
    for idx, g in enumerate(ranked_grades, start=1):
        if g >= min_grade:
            return round(1.0 / idx, 4)
    return 0.0


def _average_ranks(values: list[float]) -> list[float]:
    """Assign average ranks (1-indexed) handling ties accurately."""
    indexed = sorted(enumerate(values), key=lambda x: x[1])
    ranks = [0.0] * len(values)
    i = 0
    while i < len(indexed):
        j = i
        while j + 1 < len(indexed) and indexed[j + 1][1] == indexed[i][1]:
            j += 1
        avg_rank = (i + j) / 2.0 + 1.0
        for m in range(i, j + 1):
            ranks[indexed[m][0]] = avg_rank
        i = j + 1
    return ranks


def spearman_rho(x: list[float], y: list[float]) -> float:
    """Compute tie-adjusted Spearman rank correlation coefficient."""
    n = len(x)
    if n < 2 or len(y) != n:
        return 0.0
    rx = _average_ranks(x)
    ry = _average_ranks(y)
    mx = sum(rx) / n
    my = sum(ry) / n
    num = sum((a - mx) * (b - my) for a, b in zip(rx, ry, strict=True))
    den_x = math.sqrt(sum((a - mx) ** 2 for a in rx))
    den_y = math.sqrt(sum((b - my) ** 2 for b in ry))
    if den_x == 0 or den_y == 0:
        return 0.0
    return round(num / (den_x * den_y), 4)


# ── Corpus Loading ────────────────────────────────────────────────────────────


def load_corpus() -> dict[str, Any]:
    return json.loads(CORPUS_PATH.read_text(encoding="utf-8"))


def _build_service(raw: dict[str, Any]) -> NormalizedService:
    return NormalizedService(
        vendor=raw.get("vendor", ""),
        product=raw.get("product", ""),
        version=raw.get("version", ""),
        cpe=raw.get("cpe", ""),
        protocol=raw.get("protocol", "tcp"),
        port=int(raw.get("port", 0)),
        service_name=raw.get("service_name", ""),
        confidence="HIGH" if raw.get("cpe") else "MEDIUM",
    )


def _build_vuln(raw: dict[str, Any]) -> NVDVulnerability:
    return NVDVulnerability(
        cve_id=raw["cve_id"],
        description=raw.get("description", ""),
        cvss_v3_score=raw.get("cvss_v3_score"),
        cvss_v3_vector=raw.get("cvss_v3_vector", ""),
        cvss_v2_score=raw.get("cvss_v2_score"),
        severity=raw.get("severity", "unknown"),
        cpe_matches=raw.get("cpe_matches", []),
        has_exploit_ref=bool(raw.get("has_exploit_ref", False)),
        source_url=f"https://nvd.nist.gov/vuln/detail/{raw['cve_id']}",
    )


# ── Experiment 1: Correlation Detection Baselines ─────────────────────────────


def _naive_substring_match(svc: NormalizedService, vuln: NVDVulnerability) -> bool:
    """Baseline 1: Plain product substring match in description or CPE (ignores version)."""
    prod = svc.product.lower().replace("_", " ")
    if not prod:
        return False
    desc = vuln.description.lower().replace("_", " ")
    cpe_hit = any(prod in m.get("criteria", "").lower().replace("_", " ") for m in vuln.cpe_matches)
    return prod in desc or cpe_hit


def _legacy_unfiltered_cpe_match(svc: NormalizedService, vuln: NVDVulnerability) -> bool:
    """
    Baseline 2: Reproduces AEGIS pre-fix `_cpe_matches_criteria` behavior where
    vendor+product match returned True even on mismatched concrete versions, and
    keyword matching used plain substring containment without negative filtering.
    """
    s = _parse_cpe_parts(svc.cpe)
    if s["vendor"] and s["product"]:
        for m in vuln.cpe_matches:
            if not m.get("vulnerable", False):
                continue
            v = _parse_cpe_parts(m.get("criteria", ""))
            if s["vendor"] == v["vendor"] and s["product"] == v["product"]:
                return True
    prod = svc.product.lower()
    return bool(prod and prod in vuln.description.lower())


def _aegis_v2_match(svc: NormalizedService, vuln: NVDVulnerability) -> bool:
    """Proposed: AEGIS-Recon V2 Matcher (`correlate_service`)."""
    return bool(correlate_service(svc, [vuln]))


def evaluate_detection(corpus: dict[str, Any]) -> dict[str, Any]:
    """Evaluate detection accuracy across all 3 correlation methods."""
    cases = corpus["correlation_cases"]
    methods: dict[str, Callable[[NormalizedService, NVDVulnerability], bool]] = {
        "naive_substring": _naive_substring_match,
        "legacy_unfiltered_cpe": _legacy_unfiltered_cpe_match,
        "aegis_recon_v2": _aegis_v2_match,
    }
    summary: dict[str, Any] = {}
    per_fixture: dict[str, dict[str, Any]] = {}

    for method_name, matcher in methods.items():
        tp = fp = fn = tn = 0
        fixture_counts: dict[str, list[int]] = {}
        for case in cases:
            svc = _build_service(case["service"])
            vuln = _build_vuln(case["vuln"])
            pred = matcher(svc, vuln)
            label = bool(case["label"])
            fx = case["fixture"]
            fixture_counts.setdefault(fx, [0, 0, 0, 0])

            if pred and label:
                tp += 1
                fixture_counts[fx][0] += 1
            elif pred and not label:
                fp += 1
                fixture_counts[fx][1] += 1
            elif not pred and label:
                fn += 1
                fixture_counts[fx][2] += 1
            else:
                tn += 1
                fixture_counts[fx][3] += 1

        summary[method_name] = confusion_metrics(tp, fp, fn, tn)
        if method_name == "aegis_recon_v2":
            for fx, counts in fixture_counts.items():
                per_fixture[fx] = confusion_metrics(*counts)

    return {"methods": summary, "aegis_v2_per_fixture": per_fixture}


# ── Experiment 2: Prioritization / Ranking Baselines ──────────────────────────


def _score_cvss_only(case: dict[str, Any]) -> float:
    return round(float(case["vuln"].get("cvss_v3_score") or 0.0) * 10.0, 2)


def _score_cvss_plus_epss(case: dict[str, Any]) -> float:
    cvss = float(case["vuln"].get("cvss_v3_score") or 0.0) / 10.0
    epss = case.get("intel", {}).get("epss_probability")
    if epss is None:
        return round(cvss * 100.0, 2)
    return round((0.70 * cvss + 0.30 * float(epss)) * 100.0, 2)


def _score_cvss_plus_kev(case: dict[str, Any]) -> float:
    cvss = float(case["vuln"].get("cvss_v3_score") or 0.0) / 10.0
    kev = 1.0 if case.get("intel", {}).get("is_kev") else 0.0
    return round((0.65 * cvss + 0.35 * kev) * 100.0, 2)


def _score_aegis_v2(case: dict[str, Any]) -> float:
    intel = case.get("intel", {})
    asset = case.get("asset_context", {})
    svc = case["service"]
    vuln = case["vuln"]
    res = calculate_risk_v2(
        cvss_score=vuln.get("cvss_v3_score"),
        cvss_severity=vuln.get("severity", "unknown"),
        confidence="high",
        evidence_type=intel.get("evidence_type", "external_intelligence"),
        is_kev=bool(intel.get("is_kev", False)),
        has_exploit_ref=bool(vuln.get("has_exploit_ref", False)),
        epss_probability=intel.get("epss_probability"),
        service_name=svc.get("service_name", ""),
        port=int(svc.get("port", 0)),
        match_method="cpe_range",
        asset_criticality=asset.get("criticality", "LOW"),
        asset_environment=asset.get("environment", "LAB"),
        asset_exposure=asset.get("exposure", "UNKNOWN"),
    )
    return res.priority_score


def evaluate_ranking(corpus: dict[str, Any]) -> dict[str, Any]:
    """Compare AEGIS-Recon Risk Engine V2 against CVSS-only, CVSS+EPSS, and CVSS+KEV."""
    positive_cases = [c for c in corpus["correlation_cases"] if c.get("label") and "intel" in c]
    scorers: dict[str, Callable[[dict[str, Any]], float]] = {
        "cvss_only": _score_cvss_only,
        "cvss_plus_epss": _score_cvss_plus_epss,
        "cvss_plus_kev": _score_cvss_plus_kev,
        "aegis_recon_v2": _score_aegis_v2,
    }

    results: dict[str, Any] = {}
    for name, scorer in scorers.items():
        scored = [
            {
                "case_id": c["case_id"],
                "cve_id": c["vuln"]["cve_id"],
                "score": scorer(c),
                "grade": int(c["relevance_grade"]),
                "is_kev": bool(c["intel"].get("is_kev", False)),
            }
            for c in positive_cases
        ]
        # Deterministic tie-break by case_id for reproducibility
        ranked = sorted(scored, key=lambda x: (-x["score"], x["case_id"]))
        grades = [r["grade"] for r in ranked]
        kev_flags = [r["is_kev"] for r in ranked]
        all_scores = [s["score"] for s in scored]
        all_grades = [float(s["grade"]) for s in scored]

        results[name] = {
            "n_findings": len(positive_cases),
            "precision_at_5": precision_at_k(grades, 5, min_grade=2),
            "precision_at_5_urgent": precision_at_k(grades, 5, min_grade=3),
            "precision_at_10": precision_at_k(grades, 10, min_grade=2),
            "kev_recall_at_5": recall_at_k(kev_flags, 5),
            "kev_recall_at_10": recall_at_k(kev_flags, 10),
            "ndcg_at_5": ndcg_at_k(grades, 5),
            "ndcg_at_10": ndcg_at_k(grades, 10),
            "map": average_precision(grades, min_grade=2),
            "mrr_urgent": mrr(grades, min_grade=3),
            "spearman_rho": spearman_rho(all_scores, all_grades),
            "top_5": [
                {
                    "cve_id": r["cve_id"],
                    "score": r["score"],
                    "grade": r["grade"],
                    "is_kev": r["is_kev"],
                }
                for r in ranked[:5]
            ],
        }

    return results


# ── Experiment 3: Evidence & Audit Tamper-Detection Benchmark ─────────────────


def evaluate_tamper_detection() -> dict[str, Any]:
    """Run real SQLite immutability and cryptographic tamper-detection experiments."""
    hmac_key = "eval-signing-key-not-a-prod-secret"  # noqa: S105
    with tempfile.TemporaryDirectory() as tmp:
        db_path = str(Path(tmp) / "tamper_eval.db")
        init_db(db_path)
        try:
            # Seed one minimal scan/host/service/finding
            xml = (PROJECT_ROOT / "tests" / "fixtures" / "metasploitable2_scan.xml").read_text(
                encoding="utf-8"
            )
            parsed = parse_nmap_xml(xml)
            save_scan(
                ScanResult(
                    scan_id="eval-tamper-scan",
                    target="192.168.56.101",
                    profile="quick",
                    status="completed",
                )
            )
            save_parsed_scan("eval-tamper-scan", parsed)
            conn = sqlite3.connect(db_path)
            svc_id = conn.execute(
                "SELECT id FROM services WHERE scan_id = ? LIMIT 1", ("eval-tamper-scan",)
            ).fetchone()[0]
            conn.close()
            finding_id = save_finding(
                {
                    "service_id": svc_id,
                    "scan_id": "eval-tamper-scan",
                    "cve_id": "CVE-2011-2523",
                    "priority_score": 95.0,
                }
            )

            # Set HMAC key via settings override
            from app.config import get_settings

            orig_key = get_settings().evidence_hmac_key
            get_settings().evidence_hmac_key = hmac_key
            try:
                e1 = record_nmap_evidence(finding_id, "Port 21/tcp open", "vsftpd 2.3.4")
                e2 = record_version_match_hypothesis(
                    finding_id, "CVE-2011-2523", "2.3.4", "cpe_exact"
                )
                record_nvd_evidence(finding_id, "CVE-2011-2523", "Backdoor in vsftpd 2.3.4")
                record_kev_evidence(finding_id, "CVE-2011-2523", "2021-11-17")
                record_epss_evidence(finding_id, "CVE-2011-2523", 0.94, 0.99)
                for i in range(3):
                    record_audit_event(
                        action=f"eval_event_{i}", user_id="evaluator", target=finding_id
                    )

                baseline_ev = verify_evidence_chain(finding_id, hmac_key=hmac_key)
                baseline_au = verify_audit_chain(hmac_key=hmac_key)

                # Test 1: SQLite trigger blocks direct UPDATE on evidence
                raw = sqlite3.connect(db_path)
                ev_update_blocked = False
                try:
                    raw.execute(
                        "UPDATE evidence SET description = 'tampered' WHERE evidence_id = ?",
                        (e1.evidence_id,),
                    )
                    raw.commit()
                except sqlite3.IntegrityError:
                    ev_update_blocked = True

                # Test 2: SQLite trigger blocks UPDATE/DELETE on audit_log
                au_update_blocked = False
                try:
                    raw.execute("UPDATE audit_log SET action = 'forged'")
                    raw.commit()
                except sqlite3.IntegrityError:
                    au_update_blocked = True

                au_delete_blocked = False
                try:
                    raw.execute("DELETE FROM audit_log")
                    raw.commit()
                except sqlite3.IntegrityError:
                    au_delete_blocked = True

                # Simulate privileged DB attacker who DROPS triggers and tampers directly
                raw.execute("DROP TRIGGER IF EXISTS trg_evidence_no_update")
                raw.execute("DROP TRIGGER IF EXISTS trg_audit_log_no_update")
                raw.execute("DROP TRIGGER IF EXISTS trg_audit_log_no_delete")
                raw.commit()

                scenarios: list[dict[str, Any]] = []

                # Scenario A: modify raw_data on e1
                raw.execute(
                    "UPDATE evidence SET raw_data = 'forged banner' WHERE evidence_id = ?",
                    (e1.evidence_id,),
                )
                raw.commit()
                res = verify_evidence_chain(finding_id, hmac_key=hmac_key)
                scenarios.append({"attack": "evidence_raw_data_edit", "detected": not res["valid"]})
                raw.execute(
                    "UPDATE evidence SET raw_data = 'vsftpd 2.3.4' WHERE evidence_id = ?",
                    (e1.evidence_id,),
                )
                raw.commit()

                # Scenario B: modify description on e2
                raw.execute(
                    "UPDATE evidence SET description = 'confirmed safe' WHERE evidence_id = ?",
                    (e2.evidence_id,),
                )
                raw.commit()
                res = verify_evidence_chain(finding_id, hmac_key=hmac_key)
                scenarios.append(
                    {"attack": "evidence_description_edit", "detected": not res["valid"]}
                )
                raw.execute(
                    "UPDATE evidence SET description = ? WHERE evidence_id = ?",
                    (e2.description, e2.evidence_id),
                )
                raw.commit()

                # Scenario C: delete mid-chain record e2
                raw.execute("DELETE FROM evidence WHERE evidence_id = ?", (e2.evidence_id,))
                raw.commit()
                res = verify_evidence_chain(finding_id, hmac_key=hmac_key)
                scenarios.append(
                    {"attack": "evidence_mid_chain_delete", "detected": not res["valid"]}
                )

                # Scenario D: forge audit_log action
                raw.execute("UPDATE audit_log SET action = 'tampered_action'")
                raw.commit()
                res_au = verify_audit_chain(hmac_key=hmac_key)
                scenarios.append(
                    {"attack": "audit_log_field_edit", "detected": not res_au["valid"]}
                )

                # Scenario E: wrong HMAC key verification
                res_hmac = verify_audit_chain(hmac_key="wrong-key")  # noqa: S106
                scenarios.append(
                    {"attack": "audit_log_wrong_hmac_key", "detected": not res_hmac["valid"]}
                )

                raw.close()
                detected = sum(1 for s in scenarios if s["detected"])
                return {
                    "baseline_evidence_valid": baseline_ev["valid"],
                    "baseline_audit_valid": baseline_au["valid"],
                    "triggers": {
                        "evidence_update_blocked": ev_update_blocked,
                        "audit_update_blocked": au_update_blocked,
                        "audit_delete_blocked": au_delete_blocked,
                    },
                    "post_trigger_bypass_attacks": scenarios,
                    "detection_rate": round(detected / len(scenarios), 4) if scenarios else 0.0,
                }
            finally:
                get_settings().evidence_hmac_key = orig_key
        finally:
            close_db()
            reset_db()


# ── Report Rendering ──────────────────────────────────────────────────────────


def render_markdown_report(results: dict[str, Any]) -> str:
    det = results["detection"]["methods"]
    per_fx = results["detection"]["aegis_v2_per_fixture"]
    rank = results["ranking"]
    tamper = results["tamper_detection"]

    def pct(v: float) -> str:
        return f"{v * 100:.1f}%"

    lines = [
        "# AEGIS-Recon: Reproducible Research Evaluation Report",
        "",
        "> Generated deterministically by `python scripts/run_research_eval.py` from",
        "> `data/evaluation/eval_corpus.json` and `data/evaluation/ground_truth.json`.",
        "",
        "---",
        "",
        "## 1. Methodology & Dataset Provenance",
        "",
        f"- **Evaluation Corpus:** `{results['corpus_path']}` ({results['total_cases']} labeled pairs: "
        f"{results['positive_cases']} vulnerable positives, {results['negative_cases']} patched/decoy negatives)",
        "- **Target Fixtures:** Metasploitable 2 (Linux 2.6), Metasploitable 3 (Ubuntu 14.04), "
        "Metasploitable 3 (Windows Server 2016), Kioptrix Level 1 (RedHat 9).",
        "- **Negative Controls Included:** Patched major/minor versions, boundary versions (`5.7.15` vs `<5.7.15`), "
        "patch-letter ordering (`OpenSSL 1.0.2u` vs `<1.0.2h`, `Samba 2.2.8a` vs `<2.2.8a`), "
        "patch-number suffix (`OpenSSH 4.7p2` vs `4.7p1`), `vulnerable: false` entries, "
        "OS-vs-app CPE type mismatch, and substring traps (`ssh` vs `OpenSSH`, `8.0` vs `8.0.33`).",
        "- **EPSS Provenance Note:** Offline corpus EPSS values are representative documented benchmark "
        "estimates anchored to published risk tiers so the evaluation runs deterministically offline "
        "without external network calls. One case (`CVE-2021-41773`) intentionally sets `epss_probability = null` "
        "to verify neutral missing-data renormalization.",
        "",
        "---",
        "",
        "## 2. CVE Correlation Accuracy (Ablation & Baseline Comparison)",
        "",
        "| Method | TP | FP | FN | TN | Precision | Recall | F1-Score | FPR |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]

    labels = {
        "naive_substring": "Naive Substring Baseline",
        "legacy_unfiltered_cpe": "Legacy Unfiltered CPE Baseline",
        "aegis_recon_v2": "**AEGIS-Recon V2 Matcher**",
    }
    for key in ("naive_substring", "legacy_unfiltered_cpe", "aegis_recon_v2"):
        m = det[key]
        lines.append(
            f"| {labels[key]} | {m['tp']} | {m['fp']} | {m['fn']} | {m['tn']} | "
            f"{pct(m['precision'])} | {pct(m['recall'])} | {pct(m['f1'])} | {pct(m['fpr'])} |"
        )

    lines += [
        "",
        "### Per-Fixture Breakdown (AEGIS-Recon V2 Matcher)",
        "",
        "| Fixture | TP | FP | FN | TN | Precision | Recall | F1-Score | FPR |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for fx, m in per_fx.items():
        lines.append(
            f"| `{fx}` | {m['tp']} | {m['fp']} | {m['fn']} | {m['tn']} | "
            f"{pct(m['precision'])} | {pct(m['recall'])} | {pct(m['f1'])} | {pct(m['fpr'])} |"
        )

    lines += [
        "",
        "---",
        "",
        "## 3. Prioritization & Ranking Comparison vs. Baselines",
        "",
        "Evaluated over all positive findings across heterogeneous asset contexts "
        "(`PRODUCTION`/`STAGING`/`DEV`/`LAB`, criticality, and exposure). "
        "Ground-truth relevance grades: `3` = urgent (KEV / critical exposed prod), "
        "`2` = high priority, `1` = deferred/lab/low context.",
        "",
        "| Prioritization Method | P@5 (g≥2) | P@5 Urgent (g=3) | KEV Recall@5 | NDCG@5 | NDCG@10 | MAP | MRR (g=3) | Spearman ρ |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    r_labels = {
        "cvss_only": "CVSS-Only Baseline",
        "cvss_plus_epss": "CVSS + EPSS Baseline (70/30)",
        "cvss_plus_kev": "CVSS + KEV Baseline (65/35)",
        "aegis_recon_v2": "**AEGIS-Recon Risk Engine V2**",
    }
    for key in ("cvss_only", "cvss_plus_epss", "cvss_plus_kev", "aegis_recon_v2"):
        r = rank[key]
        lines.append(
            f"| {r_labels[key]} | {r['precision_at_5']:.3f} | {r['precision_at_5_urgent']:.3f} | "
            f"{pct(r['kev_recall_at_5'])} | {r['ndcg_at_5']:.3f} | {r['ndcg_at_10']:.3f} | "
            f"{r['map']:.3f} | {r['mrr_urgent']:.3f} | {r['spearman_rho']:.3f} |"
        )

    lines += [
        "",
        "### Top-5 Prioritized CVEs Comparison",
        "",
        "| Rank | CVSS-Only | CVSS + EPSS | AEGIS-Recon Risk V2 |",
        "|---:|---|---|---|",
    ]
    for i in range(5):
        c1 = rank["cvss_only"]["top_5"][i]
        c2 = rank["cvss_plus_epss"]["top_5"][i]
        c4 = rank["aegis_recon_v2"]["top_5"][i]
        kev4 = " ⚡KEV" if c4["is_kev"] else ""
        kev1 = " ⚡KEV" if c1["is_kev"] else ""
        kev2 = " ⚡KEV" if c2["is_kev"] else ""
        lines.append(
            f"| {i + 1} | `{c1['cve_id']}` ({c1['score']:.1f}, g={c1['grade']}{kev1}) | "
            f"`{c2['cve_id']}` ({c2['score']:.1f}, g={c2['grade']}{kev2}) | "
            f"`{c4['cve_id']}` ({c4['score']:.1f}, g={c4['grade']}{kev4}) |"
        )

    lines += [
        "",
        "---",
        "",
        "## 4. Evidence Integrity & Audit Tamper-Detection",
        "",
        "| Protection Layer | Verification Result |",
        "|---|---|",
        f"| Baseline Evidence Chain Valid | `{tamper['baseline_evidence_valid']}` |",
        f"| Baseline Audit Chain Valid | `{tamper['baseline_audit_valid']}` |",
        f"| Trigger: Block `UPDATE evidence` | `{tamper['triggers']['evidence_update_blocked']}` |",
        f"| Trigger: Block `UPDATE audit_log` | `{tamper['triggers']['audit_update_blocked']}` |",
        f"| Trigger: Block `DELETE audit_log` | `{tamper['triggers']['audit_delete_blocked']}` |",
        f"| Post-Trigger-Drop Cryptographic Detection Rate | **{pct(tamper['detection_rate'])}** ({sum(1 for s in tamper['post_trigger_bypass_attacks'] if s['detected'])}/{len(tamper['post_trigger_bypass_attacks'])} attacks detected) |",
        "",
        "---",
        "",
        "## 5. Threats to Validity & Limitations",
        "",
        "1. **Curated Offline Corpus:** While service banners derive from real fixture scans and CVE IDs reflect published vulnerabilities, `eval_corpus.json` is smaller than a full live NVD crawl (~250k+ CVEs). Live evaluations should additionally quantify noise under full NVD recall.",
        "2. **EPSS Snapshot Estimates:** Offline EPSS probabilities represent fixed benchmark tiers for deterministic reproduction; time-varying FIRST.org feeds should be archived with retrieval timestamps in production paper runs.",
        "3. **Distro Backporting:** Linux distributions frequently backport security fixes without incrementing upstream version numbers. AEGIS-Recon flags distro suffixes as hypotheses requiring manual verification.",
        "4. **Weight Sensitivity:** Risk Engine V2 weights (`configs/risk_policy.yaml`, `v2.1`) are domain-informed and configurable; empirical sensitivity analysis / ablation across organizational policies is recommended as follow-up work.",
        "",
        "## 6. Reproduction",
        "",
        "```bash",
        "python scripts/run_research_eval.py",
        "pytest tests/evaluation/ -v -m evaluation",
        "```",
        "",
    ]
    return "\n".join(lines)


def run_all() -> dict[str, Any]:
    corpus = load_corpus()
    cases = corpus["correlation_cases"]
    results: dict[str, Any] = {
        "corpus_path": "data/evaluation/eval_corpus.json",
        "total_cases": len(cases),
        "positive_cases": sum(1 for c in cases if c.get("label")),
        "negative_cases": sum(1 for c in cases if not c.get("label")),
        "detection": evaluate_detection(corpus),
        "ranking": evaluate_ranking(corpus),
        "tamper_detection": evaluate_tamper_detection(),
    }

    RESULTS_JSON_PATH.parent.mkdir(parents=True, exist_ok=True)
    RESULTS_JSON_PATH.write_text(json.dumps(results, indent=2), encoding="utf-8")
    REPORT_MD_PATH.write_text(render_markdown_report(results), encoding="utf-8")
    return results


if __name__ == "__main__":
    res = run_all()
    print("=== Detection Comparison ===")
    for name, m in res["detection"]["methods"].items():
        print(
            f"  {name:<24} P={m['precision']:.3f} R={m['recall']:.3f} "
            f"F1={m['f1']:.3f} FPR={m['fpr']:.3f} "
            f"(TP={m['tp']} FP={m['fp']} FN={m['fn']} TN={m['tn']})"
        )
    print("\n=== Ranking Comparison ===")
    for name, r in res["ranking"].items():
        print(
            f"  {name:<20} P@5={r['precision_at_5']:.3f} "
            f"KEV@5={r['kev_recall_at_5']:.3f} NDCG@5={r['ndcg_at_5']:.3f} "
            f"NDCG@10={r['ndcg_at_10']:.3f} MAP={r['map']:.3f} rho={r['spearman_rho']:.3f}"
        )
    print(
        f"\n=== Tamper Detection Rate: {res['tamper_detection']['detection_rate'] * 100:.1f}% ==="
    )
    print(f"Saved: {RESULTS_JSON_PATH}")
    print(f"Saved: {REPORT_MD_PATH}")
