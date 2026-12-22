"""
Baseline comparison and ranking evaluation tests for AEGIS-Recon.

Verifies:
1. Metric calculations (precision, recall, F1, FPR, NDCG@K, P@K, MAP, MRR, Spearman rho).
2. AEGIS-Recon V2 matcher beats naive substring and legacy unfiltered CPE baselines.
3. AEGIS-Recon Risk Engine V2 beats CVSS-only and CVSS+EPSS baselines on
   heterogeneous asset contexts.
4. Evidence and audit tamper detection achieves 100% detection across simulated attacks.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(PROJECT_ROOT))

from scripts.run_research_eval import (  # noqa: E402
    average_precision,
    confusion_metrics,
    evaluate_detection,
    evaluate_ranking,
    evaluate_tamper_detection,
    load_corpus,
    mrr,
    ndcg_at_k,
    precision_at_k,
    recall_at_k,
    spearman_rho,
)

pytestmark = pytest.mark.evaluation


class TestMetricHelpers:
    def test_confusion_metrics(self) -> None:
        m = confusion_metrics(tp=8, fp=2, fn=2, tn=8)
        assert m["precision"] == pytest.approx(0.8)
        assert m["recall"] == pytest.approx(0.8)
        assert m["f1"] == pytest.approx(0.8)
        assert m["fpr"] == pytest.approx(0.2)
        assert m["accuracy"] == pytest.approx(0.8)

    def test_ndcg_perfect_and_reversed(self) -> None:
        assert ndcg_at_k([3, 3, 2, 1, 0], 5) == pytest.approx(1.0)
        assert ndcg_at_k([0, 1, 2, 3, 3], 5) < 0.6

    def test_precision_and_recall_at_k(self) -> None:
        assert precision_at_k([3, 2, 1, 2, 1], 5, min_grade=2) == pytest.approx(0.6)
        assert recall_at_k([True, False, True, False, True, True], 3) == pytest.approx(0.5)

    def test_map_and_mrr(self) -> None:
        assert average_precision([3, 2, 1, 0], min_grade=2) == pytest.approx(1.0)
        assert mrr([1, 2, 3, 1], min_grade=3) == pytest.approx(1 / 3, abs=0.001)

    def test_spearman_rho_monotonic(self) -> None:
        assert spearman_rho([10, 20, 30, 40], [1, 2, 3, 4]) == pytest.approx(1.0)
        assert spearman_rho([40, 30, 20, 10], [1, 2, 3, 4]) == pytest.approx(-1.0)


class TestBaselineComparisons:
    def test_detection_beats_baselines(self) -> None:
        corpus = load_corpus()
        res = evaluate_detection(corpus)["methods"]

        naive = res["naive_substring"]
        legacy = res["legacy_unfiltered_cpe"]
        v2 = res["aegis_recon_v2"]

        assert v2["f1"] > naive["f1"]
        assert v2["f1"] > legacy["f1"]
        assert v2["fpr"] < naive["fpr"]
        assert v2["fpr"] < legacy["fpr"]
        assert v2["recall"] >= 0.95

    def test_ranking_beats_cvss_only_and_cvss_epss(self) -> None:
        corpus = load_corpus()
        res = evaluate_ranking(corpus)

        cvss = res["cvss_only"]
        cvss_epss = res["cvss_plus_epss"]
        v2 = res["aegis_recon_v2"]

        assert v2["ndcg_at_10"] > cvss["ndcg_at_10"]
        assert v2["ndcg_at_10"] > cvss_epss["ndcg_at_10"]
        assert v2["kev_recall_at_5"] >= cvss_epss["kev_recall_at_5"]
        assert v2["kev_recall_at_5"] > cvss["kev_recall_at_5"]
        assert v2["spearman_rho"] > cvss["spearman_rho"]
        assert v2["spearman_rho"] > cvss_epss["spearman_rho"]

    def test_tamper_detection_all_caught(self) -> None:
        res = evaluate_tamper_detection()
        assert res["baseline_evidence_valid"] is True
        assert res["baseline_audit_valid"] is True
        assert all(res["triggers"].values())
        assert res["detection_rate"] == pytest.approx(1.0)
