# AEGIS-Recon: Reproducible Research Evaluation Report

> Generated deterministically by `python scripts/run_research_eval.py` from
> `data/evaluation/eval_corpus.json` and `data/evaluation/ground_truth.json`.

---

## 1. Methodology & Dataset Provenance

- **Evaluation Corpus:** `data/evaluation/eval_corpus.json` (38 labeled pairs: 23 vulnerable positives, 15 patched/decoy negatives)
- **Target Fixtures:** Metasploitable 2 (Linux 2.6), Metasploitable 3 (Ubuntu 14.04), Metasploitable 3 (Windows Server 2016), Kioptrix Level 1 (RedHat 9).
- **Negative Controls Included:** Patched major/minor versions, boundary versions (`5.7.15` vs `<5.7.15`), patch-letter ordering (`OpenSSL 1.0.2u` vs `<1.0.2h`, `Samba 2.2.8a` vs `<2.2.8a`), patch-number suffix (`OpenSSH 4.7p2` vs `4.7p1`), `vulnerable: false` entries, OS-vs-app CPE type mismatch, and substring traps (`ssh` vs `OpenSSH`, `8.0` vs `8.0.33`).
- **EPSS Provenance Note:** Offline corpus EPSS values are representative documented benchmark estimates anchored to published risk tiers so the evaluation runs deterministically offline without external network calls. One case (`CVE-2021-41773`) intentionally sets `epss_probability = null` to verify neutral missing-data renormalization.

---

## 2. CVE Correlation Accuracy (Ablation & Baseline Comparison)

| Method | TP | FP | FN | TN | Precision | Recall | F1-Score | FPR |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Naive Substring Baseline | 23 | 15 | 0 | 0 | 60.5% | 100.0% | 75.4% | 100.0% |
| Legacy Unfiltered CPE Baseline | 23 | 15 | 0 | 0 | 60.5% | 100.0% | 75.4% | 100.0% |
| **AEGIS-Recon V2 Matcher** | 23 | 0 | 0 | 15 | 100.0% | 100.0% | 100.0% | 0.0% |

### Per-Fixture Breakdown (AEGIS-Recon V2 Matcher)

| Fixture | TP | FP | FN | TN | Precision | Recall | F1-Score | FPR |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `metasploitable2` | 7 | 0 | 0 | 5 | 100.0% | 100.0% | 100.0% | 0.0% |
| `metasploitable3_linux` | 6 | 0 | 0 | 4 | 100.0% | 100.0% | 100.0% | 0.0% |
| `metasploitable3_win` | 5 | 0 | 0 | 3 | 100.0% | 100.0% | 100.0% | 0.0% |
| `kioptrix` | 5 | 0 | 0 | 3 | 100.0% | 100.0% | 100.0% | 0.0% |

---

## 3. Prioritization & Ranking Comparison vs. Baselines

Evaluated over all positive findings across heterogeneous asset contexts (`PRODUCTION`/`STAGING`/`DEV`/`LAB`, criticality, and exposure). Ground-truth relevance grades: `3` = urgent (KEV / critical exposed prod), `2` = high priority, `1` = deferred/lab/low context.

| Prioritization Method | P@5 (g≥2) | P@5 Urgent (g=3) | KEV Recall@5 | NDCG@5 | NDCG@10 | MAP | MRR (g=3) | Spearman ρ |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| CVSS-Only Baseline | 0.600 | 0.400 | 0.0% | 0.429 | 0.570 | 0.581 | 0.250 | 0.347 |
| CVSS + EPSS Baseline (70/30) | 1.000 | 1.000 | 60.0% | 1.000 | 0.878 | 0.850 | 1.000 | 0.652 |
| CVSS + KEV Baseline (65/35) | 1.000 | 1.000 | 100.0% | 1.000 | 0.937 | 0.826 | 1.000 | 0.646 |
| **AEGIS-Recon Risk Engine V2** | 1.000 | 1.000 | 100.0% | 1.000 | 1.000 | 1.000 | 1.000 | 0.920 |

### Top-5 Prioritized CVEs Comparison

| Rank | CVSS-Only | CVSS + EPSS | AEGIS-Recon Risk V2 |
|---:|---|---|---|
| 1 | `CVE-2002-0082` (98.0, g=1) | `CVE-2007-2447` (97.4, g=3) | `CVE-2014-3120` (97.0, g=3 ⚡KEV) |
| 2 | `CVE-2002-0656` (98.0, g=1) | `CVE-2011-2523` (96.8, g=3) | `CVE-2017-0144` (91.9, g=3 ⚡KEV) |
| 3 | `CVE-2003-0201` (98.0, g=2) | `CVE-2015-3306` (96.2, g=3 ⚡KEV) | `CVE-2021-41773` (88.5, g=3 ⚡KEV) |
| 4 | `CVE-2007-2447` (98.0, g=3) | `CVE-2014-3120` (95.9, g=3 ⚡KEV) | `CVE-2015-3306` (84.7, g=3 ⚡KEV) |
| 5 | `CVE-2011-2523` (98.0, g=3) | `CVE-2015-8103` (95.3, g=3 ⚡KEV) | `CVE-2015-8103` (84.3, g=3 ⚡KEV) |

---

## 4. Evidence Integrity & Audit Tamper-Detection

| Protection Layer | Verification Result |
|---|---|
| Baseline Evidence Chain Valid | `True` |
| Baseline Audit Chain Valid | `True` |
| Trigger: Block `UPDATE evidence` | `True` |
| Trigger: Block `UPDATE audit_log` | `True` |
| Trigger: Block `DELETE audit_log` | `True` |
| Post-Trigger-Drop Cryptographic Detection Rate | **100.0%** (5/5 attacks detected) |

---

## 5. Threats to Validity & Limitations

1. **Curated Offline Corpus:** While service banners derive from real fixture scans and CVE IDs reflect published vulnerabilities, `eval_corpus.json` is smaller than a full live NVD crawl (~250k+ CVEs). Live evaluations should additionally quantify noise under full NVD recall.
2. **EPSS Snapshot Estimates:** Offline EPSS probabilities represent fixed benchmark tiers for deterministic reproduction; time-varying FIRST.org feeds should be archived with retrieval timestamps in production paper runs.
3. **Distro Backporting:** Linux distributions frequently backport security fixes without incrementing upstream version numbers. AEGIS-Recon flags distro suffixes as hypotheses requiring manual verification.
4. **Weight Sensitivity:** Risk Engine V2 weights (`configs/risk_policy.yaml`, `v2.1`) are domain-informed and configurable; empirical sensitivity analysis / ablation across organizational policies is recommended as follow-up work.

## 6. Reproduction

```bash
python scripts/run_research_eval.py
pytest tests/evaluation/ -v -m evaluation
```
