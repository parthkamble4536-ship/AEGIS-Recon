# AEGIS-Recon — Enterprise Vulnerability Intelligence Platform

> **Evidence-based network reconnaissance and threat intelligence platform with explainable vulnerability prioritization (CVSS v3.1, CISA KEV, EPSS), 4-tier cryptographic evidence provenance, and policy-governed allowlist scope protection.**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.11 | 3.12 | 3.13](https://img.shields.io/badge/Python-3.11%20%7C%203.12%20%7C%203.13-green.svg)](https://python.org)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.115+-009688.svg)](https://fastapi.tiangolo.com)
[![Nmap](https://img.shields.io/badge/Nmap-7.94+-blue.svg)](https://nmap.org)
[![Security: Bandit](https://img.shields.io/badge/Security-Bandit%20Passing-brightgreen.svg)](https://github.com/PyCQA/bandit)
[![CI](https://github.com/parthkamble4536-ship/AEGIS-Recon/actions/workflows/ci.yml/badge.svg)](https://github.com/parthkamble4536-ship/AEGIS-Recon/actions)
[![Tests Passing](https://img.shields.io/badge/Tests-585%20Passing-success.svg)](tests/)

---

## 📌 Executive Overview

**AEGIS-Recon** is an industrial-grade, defensive reconnaissance and vulnerability correlation platform built for Security Operations Center (SOC) analysts, penetration testers, and security researchers.

Traditional vulnerability scanners often suffer from high false-positive rates, opaque severity scores, and uncontrolled command execution risks. **AEGIS-Recon addresses these flaws through three core engineering principles:**

1. **Zero-Trust Evidence Provenance**: Every reported finding is backed by an immutable 4-tier evidence chain with SHA-256 cryptographic integrity hashes. Version banner matches are strictly classified as *hypotheses* rather than confirmed exploits.
2. **Transparent Multi-Factor Risk Scoring**: Replaces arbitrary 1–10 scores with a composite, explainable 0–100 risk formula integrating **CVSS v3.1 Base Scores**, **CISA Known Exploited Vulnerabilities (KEV)**, **FIRST EPSS Exploit Probability**, and **Asset Criticality Context**.
3. **Strict Policy-Governed Scope Authorization**: Built with strict defense-in-depth controls (`shell=False`, YAML CIDR allowlist enforcement, and zero raw shell command strings) to mathematically prevent out-of-scope scanning and command injection.

---

## 🖥️ Platform Showcase

| Executive Cyber SOC Dashboard & Target Fleet Matrix |
|:---:|
| ![SOC Dashboard & Fleet Matrix](docs/images/dashboard_overview.jpg) |
| *Real-time telemetry, 4 core KPI metrics, and authenticated target fleet matrix across Production, Staging, Dev, and Lab.* |

<br>

| CVSS v3.1 Severity Analytics & Evidence Model | Recent Reconnaissance Audit Log |
|:---:|:---:|
| ![CVSS Severity Distribution](docs/images/dashboard_charts.jpg) | ![Recent Scans Audit Log](docs/images/recent_scans.jpg) |
| *22-vulnerability donut distribution and strict 4-tier evidence provenance taxonomy.* | *Persistent SQLite WAL audit log of completed reconnaissance assessments.* |

<br>

| Discovered Network Services & CPE Fingerprints | Correlated Vulnerabilities & Analyst Triage |
|:---:|:---:|
| ![Discovered Network Services](docs/images/discovered_services.jpg) | ![Vulnerability Findings & Triage](docs/images/vulnerability_findings.jpg) |
| *Nmap banner-grabbed service discovery with native CPE 2.3 identifiers.* | *Correlated CVEs, CISA KEV badges, EPSS ratings, and 6 analyst triage actions.* |

<br>

| Scope-Protected Scan Execution | AI Threat Intelligence Assessment |
|:---:|:---:|
| ![Launch Recon & Scope Protection](docs/images/new_scan.jpg) | ![AI Threat Intelligence Analysis](docs/images/ai_intelligence.jpg) |
| *Policy-governed CIDR allowlist validation with shell injection safeguards.* | *Deterministic executive risk summary and structured exploitability vectors.* |

<br>

| Actionable Defensive Remediation Playbook |
|:---:|
| ![Actionable Mitigation Playbook](docs/images/ai_recommendations.jpg) |
| *Prioritized mitigation steps (`URGENT KEV`, `CRITICAL`, `HIGH`, `VERIFY`, `DEFENSE`, `UPDATE`), evidence calibration notes, and operational boundaries.* |

---

## 🏛️ System Architecture

```mermaid
flowchart TD
    subgraph UI_Layer ["Analyst Interface Layer"]
        GUI["Enterprise Cyber SOC Dashboard<br/>(HTML5 / CSS3 / Vanilla JS / Chart.js)"]
        CLI["RESTful API Clients / cURL / Scripts"]
    end

    subgraph Security_Gate ["Scope Protection & Validation Boundary"]
        VAL["Validation Engine<br/>(Allowlist YAML • CIDR Matcher • Input Sanitizer)"]
        EXEC["Safe Execution Harness<br/>(subprocess.run • shell=False • No Shell Expansion)"]
    end

    subgraph Recon_Engine ["Reconnaissance & Parsing Engine"]
        NMAP["Nmap Native Subprocess<br/>(-sS / -sT Fallback • -sV / -sC / --open)"]
        PARSER["Safe XML Parser<br/>(defusedxml • XXE/DTD Guard • CPE 2.3)"]
    end

    subgraph Correlation_Layer ["Threat Intelligence & Correlation Engine"]
        CPE["5-Level CPE Matcher<br/>(CPE Exact → Range → Vendor+Prod+Ver → Prod+Ver → Prod)"]
        INTEL["Authoritative Threat Feeds<br/>(NIST NVD 2.0 • CISA KEV • FIRST EPSS)"]
        RISK["Context Risk Engine V2 (Policy v2.1)<br/>(CVSS 35 + KEV 20 + EPSS 15 + Exploit 5 + Asset 10 + Exposure 5 + Conf 5 + Evid 5)"]
    end

    subgraph Storage_Layer ["Forensic Persistence & Audit Trail"]
        DB[("SQLite WAL Database<br/>(Immutability Triggers • Foreign Keys)")]
        EVID["Evidence & Audit Hash Chains<br/>(Canonical SHA-256 • prev_hash • Optional HMAC-SHA256)"]
    end

    subgraph AI_Layer ["AI & Grounded Intelligence Layer"]
        AI["Grounded LLM Analysis<br/>(Schema Validator • Anti-Hallucination Guard)"]
        FALLBACK["Deterministic Ground-Truth Engine<br/>(Air-Gapped Offline Fallback)"]
    end

    UI_Layer --> VAL
    VAL -->|Authorized Scope| EXEC
    EXEC --> NMAP
    NMAP --> PARSER
    PARSER --> CPE
    CPE <--> INTEL
    CPE --> RISK
    RISK --> DB
    RISK --> EVID
    DB <--> UI_Layer
    EVID <--> UI_Layer
    DB --> AI
    AI -.->|Fallback on timeout/offline| FALLBACK
    AI --> UI_Layer
    FALLBACK --> UI_Layer
```

---

## 🔬 What Makes AEGIS-Recon Different

| Architectural Feature | Traditional Vulnerability Scanners | AEGIS-Recon Enterprise |
|:---|:---|:---|
| **Evidence Model** | Unverified assertions presented as ground truth | **Strict 4-Tier Hierarchy**: `OBSERVED` → `EXTERNAL_INTEL` → `HYPOTHESIS` → `RECOMMENDATION` |
| **Evidence Integrity** | Transient plain-text log files | **Tamper-Evident Verification**: Canonical JSON **SHA-256** + `prev_hash` chain + optional **HMAC-SHA256** + SQLite immutability triggers |
| **Risk Scoring** | Monolithic, opaque CVSS score only | **Explainable Normalized (0–100, Policy `v2.1`)**: CVSS (35) + KEV (20) + EPSS (15) + Exploit Ref (5) + Asset Criticality (10) + Exposure (5) + Confidence (5) + Evidence (5), then Env Multiplier |
| **Version Correlation** | Naive string matching (high false positives) | **5-Level CPE Matcher**: Strict type/version/range + patch-suffix & distro-backport awareness + negative CPE suppression |
| **Execution Safety** | Vulnerable shell string concatenations (`shell=True`) | **Strict Invariant**: List-based `subprocess.run(shell=False)` with automatic non-root `-sS → -sT` fallback |
| **API Security** | Inconsistent auth / spoofable proxy rate limits | **Consistent Auth & Rate Limiting**: `X-API-Key` on all non-health routes, fail-closed `API_KEY_REQUIRED`, thread-safe bounded limiters ignoring untrusted `X-Forwarded-For` |
| **Scope Authorization** | Scans arbitrary IPs without validation | **Zero-Bypass Policy Engine**: Evaluates targets against CIDR blocks and hostnames in `allowlist.yaml` |
| **AI Reliability** | Unrestricted LLM prompts prone to hallucinations | **Grounded Dual-Engine**: Schema-enforced prompts with an instant **Deterministic Fallback** |

---

## 🎯 Heterogeneous Benchmark Fleet

To scientifically benchmark correlation accuracy, precision, and recall, AEGIS-Recon is pre-configured and evaluated against 4 standard industry benchmark virtual environments:

| Benchmark Target | Operating System | Network Architecture | Evaluated Vulnerability Vectors |
|:---|:---|:---|:---|
| **Metasploitable 2** (`192.168.56.101`) | Linux 2.6 (Debian/Ubuntu) | Legacy Enterprise Server | vsftpd 2.3.4 Backdoor (`CVE-2011-2523`), Samba MS-RPC (`CVE-2007-2447`), Apache DoS (`CVE-2011-3192`) |
| **Metasploitable 3 Win** (`192.168.56.102`) | Windows Server 2016 x64 | Corporate Active Directory Stack | EternalBlue SMBv1 (`CVE-2017-0144`), Jenkins RCE (`CVE-2015-8103`), GlassFish SSRF (`CVE-2014-4210`), MySQL (`CVE-2016-6662`) |
| **Metasploitable 3 Linux** (`192.168.56.103`) | Ubuntu 14.04 LTS x64 | Modern LAMP Production Stack | ProFTPD `mod_copy` (`CVE-2015-3306`), Apache `mod_mime` (`CVE-2017-7679`), CUPS (`CVE-2015-1158`), Tomcat (`CVE-2016-8745`), Elasticsearch (`CVE-2014-3120`) |
| **Kioptrix Level 1** (`192.168.56.104`) | RedHat Linux 9 | Hardened VulnHub CTF Target | Apache `mod_ssl` (`CVE-2002-0082`), OpenSSL (`CVE-2002-0656`), Samba `trans2open` (`CVE-2003-0201`), OpenSSH (`CVE-2001-0817`) |

---

## 📊 Reproducible Research Validation

Generated deterministically offline via `python scripts/run_research_eval.py` against `data/evaluation/eval_corpus.json` (38 labeled pairs: 23 vulnerable positives, 15 patched/decoy negatives; full methodology and threats to validity in [`docs/EVALUATION_REPORT.md`](docs/EVALUATION_REPORT.md)):

### CVE Correlation Accuracy vs. Baselines

| Method | TP | FP | FN | TN | Precision | Recall | F1-Score | FPR |
|:---|---:|---:|---:|---:|---:|---:|---:|---:|
| Naive Substring Baseline | 23 | 15 | 0 | 0 | 60.5% | 100.0% | 75.4% | 100.0% |
| Legacy Unfiltered CPE Baseline | 23 | 15 | 0 | 0 | 60.5% | 100.0% | 75.4% | 100.0% |
| **AEGIS-Recon V2 Matcher** | **23** | **0** | **0** | **15** | **100.0%** | **100.0%** | **100.0%** | **0.0%** |

### Prioritization Ranking vs. CVSS-Only & CVSS+EPSS Baselines

| Prioritization Method | P@5 (g≥2) | KEV Recall@5 | NDCG@5 | NDCG@10 | MAP | MRR (g=3) | Spearman ρ |
|:---|---:|---:|---:|---:|---:|---:|---:|
| CVSS-Only Baseline | 0.600 | 0.0% | 0.429 | 0.570 | 0.581 | 0.250 | 0.347 |
| CVSS + EPSS Baseline (70/30) | 1.000 | 60.0% | 1.000 | 0.878 | 0.850 | 1.000 | 0.652 |
| CVSS + KEV Baseline (65/35) | 1.000 | 100.0% | 1.000 | 0.937 | 0.826 | 1.000 | 0.646 |
| **AEGIS-Recon Risk Engine V2** | **1.000** | **100.0%** | **1.000** | **1.000** | **1.000** | **1.000** | **0.920** |

*Note: Offline benchmark EPSS values are representative snapshot tiers anchored to published risk levels for deterministic reproduction. Tamper-detection verification caught 5/5 (100%) simulated post-trigger-drop attacks across `evidence` and `audit_log`.*

---

## 🚀 Quick Start Guide

### Option 1: Native Installation (Student & Developer Friendly)

Works out of the box on **Windows**, **macOS** (Intel / Apple Silicon), and **Linux** (Ubuntu, Kali, Debian).

#### Prerequisites:
1. **Python 3.11+** installed (`python --version`)
2. **Nmap** installed and accessible in system PATH:
   * **Windows**: `winget install Insecure.Nmap` (or download from [nmap.org](https://nmap.org/download.html))
   * **macOS**: `brew install nmap`
   * **Linux (Ubuntu / Kali / Debian)**: `sudo apt update && sudo apt install -y nmap`

#### Installation Steps:

```bash
# 1. Clone the repository
git clone https://github.com/parthkamble4536-ship/AEGIS-Recon.git
cd AEGIS-Recon

# 2. Create and activate a virtual environment
# Windows (PowerShell):
python -m venv venv
venv\Scripts\activate

# Linux / macOS:
python3 -m venv venv
source venv/bin/activate

# 3. Install dependencies
pip install --upgrade pip
pip install -r requirements.txt

# 4. (Optional) Pre-seed benchmark fleet evaluation data
python scripts/seed_demo_data.py

# 5. Launch the application
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
```

Open your browser (fully compatible with **Microsoft Edge**, **Google Chrome**, **Mozilla Firefox**, and **Apple Safari**) and navigate to:
👉 **[http://127.0.0.1:8000](http://127.0.0.1:8000)**

---

### Option 2: Docker & Docker Compose (Zero-Configuration Setup)

Run the entire application in an isolated, multi-stage, non-root container (`USER aegis`, UID 10001) bound to loopback (`127.0.0.1:8000`) by default. With `NMAP_UNPRIVILEGED_FALLBACK=true`, Nmap automatically uses unprivileged TCP connect scans (`-sT`) without requiring root or `CAP_NET_RAW`:

```bash
# Clone the repository
git clone https://github.com/parthkamble4536-ship/AEGIS-Recon.git
cd AEGIS-Recon

# Build and start container in background
docker compose up --build -d

# Check live container health status
docker compose ps
```

Access the dashboard at **[http://127.0.0.1:8000](http://127.0.0.1:8000)**.
To stop the platform:
```bash
docker compose down
```

---

## ⚙️ Configuration & Scope Protection

Scope enforcement is managed strictly via `config/allowlist.yaml`. You can authorize single IP addresses, hostnames, or entire CIDR subnets:

```yaml
# config/allowlist.yaml
targets:
  - ip: "192.168.56.101"
    description: "Metasploitable 2 - Linux 2.6"

  - cidr: "192.168.56.0/24"
    description: "Lab Network Subnet (authorizes all lab VMs from .1 to .254)"

  - ip: "127.0.0.1"
    description: "Localhost loopback testing"

allowed_profiles:
  - quick      # Top 100 ports, fast SYN or TCP connect (-sT) probe (~30s)
  - standard   # Top 1000 ports + safe version scripts (~2m)
  - thorough   # All ports + OS fingerprinting when privileged (~10m)

max_concurrent_scans: 2
```

---

## 📡 REST API Reference

AEGIS-Recon provides a fully documented REST API for programmatic automation and CI/CD security workflows:

| Method | Endpoint | Description |
|:---|:---|:---|
| `GET` | `/api/health` | Public health check (DB, auth mode, scanner privilege mode). |
| `POST` | `/api/scans` | Initiates an authorized scan (auth + scan rate limit + concurrency gate). |
| `GET` | `/api/scans` | Returns chronological scan history (`limit` 1–100, `offset` ≥ 0). |
| `GET` | `/api/scans/{scan_id}` | Detailed port, protocol, and service fingerprints for a scan. |
| `GET` | `/api/scans/{scan_id}/diff?baseline={id}` | Compares two scans (new/resolved/persistent/changed findings). |
| `GET` | `/api/findings/{scan_id}` | Correlated CVE findings, CVSS, EPSS, asset context, and priority scores. |
| `POST` | `/api/findings/{scan_id}/enrich` | Runs NVD + CISA KEV + EPSS + Asset-context Risk Engine V2 enrichment. |
| `GET` | `/api/findings/detail/{finding_id}` | Detailed record for a single finding. |
| `PATCH` | `/api/findings/{finding_id}/status` | Updates finding lifecycle status (hash-chained audit log). |
| `PATCH` | `/api/findings/{finding_id}/decision` | Records analyst decision (`verify`, `false_positive`, `accept_risk`, `remediate`, `snooze`). |
| `PATCH` | `/api/findings/{finding_id}/remediation` | Records verified vendor remediation metadata (non-AI). |
| `GET` | `/api/findings/{finding_id}/history` | Hash-chained lifecycle & evidence audit history for a finding. |
| `GET` | `/api/findings/{finding_id}/evidence` | Retrieves tamper-evident hash-chained evidence records. |
| `POST` | `/api/findings/{finding_id}/evidence` | Adds analyst-supplied evidence (canonical SHA-256 + chain). |
| `GET` | `/api/findings/{finding_id}/evidence/verify` | Cryptographically verifies evidence hashes, chain links, and HMAC signatures. |
| `GET` | `/api/findings/{finding_id}/why` | Integrity-verified explanation of why AEGIS flagged a finding. |
| `GET` | `/api/audit/verify` | Verifies the global append-only `audit_log` hash chain. |
| `GET`/`POST`/`PUT`/`DELETE` | `/api/assets` | Asset inventory CRUD (criticality, environment, exposure). |
| `GET` | `/api/reports/{scan_id}/analysis` | AI threat assessment or deterministic ground-truth report. |
| `GET` | `/api/reports/{scan_id}/html` | Downloads standalone HTML forensic executive report. |
| `GET` | `/api/reports/{scan_id}/json` | Exports full assessment JSON dataset for SIEM ingestion. |

All non-health endpoints consistently enforce `X-API-Key` (when `API_KEY` is configured, or fail-closed HTTP 503 when `API_KEY_REQUIRED=true`) and tiered per-IP rate limiting. Interactive OpenAPI documentation is available live at **[http://127.0.0.1:8000/api/docs](http://127.0.0.1:8000/api/docs)** (ReDoc at `/api/redoc`).

---

## 🧪 Testing & Verification

The repository includes a comprehensive automated test suite covering unit logic, threat intelligence integration, security boundary invariants, and CI/CD checks:

```bash
# Run unit, security, and evaluation tests
pytest tests/ -q --tb=short -m "not integration"

# Run reproducible research benchmark (regenerates data/evaluation/results.json & docs/EVALUATION_REPORT.md)
python scripts/run_research_eval.py

# Run security static analysis (Bandit)
bandit -r app/ -c pyproject.toml -q

# Run Ruff linter and formatting checks
ruff check .
ruff format --check .

# Run test suite with code coverage report
pytest tests/ -q -m "not integration" --cov=app --cov-report=term-missing
```

---

## 🔒 Security & Invariant Guarantees

* **Zero Command Injection (`B602` / `B603`)**: All subprocess calls pass argument arrays directly to `subprocess.run(shell=False)` with resolved binary paths.
* **Consistent API Authentication & Rate Limiting**: Every non-health endpoint enforces `X-API-Key` (constant-time UTF-8 `secrets.compare_digest`; fail-closed HTTP 503 with `API_KEY_REQUIRED=true`) and thread-safe, memory-bounded per-IP rate limiting that ignores `X-Forwarded-For` unless the peer is in `TRUSTED_PROXIES`.
* **Tamper-Evident Evidence & Audit Trails**: Every evidence and `audit_log` entry uses canonical JSON SHA-256 hashing linked via `prev_hash`, optional HMAC-SHA256 signing (`EVIDENCE_HMAC_KEY`), and SQLite immutability triggers (`BEFORE UPDATE` / `BEFORE DELETE`).
* **Scope Enclosure**: Targets are canonicalized with stdlib `ipaddress` (including IPv4-mapped IPv6 unwrapping), cloud metadata/link-local/unspecified/multicast ranges are blocked, and unauthorized targets raise `AllowlistError` before any network socket is opened.
* **Safe XML & Path Handling**: `defusedxml` rejects XXE/entity bombs as typed `MalformedXMLError`; file/DB paths are resolved via `pathlib.Path.resolve()`.
* **Deterministic Ground-Truth Fallback**: The intelligence pipeline never halts if an external LLM fails, times out, or is offline — an air-gapped deterministic assessment engine produces reproducible baseline reports.

---

## 📜 Responsible Use Policy

AEGIS-Recon is engineered **exclusively for authorized penetration testing, academic defense, and defensive security auditing**. 
Unauthorized reconnaissance against third-party systems without explicit written consent is illegal under the **Computer Fraud and Abuse Act (CFAA)**, the **Indian Information Technology Act 2000 (Section 43/66)**, and international cyber legislation.

Refer to [RESPONSIBLE_USE.md](RESPONSIBLE_USE.md) for full compliance guidelines.

---

## 📄 License

This project is licensed under the **MIT License** — see the [LICENSE](LICENSE) file for details.
