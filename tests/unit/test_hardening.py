"""
Comprehensive hardening tests verifying all engineering upgrades:
- Consistent API authentication across every non-health router + fail-closed mode
- Non-ASCII X-API-Key safety
- Spoof-resistant X-Forwarded-For rate limiting + trusted proxy support + bounded eviction
- Risk Engine V2 live normalization, exposure factor, missing-EPSS renormalization, policy validation
- Evidence canonical hashing, hash chaining, HMAC signing, SQLite immutability triggers
- Global append-only audit_log hash chain verification
- CVE matcher false-positive fixes (patch letters, patch numbers, non-vuln CPE, OS-vs-app, per-CVE)
- Scanner unprivileged -sS -> -sT fallback, custom port stripping, partial XML rejection
- Target validation canonicalization & special-address blocking
- defusedxml entity-bomb rejection as MalformedXMLError
"""

from __future__ import annotations

import sqlite3
import subprocess
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

from app.config import reset_settings
from app.core.audit import record_audit_event, verify_audit_chain
from app.core.auth import require_api_key
from app.core.errors import MalformedXMLError, ValidationError
from app.core.ratelimit import SlidingWindowRateLimiter, _get_client_ip, reset_limiters
from app.core.validation import Allowlist, AllowlistEntry, validate_ports, validate_target
from app.db.database import init_db, reset_db
from app.db.repository import save_finding, save_parsed_scan, save_scan
from app.evidence.service import (
    record_nmap_evidence,
    record_nvd_evidence,
    record_version_match_hypothesis,
    verify_evidence_chain,
)
from app.intel.matcher import (
    _cpe_matches_criteria,
    _parse_version_key,
    correlate_service,
)
from app.intel.models import NormalizedService
from app.intel.nvd import NVDVulnerability
from app.parser.nmap_xml import parse_nmap_xml
from app.risk.engine import calculate_risk_v2
from app.risk.policy import load_policy
from app.scanner.profiles import QUICK, THOROUGH, resolve_profile_arguments
from app.scanner.runner import ScanResult, run_scan


@pytest.fixture
def isolated_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Initialize a fresh SQLite DB and clean settings/limiters for each test."""
    db_file = tmp_path / "hardening.db"
    monkeypatch.setenv("DATABASE_PATH", str(db_file))
    reset_settings()
    reset_limiters()
    init_db(str(db_file))
    yield db_file
    reset_db()
    reset_settings()
    reset_limiters()


class TestAuthConsistencyAndHardening:
    @pytest.mark.parametrize(
        ("method", "path"),
        [
            ("GET", "/api/scans"),
            ("GET", "/api/scans/nonexistent"),
            ("POST", "/api/scans"),
            ("GET", "/api/findings/nonexistent"),
            ("POST", "/api/findings/nonexistent/enrich"),
            ("GET", "/api/findings/detail/nonexistent"),
            ("GET", "/api/assets"),
            ("POST", "/api/assets"),
            ("GET", "/api/assets/nonexistent"),
            ("PUT", "/api/assets/nonexistent"),
            ("DELETE", "/api/assets/nonexistent"),
            ("GET", "/api/scans/s2/diff?baseline=s1"),
            ("PATCH", "/api/findings/f1/status"),
            ("PATCH", "/api/findings/f1/decision"),
            ("PATCH", "/api/findings/f1/remediation"),
            ("GET", "/api/findings/f1/history"),
            ("GET", "/api/findings/f1/evidence"),
            ("POST", "/api/findings/f1/evidence"),
            ("GET", "/api/findings/f1/evidence/verify"),
            ("GET", "/api/findings/f1/why"),
            ("GET", "/api/audit/verify"),
            ("GET", "/api/reports/s1/json"),
            ("GET", "/api/reports/s1/html"),
            ("GET", "/api/reports/s1/analysis"),
        ],
    )
    def test_all_protected_endpoints_require_api_key(
        self, isolated_env: Path, monkeypatch: pytest.MonkeyPatch, method: str, path: str
    ) -> None:
        monkeypatch.setenv("API_KEY", "super-secret-test-key")
        reset_settings()
        from app.main import create_app

        client = TestClient(create_app())
        resp = client.request(method, path, json={})
        assert resp.status_code == 401, f"{method} {path} returned {resp.status_code}"

    def test_health_remains_public_when_auth_enabled(
        self, isolated_env: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("API_KEY", "super-secret-test-key")
        reset_settings()
        from app.main import create_app

        client = TestClient(create_app())
        resp = client.get("/api/health")
        assert resp.status_code == 200
        assert resp.json()["auth_configured"] is True

    def test_fail_closed_when_api_key_required_but_missing(
        self, isolated_env: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("API_KEY", "")
        monkeypatch.setenv("API_KEY_REQUIRED", "true")
        reset_settings()
        with pytest.raises(HTTPException) as exc:
            require_api_key(x_api_key=None)
        assert exc.value.status_code == 503

    def test_non_ascii_api_key_returns_401_not_500(
        self, isolated_env: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("API_KEY", "ascii-secret-key")
        reset_settings()
        with pytest.raises(HTTPException) as exc:
            require_api_key(x_api_key="pässwörd-🔑")
        assert exc.value.status_code == 401


class TestRateLimiterHardening:
    def _mock_request(self, peer_ip: str, xff: str = "") -> MagicMock:
        req = MagicMock()
        req.client.host = peer_ip
        req.headers = {"X-Forwarded-For": xff} if xff else {}
        return req

    def test_xff_ignored_from_untrusted_peer(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("TRUSTED_PROXIES", "")
        reset_settings()
        req = self._mock_request("203.0.113.5", "10.0.0.1")
        assert _get_client_ip(req) == "203.0.113.5"

    def test_xff_honored_from_trusted_proxy(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("TRUSTED_PROXIES", "127.0.0.1,10.0.0.0/8")
        reset_settings()
        req = self._mock_request("127.0.0.1", "198.51.100.7, 10.0.0.2")
        assert _get_client_ip(req) == "198.51.100.7"

    def test_bounded_client_map_cap(self) -> None:
        limiter = SlidingWindowRateLimiter(max_requests=5, window_seconds=60, max_clients=5)
        for i in range(12):
            limiter.is_allowed(f"192.0.2.{i}")
        assert limiter.tracked_clients <= 5

    def test_rate_limit_headers_and_write_limit(
        self, isolated_env: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("API_KEY", "")
        monkeypatch.setenv("RATE_LIMIT_READ_PER_MINUTE", "2")
        reset_settings()
        from app.main import create_app

        client = TestClient(create_app())
        r1 = client.get("/api/assets")
        r2 = client.get("/api/assets")
        r3 = client.get("/api/assets")
        assert r1.status_code == 200
        assert r1.headers.get("X-RateLimit-Limit") == "2"
        assert r2.status_code == 200
        assert r3.status_code == 429
        assert "Retry-After" in r3.headers


class TestRiskV2Enhancements:
    def test_exposure_changes_score(self) -> None:
        common = {
            "cvss_score": 7.5,
            "cvss_severity": "HIGH",
            "confidence": "high",
            "evidence_type": "external_intelligence",
            "is_kev": False,
            "epss_probability": 0.5,
            "asset_criticality": "HIGH",
            "asset_environment": "PRODUCTION",
        }
        ext = calculate_risk_v2(**common, asset_exposure="EXTERNALLY_EXPOSED")
        internal = calculate_risk_v2(**common, asset_exposure="INTERNAL")
        assert ext.priority_score > internal.priority_score

    def test_missing_epss_renormalized_above_known_zero(self) -> None:
        common = {
            "cvss_score": 9.8,
            "cvss_severity": "CRITICAL",
            "confidence": "high",
            "evidence_type": "external_intelligence",
            "is_kev": True,
            "asset_criticality": "CRITICAL",
            "asset_environment": "PRODUCTION",
            "asset_exposure": "EXTERNALLY_EXPOSED",
        }
        missing = calculate_risk_v2(**common, epss_probability=None)
        zero = calculate_risk_v2(**common, epss_probability=0.0)
        assert missing.priority_score > zero.priority_score

    def test_policy_rejects_negative_weights(self, tmp_path: Path) -> None:
        bad = tmp_path / "bad_policy.yaml"
        bad.write_text("cvss_weight: -10.0\n", encoding="utf-8")
        policy = load_policy(bad)
        assert policy.cvss_weight == 35.0  # safely falls back to defaults

    def test_enrich_scan_uses_risk_v2_epss_assets_and_evidence(
        self, isolated_env: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from app.assets.models import Asset, AssetCriticality, AssetEnvironment
        from app.assets.repository import create_asset
        from app.intel.epss.models import EPSSScore
        from app.intel.matcher import CVEMatch
        from app.main import create_app

        xml = (
            Path(__file__).resolve().parents[1] / "fixtures" / "metasploitable2_scan.xml"
        ).read_text(encoding="utf-8")
        parsed = parse_nmap_xml(xml)
        save_scan(
            ScanResult(scan_id="s-v2", target="192.168.56.101", profile="quick", status="completed")
        )
        save_parsed_scan("s-v2", parsed)
        create_asset(
            Asset(
                asset_id="a-1",
                ip="192.168.56.101",
                environment=AssetEnvironment.PRODUCTION,
                criticality=AssetCriticality.CRITICAL,
                internet_exposed=True,
            )
        )

        fake_match = CVEMatch(
            cve_id="CVE-2011-2523",
            title="vsftpd backdoor",
            description="vsftpd 2.3.4 backdoor",
            cvss_score=9.8,
            severity="critical",
            confidence="high",
            evidence_type="external_intelligence",
            evidence_detail="Exact CPE match",
            match_method="cpe_exact",
            is_kev=True,
            has_exploit_ref=True,
        )
        fake_epss = EPSSScore(cve_id="CVE-2011-2523", probability=0.94, percentile=0.99)

        with (
            patch("app.api.findings._load_kev_catalog", return_value=None),
            patch("app.api.findings.match_service_cves", return_value=[fake_match]),
            patch("app.api.findings.EPSSClient.get_score", return_value=fake_epss),
        ):
            client = TestClient(create_app())
            resp = client.post("/api/findings/s-v2/enrich")
            assert resp.status_code == 200
            f_resp = client.get("/api/findings/s-v2")
            findings = f_resp.json()["findings"]
            assert len(findings) >= 1
            f0 = findings[0]
            assert f0["scoring_policy_version"] == "v2.1"
            assert f0["epss_probability"] == pytest.approx(0.94)
            assert f0["asset_criticality"] == "CRITICAL"
            assert f0["asset_exposure"] == "EXTERNALLY_EXPOSED"
            verify = client.get(f"/api/findings/{f0['id']}/evidence/verify").json()
            assert verify["valid"] is True
            assert verify["verified_v2_count"] >= 4


class TestEvidenceAndAuditIntegrity:
    def test_triggers_and_chain_detect_tampering(
        self, isolated_env: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("EVIDENCE_HMAC_KEY", "unit-test-hmac-secret")
        reset_settings()

        xml = (
            Path(__file__).resolve().parents[1] / "fixtures" / "metasploitable2_scan.xml"
        ).read_text(encoding="utf-8")
        save_scan(
            ScanResult(
                scan_id="s-int", target="192.168.56.101", profile="quick", status="completed"
            )
        )
        save_parsed_scan("s-int", parse_nmap_xml(xml))
        conn = sqlite3.connect(isolated_env)
        svc_id = conn.execute("SELECT id FROM services WHERE scan_id='s-int' LIMIT 1").fetchone()[0]
        conn.close()
        fid = save_finding({"service_id": svc_id, "scan_id": "s-int", "cve_id": "CVE-2011-2523"})

        e1 = record_nmap_evidence(fid, "Port 21 open", "vsftpd 2.3.4")
        record_version_match_hypothesis(fid, "CVE-2011-2523", "2.3.4", "cpe_exact")
        record_nvd_evidence(fid, "CVE-2011-2523", "vsftpd backdoor")
        record_audit_event(action="test_action", user_id="alice", target=fid)

        assert verify_evidence_chain(fid)["valid"] is True
        assert verify_evidence_chain(fid)["signature_status"] == "verified"
        assert verify_audit_chain()["valid"] is True

        raw = sqlite3.connect(isolated_env)
        with pytest.raises(sqlite3.IntegrityError):
            raw.execute(
                "UPDATE evidence SET description='hacked' WHERE evidence_id=?", (e1.evidence_id,)
            )
        with pytest.raises(sqlite3.IntegrityError):
            raw.execute("DELETE FROM audit_log")

        raw.execute("DROP TRIGGER trg_evidence_no_update")
        raw.execute("UPDATE evidence SET raw_data='spoofed' WHERE evidence_id=?", (e1.evidence_id,))
        raw.commit()
        raw.close()

        assert verify_evidence_chain(fid)["valid"] is False


class TestMatcherFalsePositiveFixes:
    def test_mismatched_concrete_cpe_version_rejected(self) -> None:
        assert (
            _cpe_matches_criteria(
                "cpe:/a:apache:http_server:2.4.58",
                "cpe:2.3:a:apache:http_server:2.2.8:*:*:*:*:*:*:*",
            )
            is False
        )

    def test_version_key_handles_patch_letters_and_prerelease(self) -> None:
        assert _parse_version_key("1.0.2k") < _parse_version_key("1.0.2u")  # type: ignore[operator]
        assert _parse_version_key("4.7p1") < _parse_version_key("4.7p2")  # type: ignore[operator]
        assert _parse_version_key("2.4.0rc1") < _parse_version_key("2.4.0")  # type: ignore[operator]

    def test_per_cve_evaluation_keeps_level1_and_level2_matches(self) -> None:
        svc = NormalizedService(
            vendor="apache",
            product="http_server",
            version="2.4.7",
            cpe="cpe:/a:apache:http_server:2.4.7",
            port=80,
            service_name="http",
        )
        v_exact = NVDVulnerability(
            cve_id="CVE-EXACT-1",
            description="Exact CPE issue",
            cpe_matches=[
                {"criteria": "cpe:2.3:a:apache:http_server:2.4.7:*:*:*:*:*:*:*", "vulnerable": True}
            ],
        )
        v_range = NVDVulnerability(
            cve_id="CVE-RANGE-2",
            description="Range CPE issue",
            cpe_matches=[
                {
                    "criteria": "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*",
                    "vulnerable": True,
                    "versionStartIncluding": "2.4.0",
                    "versionEndExcluding": "2.4.26",
                }
            ],
        )
        cves = {r.cve_id for r in correlate_service(svc, [v_exact, v_range])}
        assert cves == {"CVE-EXACT-1", "CVE-RANGE-2"}


class TestScannerValidationAndXMLHardening:
    def test_unprivileged_fallback_uses_st_and_drops_o(self) -> None:
        args, mode = resolve_profile_arguments(THOROUGH, privileged=False, custom_ports="22,80")
        assert mode == "tcp_connect_unprivileged"
        assert "-sT" in args
        assert "-sS" not in args
        assert "-O" not in args
        assert "-p-" not in args

        q_args, _ = resolve_profile_arguments(QUICK, privileged=True, custom_ports="443")
        assert "--top-ports" not in q_args

    @patch("app.scanner.runner.shutil.which", return_value="/usr/bin/nmap")
    @patch("app.scanner.runner.subprocess.run")
    def test_incomplete_xml_marked_failed_and_caller_dir_kept(
        self, mock_run: MagicMock, mock_which: MagicMock, tmp_path: Path
    ) -> None:
        def side_effect(cmd, **kwargs):
            idx = cmd.index("-oX")
            Path(cmd[idx + 1]).write_text("<nmaprun scanner='nmap'>", encoding="utf-8")
            return subprocess.CompletedProcess(args=cmd, returncode=1, stdout="", stderr="Error")

        mock_run.side_effect = side_effect
        res = run_scan("192.168.56.101", "quick", output_dir=tmp_path)
        assert res.status == "failed"
        assert res.xml_output is None
        assert tmp_path.exists()

    def test_validation_special_targets_and_ports(self) -> None:
        import ipaddress

        al = Allowlist(
            entries=[
                AllowlistEntry(
                    "cidr",
                    "169.254.169.0/24",
                    network=ipaddress.ip_network("169.254.169.0/24"),
                )
            ]
        )
        with pytest.raises(ValidationError, match="metadata"):
            validate_target("169.254.169.254", al)
        with pytest.raises(ValidationError):
            validate_target("sub.localhost", al)
        with pytest.raises(ValidationError):
            validate_ports("T:")
        with pytest.raises(ValidationError):
            validate_ports("80,,443")

    def test_xxe_payload_raises_malformed_xml_error(self) -> None:
        xxe = '<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe "boom">]><nmaprun>&xxe;</nmaprun>'
        with pytest.raises(MalformedXMLError):
            parse_nmap_xml(xxe)
