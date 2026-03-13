"""
Tests for PeriScope models (scan_model, asset_model) and helpers.
Run with: python -m pytest tests/test_models.py -v
"""

import sys
import os
import pytest
from datetime import datetime

# Add backend to path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from utils.helpers import (
    generate_scan_id,
    utc_now_iso,
    calculate_risk_score,
    severity_to_priority,
    build_tool_result,
)
from models.scan_model import (
    ScanRequest,
    ScanResponse,
    ScanListResponse,
    create_scan_document,
    ScanStateManager,
    VALID_STATES,
    VALID_TRANSITIONS,
)
from models.asset_model import (
    SubdomainResponse,
    ServiceResponse,
    VulnerabilityResponse,
    AssetSummaryResponse,
    create_subdomain_document,
    create_service_document,
    create_vulnerability_document,
    create_raw_output_document,
)


# ═══════════════════════════════════════════
# Helpers tests
# ═══════════════════════════════════════════

class TestHelpers:

    def test_generate_scan_id_format(self):
        sid = generate_scan_id()
        assert sid.startswith("scan_")
        assert len(sid) == 17  # "scan_" + 12 hex chars

    def test_generate_scan_id_unique(self):
        ids = {generate_scan_id() for _ in range(100)}
        assert len(ids) == 100

    def test_utc_now_iso_is_valid(self):
        ts = utc_now_iso()
        parsed = datetime.fromisoformat(ts)
        assert parsed.tzinfo is not None

    def test_calculate_risk_score_critical(self):
        score = calculate_risk_score("critical")
        assert score == 7.5  # (1.0*5) + (0.5*2.5) + (0.5*2.5)

    def test_calculate_risk_score_high(self):
        score = calculate_risk_score("high")
        assert score == 6.5  # (0.8*5) + (0.5*2.5) + (0.5*2.5)

    def test_calculate_risk_score_medium(self):
        score = calculate_risk_score("medium")
        assert score == 5.0

    def test_calculate_risk_score_low(self):
        score = calculate_risk_score("low")
        assert score == 3.5

    def test_calculate_risk_score_info(self):
        score = calculate_risk_score("info")
        assert score == 2.75

    def test_calculate_risk_score_max_cap(self):
        score = calculate_risk_score("critical", exploitability=1.0, impact=1.0)
        assert score == 10.0

    def test_calculate_risk_score_unknown_severity(self):
        score = calculate_risk_score("unknown")
        assert score == 3.0  # (0.1*5) + (0.5*2.5) + (0.5*2.5)

    def test_severity_to_priority_mapping(self):
        assert severity_to_priority("critical") == "Critical"
        assert severity_to_priority("high") == "High"
        assert severity_to_priority("medium") == "Medium"
        assert severity_to_priority("low") == "Low"
        assert severity_to_priority("info") == "Info"

    def test_severity_to_priority_case_insensitive(self):
        assert severity_to_priority("CRITICAL") == "Critical"
        assert severity_to_priority("High") == "High"

    def test_severity_to_priority_unknown(self):
        assert severity_to_priority("banana") == "Unknown"

    def test_build_tool_result_success(self):
        result = build_tool_result(
            tool="nmap", success=True, raw_output="output data",
            parsed_data={"ports": [80]},
        )
        assert result["tool"] == "nmap"
        assert result["success"] is True
        assert result["raw_output"] == "output data"
        assert result["error"] is None
        assert result["parsed_data"] == {"ports": [80]}

    def test_build_tool_result_failure(self):
        result = build_tool_result(
            tool="subfinder", success=False, raw_output="",
            error="timed out",
        )
        assert result["success"] is False
        assert result["error"] == "timed out"
        assert result["parsed_data"] == {}


# ═══════════════════════════════════════════
# Scan model tests
# ═══════════════════════════════════════════

class TestScanModel:

    def test_scan_request_valid(self):
        req = ScanRequest(target="example.com")
        assert req.target == "example.com"
        assert req.scan_type == "full"
        assert req.options == {}

    def test_scan_request_custom_type(self):
        req = ScanRequest(target="10.0.0.1", scan_type="port", options={"ports": "1-1000"})
        assert req.scan_type == "port"
        assert req.options["ports"] == "1-1000"

    def test_scan_request_requires_target(self):
        with pytest.raises(Exception):
            ScanRequest()

    def test_scan_response_model(self):
        resp = ScanResponse(
            scan_id="scan_abc123",
            target="example.com",
            status="queued",
            scan_type="full",
            created_at="2026-01-01T00:00:00+00:00",
            updated_at="2026-01-01T00:00:00+00:00",
        )
        assert resp.scan_id == "scan_abc123"
        assert resp.started_at is None

    def test_scan_list_response(self):
        resp = ScanListResponse(scans=[], total=0)
        assert resp.total == 0

    def test_create_scan_document_structure(self):
        doc = create_scan_document("example.com")
        assert doc["target"] == "example.com"
        assert doc["status"] == "queued"
        assert doc["scan_type"] == "full"
        assert doc["scan_id"].startswith("scan_")
        assert doc["started_at"] is None
        assert doc["completed_at"] is None
        assert "subdomain_enum" in doc["progress"]
        assert all(v == "pending" for v in doc["progress"].values())

    def test_create_scan_document_custom_type(self):
        doc = create_scan_document("10.0.0.1", scan_type="port", options={"fast": True})
        assert doc["scan_type"] == "port"
        assert doc["options"] == {"fast": True}

    def test_create_scan_document_timestamps(self):
        doc = create_scan_document("example.com")
        assert doc["created_at"] == doc["updated_at"]
        datetime.fromisoformat(doc["created_at"])  # Should not raise


class TestScanStateManager:

    def _make_scan(self, status="queued"):
        doc = create_scan_document("example.com")
        doc["status"] = status
        return doc

    def test_valid_transitions(self):
        assert ScanStateManager.validate_transition("queued", "running") is True
        assert ScanStateManager.validate_transition("queued", "failed") is True
        assert ScanStateManager.validate_transition("running", "completed") is True
        assert ScanStateManager.validate_transition("running", "failed") is True

    def test_invalid_transitions(self):
        assert ScanStateManager.validate_transition("queued", "completed") is False
        assert ScanStateManager.validate_transition("completed", "running") is False
        assert ScanStateManager.validate_transition("failed", "running") is False
        assert ScanStateManager.validate_transition("completed", "failed") is False

    def test_invalid_source_state(self):
        assert ScanStateManager.validate_transition("unknown", "running") is False

    def test_set_running(self):
        scan = self._make_scan("queued")
        result = ScanStateManager.set_running(scan)
        assert result["status"] == "running"
        assert result["started_at"] is not None
        assert result is scan  # mutates in place

    def test_set_running_invalid(self):
        scan = self._make_scan("completed")
        with pytest.raises(ValueError, match="Cannot transition"):
            ScanStateManager.set_running(scan)

    def test_set_completed(self):
        scan = self._make_scan("running")
        result = ScanStateManager.set_completed(scan)
        assert result["status"] == "completed"
        assert result["completed_at"] is not None

    def test_set_completed_invalid(self):
        scan = self._make_scan("queued")
        with pytest.raises(ValueError, match="Cannot transition"):
            ScanStateManager.set_completed(scan)

    def test_set_failed_from_queued(self):
        scan = self._make_scan("queued")
        result = ScanStateManager.set_failed(scan, error="bad target")
        assert result["status"] == "failed"
        assert result["error"] == "bad target"
        assert result["completed_at"] is not None

    def test_set_failed_from_running(self):
        scan = self._make_scan("running")
        result = ScanStateManager.set_failed(scan, error="timeout")
        assert result["status"] == "failed"
        assert result["error"] == "timeout"

    def test_set_failed_invalid(self):
        scan = self._make_scan("completed")
        with pytest.raises(ValueError, match="Cannot transition"):
            ScanStateManager.set_failed(scan)

    def test_update_progress(self):
        scan = self._make_scan()
        old_updated = scan["updated_at"]
        result = ScanStateManager.update_progress(scan, "subdomain_enum", "running")
        assert result["progress"]["subdomain_enum"] == "running"
        assert result["updated_at"] >= old_updated

    def test_update_progress_unknown_stage(self):
        scan = self._make_scan()
        result = ScanStateManager.update_progress(scan, "nonexistent_stage", "done")
        # Should not crash, just not update
        assert "nonexistent_stage" not in result["progress"]

    def test_full_lifecycle(self):
        """Test queued → running → completed lifecycle."""
        scan = self._make_scan("queued")
        ScanStateManager.set_running(scan)
        assert scan["status"] == "running"
        ScanStateManager.update_progress(scan, "subdomain_enum", "completed")
        ScanStateManager.set_completed(scan)
        assert scan["status"] == "completed"
        assert scan["completed_at"] is not None

    def test_full_lifecycle_failure(self):
        """Test queued → running → failed lifecycle."""
        scan = self._make_scan("queued")
        ScanStateManager.set_running(scan)
        ScanStateManager.set_failed(scan, error="nuclei crashed")
        assert scan["status"] == "failed"
        assert scan["error"] == "nuclei crashed"


# ═══════════════════════════════════════════
# Asset model tests
# ═══════════════════════════════════════════

class TestAssetModels:

    def test_subdomain_response(self):
        resp = SubdomainResponse(subdomain="sub.example.com", scan_id="scan_abc")
        assert resp.subdomain == "sub.example.com"
        assert resp.is_alive is False

    def test_service_response(self):
        resp = ServiceResponse(ip="10.0.0.1", port=443, scan_id="scan_abc")
        assert resp.protocol == "tcp"

    def test_vulnerability_response(self):
        resp = VulnerabilityResponse(
            name="XSS", severity="high", target="example.com", scan_id="scan_abc"
        )
        assert resp.risk_score == 0.0
        assert resp.priority == "Unknown"

    def test_asset_summary_response(self):
        resp = AssetSummaryResponse(scan_id="scan_abc", total_subdomains=10)
        assert resp.total_services == 0


class TestAssetDocumentBuilders:

    def test_create_subdomain_document(self):
        doc = create_subdomain_document(
            scan_id="scan_abc",
            subdomain="api.example.com",
            ip="1.2.3.4",
            source="subfinder",
            is_alive=True,
        )
        assert doc["scan_id"] == "scan_abc"
        assert doc["subdomain"] == "api.example.com"
        assert doc["domain"] == "example.com"
        assert doc["ip"] == "1.2.3.4"
        assert doc["source"] == "subfinder"
        assert doc["is_alive"] is True
        datetime.fromisoformat(doc["created_at"])

    def test_create_subdomain_domain_extraction(self):
        doc = create_subdomain_document(scan_id="s", subdomain="deep.sub.example.com")
        assert doc["domain"] == "example.com"

    def test_create_subdomain_single_label(self):
        doc = create_subdomain_document(scan_id="s", subdomain="localhost")
        assert doc["domain"] == "localhost"

    def test_create_subdomain_defaults(self):
        doc = create_subdomain_document(scan_id="s", subdomain="a.b.com")
        assert doc["ip"] is None
        assert doc["source"] == ""
        assert doc["is_alive"] is False

    def test_create_service_document(self):
        doc = create_service_document(
            scan_id="scan_abc",
            ip="10.0.0.1",
            port=443,
            protocol="tcp",
            service="https",
            version="nginx 1.21",
            banner="Welcome",
        )
        assert doc["port"] == 443
        assert doc["service"] == "https"
        assert doc["banner"] == "Welcome"
        datetime.fromisoformat(doc["created_at"])

    def test_create_service_document_defaults(self):
        doc = create_service_document(scan_id="s", ip="1.1.1.1", port=80)
        assert doc["protocol"] == "tcp"
        assert doc["service"] == ""
        assert doc["version"] == ""
        assert doc["banner"] == ""

    def test_create_vulnerability_document(self):
        doc = create_vulnerability_document(
            scan_id="scan_abc",
            name="SQL Injection",
            severity="critical",
            target="example.com",
            vuln_id="CVE-2025-1234",
            port=3306,
            ip="10.0.0.1",
            domain="example.com",
            service="mysql",
            risk_score=9.5,
            priority="Critical",
            reference="https://cve.mitre.org",
        )
        assert doc["name"] == "SQL Injection"
        assert doc["severity"] == "critical"
        assert doc["risk_score"] == 9.5
        assert doc["priority"] == "Critical"
        assert doc["reference"] == "https://cve.mitre.org"
        datetime.fromisoformat(doc["created_at"])

    def test_create_vulnerability_document_defaults(self):
        doc = create_vulnerability_document(
            scan_id="s", name="Test", severity="info", target="t"
        )
        assert doc["vuln_id"] == ""
        assert doc["port"] is None
        assert doc["risk_score"] == 0.0
        assert doc["priority"] == "Unknown"

    def test_create_raw_output_document(self):
        doc = create_raw_output_document(
            scan_id="scan_abc",
            tool="nmap",
            stdout="PORT   STATE  SERVICE\n80/tcp open http",
            stderr="",
            return_code=0,
        )
        assert doc["tool"] == "nmap"
        assert "80/tcp" in doc["stdout"]
        assert doc["return_code"] == 0
        datetime.fromisoformat(doc["created_at"])

    def test_create_raw_output_document_defaults(self):
        doc = create_raw_output_document(scan_id="s", tool="t", stdout="out")
        assert doc["stderr"] == ""
        assert doc["return_code"] == 0


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
