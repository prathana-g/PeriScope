"""
Celery recon tasks for PeriScope.
All reconnaissance and long-running operations execute here.
"""

import logging
from celery import group, chain
from celery_app import celery_app
from utils.db import (
    sync_scans_collection,
    sync_subdomains_collection,
    sync_services_collection,
    sync_vulnerabilities_collection,
    sync_raw_tool_outputs_collection,
    sync_scan_history_collection,
)
from models.scan_model import ScanStateManager
from models.asset_model import (
    create_subdomain_document,
    create_service_document,
    create_vulnerability_document,
    create_raw_output_document,
)
from tools.subdomain_tools import run_subfinder, run_amass
from tools.port_tools import run_nmap
from tools.web_tools import run_httpx, run_tech_detect
from tools.vuln_tools import run_nuclei
from utils.helpers import calculate_risk_score, severity_to_priority, utc_now_iso

logger = logging.getLogger(__name__)


# ──────────────────────────────────────────────
# Main pipeline orchestrator
# ──────────────────────────────────────────────

@celery_app.task(bind=True, name="tasks.run_scan")
def run_scan(self, scan_id: str):
    """
    Main scan orchestrator.
    Transitions scan to running, executes recon pipeline, and finalises state.
    """
    scans = sync_scans_collection()

    try:
        scan = scans.find_one({"scan_id": scan_id})
        if not scan:
            logger.error(f"Scan {scan_id} not found")
            return

        # Transition to running
        ScanStateManager.set_running(scan)
        scans.update_one(
            {"scan_id": scan_id},
            {"$set": {
                "status": scan["status"],
                "started_at": scan["started_at"],
                "updated_at": scan["updated_at"],
            }},
        )

        # Log to scan history
        sync_scan_history_collection().insert_one({
            "scan_id": scan_id,
            "event": "scan_started",
            "created_at": utc_now_iso(),
        })

        target = scan["target"]
        scan_type = scan.get("scan_type", "full")

        # Execute pipeline stages based on scan type
        if scan_type == "full":
            _run_full_pipeline(scan_id, target)
        elif scan_type == "subdomain":
            _run_subdomain_stage(scan_id, target)
        elif scan_type == "port":
            _run_port_stage(scan_id, target)
        elif scan_type == "vuln":
            _run_vuln_stage(scan_id, target)
        else:
            _run_full_pipeline(scan_id, target)

        # Mark completed
        scan = scans.find_one({"scan_id": scan_id})
        ScanStateManager.set_completed(scan)
        scans.update_one(
            {"scan_id": scan_id},
            {"$set": {
                "status": scan["status"],
                "completed_at": scan["completed_at"],
                "updated_at": scan["updated_at"],
            }},
        )

        sync_scan_history_collection().insert_one({
            "scan_id": scan_id,
            "event": "scan_completed",
            "created_at": utc_now_iso(),
        })

    except Exception as e:
        logger.exception(f"Scan {scan_id} failed: {e}")
        scan = scans.find_one({"scan_id": scan_id})
        if scan and scan["status"] != "failed":
            ScanStateManager.set_failed(scan, error=str(e))
            scans.update_one(
                {"scan_id": scan_id},
                {"$set": {
                    "status": scan["status"],
                    "completed_at": scan["completed_at"],
                    "updated_at": scan["updated_at"],
                    "error": scan.get("error", ""),
                }},
            )

        sync_scan_history_collection().insert_one({
            "scan_id": scan_id,
            "event": "scan_failed",
            "error": str(e),
            "created_at": utc_now_iso(),
        })


# ──────────────────────────────────────────────
# Full pipeline
# ──────────────────────────────────────────────

def _run_full_pipeline(scan_id: str, target: str):
    """Execute the full recon pipeline sequentially."""
    # Stage 1: Subdomain Enumeration
    subdomains = _run_subdomain_stage(scan_id, target)

    # Stage 2: DNS Resolution (subdomain IPs are resolved during enum)
    _update_progress(scan_id, "dns_resolution", "completed")

    # Stage 3: HTTP Probing
    alive_hosts = _run_http_probe_stage(scan_id, target, subdomains)

    # Stage 4: Port Scanning
    _run_port_stage(scan_id, target, subdomains)

    # Stage 5: Technology Detection
    _run_tech_detection_stage(scan_id, alive_hosts)

    # Stage 6: Vulnerability Scanning
    _run_vuln_stage(scan_id, target, alive_hosts)

    # Stage 7: Correlation and Risk Scoring
    _run_correlation_stage(scan_id)


# ──────────────────────────────────────────────
# Stage implementations
# ──────────────────────────────────────────────

def _run_subdomain_stage(scan_id: str, target: str) -> list[str]:
    """Stage 1: Subdomain Enumeration using multiple tools."""
    _update_progress(scan_id, "subdomain_enum", "running")

    all_subdomains = set()

    # Run subfinder
    subfinder_result = run_subfinder(target)
    _store_raw_output(scan_id, "subfinder", subfinder_result["raw_output"])

    if subfinder_result["success"]:
        for sub in subfinder_result["parsed_data"].get("subdomains", []):
            all_subdomains.add(sub["subdomain"])

    # Run amass
    amass_result = run_amass(target)
    _store_raw_output(scan_id, "amass", amass_result["raw_output"])

    if amass_result["success"]:
        for sub in amass_result["parsed_data"].get("subdomains", []):
            all_subdomains.add(sub["subdomain"])

    # Store unique subdomains in DB
    subdomain_docs = []
    for subdomain in all_subdomains:
        if subdomain:
            doc = create_subdomain_document(
                scan_id=scan_id,
                subdomain=subdomain,
                source="subfinder+amass",
            )
            subdomain_docs.append(doc)

    if subdomain_docs:
        sync_subdomains_collection().insert_many(subdomain_docs)

    _update_progress(scan_id, "subdomain_enum", "completed")

    logger.info(f"[{scan_id}] Found {len(all_subdomains)} unique subdomains for {target}")
    return list(all_subdomains)


def _run_http_probe_stage(scan_id: str, target: str, subdomains: list[str]) -> list[str]:
    """Stage 3: HTTP Probing with httpx."""
    _update_progress(scan_id, "http_probe", "running")

    targets = subdomains if subdomains else [target]
    httpx_result = run_httpx(targets)
    _store_raw_output(scan_id, "httpx", httpx_result["raw_output"])

    alive_hosts = []
    if httpx_result["success"]:
        for probe in httpx_result["parsed_data"].get("probes", []):
            url = probe.get("url", "")
            host = probe.get("host", "")
            if url:
                alive_hosts.append(url)
            # Mark subdomain as alive
            if host:
                sync_subdomains_collection().update_many(
                    {"scan_id": scan_id, "subdomain": host},
                    {"$set": {"is_alive": True}},
                )

    _update_progress(scan_id, "http_probe", "completed")

    logger.info(f"[{scan_id}] {len(alive_hosts)} alive hosts found")
    return alive_hosts


def _run_port_stage(scan_id: str, target: str, subdomains: list[str] | None = None):
    """Stage 4: Port Scanning with nmap."""
    _update_progress(scan_id, "port_scan", "running")

    # Scan the main target
    scan_targets = [target]
    if subdomains:
        # Limit to alive subdomains for efficiency
        alive = sync_subdomains_collection().find(
            {"scan_id": scan_id, "is_alive": True},
            {"subdomain": 1},
        )
        scan_targets.extend([s["subdomain"] for s in alive])

    # Deduplicate
    scan_targets = list(set(scan_targets))

    for t in scan_targets[:50]:  # Cap at 50 targets for safety
        nmap_result = run_nmap(t, ports="1-10000")
        _store_raw_output(scan_id, f"nmap_{t}", nmap_result["raw_output"])

        if nmap_result["success"]:
            service_docs = []
            for svc in nmap_result["parsed_data"].get("services", []):
                doc = create_service_document(
                    scan_id=scan_id,
                    ip=t,
                    port=svc["port"],
                    protocol=svc.get("protocol", "tcp"),
                    service=svc.get("service", ""),
                    version=svc.get("version", ""),
                )
                service_docs.append(doc)

            if service_docs:
                sync_services_collection().insert_many(service_docs)

    _update_progress(scan_id, "port_scan", "completed")
    logger.info(f"[{scan_id}] Port scanning completed")


def _run_tech_detection_stage(scan_id: str, alive_hosts: list[str]):
    """Stage 5: Technology Detection."""
    _update_progress(scan_id, "tech_detect", "running")

    for host in alive_hosts[:50]:  # Cap for safety
        tech_result = run_tech_detect(host)
        _store_raw_output(scan_id, f"tech_{host}", tech_result["raw_output"])

        if tech_result["success"]:
            technologies = tech_result["parsed_data"].get("technologies", [])
            if technologies:
                # Store technologies as metadata on the subdomain/asset
                sync_subdomains_collection().update_one(
                    {"scan_id": scan_id, "subdomain": {"$regex": host.replace("https://", "").replace("http://", "")}},
                    {"$set": {"technologies": technologies}},
                )

    _update_progress(scan_id, "tech_detect", "completed")
    logger.info(f"[{scan_id}] Technology detection completed")


def _run_vuln_stage(scan_id: str, target: str, alive_hosts: list[str] | None = None):
    """Stage 6: Vulnerability Scanning with nuclei."""
    _update_progress(scan_id, "vuln_scan", "running")

    targets_to_scan = alive_hosts if alive_hosts else [target]

    for t in targets_to_scan[:50]:  # Cap for safety
        nuclei_result = run_nuclei(t)
        _store_raw_output(scan_id, f"nuclei_{t}", nuclei_result["raw_output"])

        if nuclei_result["success"]:
            vuln_docs = []
            for vuln in nuclei_result["parsed_data"].get("vulnerabilities", []):
                severity = vuln.get("severity", "info")
                risk = calculate_risk_score(severity)
                priority = severity_to_priority(severity)

                doc = create_vulnerability_document(
                    scan_id=scan_id,
                    name=vuln.get("name", "Unknown"),
                    severity=severity,
                    target=vuln.get("target", t),
                    vuln_id=vuln.get("vuln_id", ""),
                    description=vuln.get("description", ""),
                    domain=t,
                    risk_score=risk,
                    priority=priority,
                    reference=vuln.get("reference", ""),
                )
                vuln_docs.append(doc)

            if vuln_docs:
                sync_vulnerabilities_collection().insert_many(vuln_docs)

    _update_progress(scan_id, "vuln_scan", "completed")
    logger.info(f"[{scan_id}] Vulnerability scanning completed")


def _run_correlation_stage(scan_id: str):
    """Stage 7: Correlate vulnerabilities with services, IPs, and domains."""
    _update_progress(scan_id, "correlation", "running")

    vulns = list(sync_vulnerabilities_collection().find({"scan_id": scan_id}))
    services = list(sync_services_collection().find({"scan_id": scan_id}))

    # Correlate vulns with discovered services
    for vuln in vulns:
        target = vuln.get("target", "")
        matched_services = [
            s for s in services
            if s.get("ip") in target or target in str(s.get("ip", ""))
        ]

        if matched_services:
            best_match = matched_services[0]
            sync_vulnerabilities_collection().update_one(
                {"_id": vuln["_id"]},
                {"$set": {
                    "ip": best_match.get("ip", vuln.get("ip")),
                    "port": best_match.get("port", vuln.get("port")),
                    "service": best_match.get("service", vuln.get("service")),
                }},
            )

    _update_progress(scan_id, "correlation", "completed")
    logger.info(f"[{scan_id}] Correlation completed")


# ──────────────────────────────────────────────
# Helpers
# ──────────────────────────────────────────────

def _store_raw_output(scan_id: str, tool: str, raw_output: str):
    """Store raw tool output in MongoDB before any processing."""
    doc = create_raw_output_document(
        scan_id=scan_id,
        tool=tool,
        stdout=raw_output,
    )
    sync_raw_tool_outputs_collection().insert_one(doc)


def _update_progress(scan_id: str, stage: str, status: str):
    """Update scan progress for a specific stage."""
    sync_scans_collection().update_one(
        {"scan_id": scan_id},
        {"$set": {
            f"progress.{stage}": status,
            "updated_at": utc_now_iso(),
        }},
    )
