"""
Asset model for PeriScope.
Defines asset-related document structures for subdomains, services, and vulnerabilities.
"""

from pydantic import BaseModel, Field
from typing import Optional
from utils.helpers import utc_now_iso


# --- Pydantic response models ---

class SubdomainResponse(BaseModel):
    subdomain: str
    ip: Optional[str] = None
    scan_id: str
    source: str = ""
    is_alive: bool = False
    created_at: str = ""


class ServiceResponse(BaseModel):
    ip: str
    port: int
    protocol: str = "tcp"
    service: str = ""
    version: str = ""
    scan_id: str
    created_at: str = ""


class VulnerabilityResponse(BaseModel):
    vuln_id: str = ""
    name: str
    severity: str
    description: str = ""
    target: str
    port: Optional[int] = None
    ip: Optional[str] = None
    domain: Optional[str] = None
    service: Optional[str] = None
    risk_score: float = 0.0
    priority: str = "Unknown"
    scan_id: str
    created_at: str = ""


class AssetSummaryResponse(BaseModel):
    scan_id: str
    total_subdomains: int = 0
    total_services: int = 0
    total_vulnerabilities: int = 0
    severity_breakdown: dict = {}


# --- Document builders ---

def create_subdomain_document(
    scan_id: str,
    subdomain: str,
    ip: str | None = None,
    source: str = "",
    is_alive: bool = False,
) -> dict:
    """Build a subdomain document for MongoDB insertion."""
    return {
        "scan_id": scan_id,
        "subdomain": subdomain,
        "domain": ".".join(subdomain.split(".")[-2:]) if "." in subdomain else subdomain,
        "ip": ip,
        "source": source,
        "is_alive": is_alive,
        "created_at": utc_now_iso(),
    }


def create_service_document(
    scan_id: str,
    ip: str,
    port: int,
    protocol: str = "tcp",
    service: str = "",
    version: str = "",
    banner: str = "",
) -> dict:
    """Build a service document for MongoDB insertion."""
    return {
        "scan_id": scan_id,
        "ip": ip,
        "port": port,
        "protocol": protocol,
        "service": service,
        "version": version,
        "banner": banner,
        "created_at": utc_now_iso(),
    }


def create_vulnerability_document(
    scan_id: str,
    name: str,
    severity: str,
    target: str,
    vuln_id: str = "",
    description: str = "",
    port: int | None = None,
    ip: str | None = None,
    domain: str | None = None,
    service: str | None = None,
    risk_score: float = 0.0,
    priority: str = "Unknown",
    reference: str = "",
) -> dict:
    """Build a vulnerability document for MongoDB insertion."""
    return {
        "scan_id": scan_id,
        "vuln_id": vuln_id,
        "name": name,
        "severity": severity,
        "description": description,
        "target": target,
        "port": port,
        "ip": ip,
        "domain": domain,
        "service": service,
        "risk_score": risk_score,
        "priority": priority,
        "reference": reference,
        "created_at": utc_now_iso(),
    }


def create_raw_output_document(
    scan_id: str,
    tool: str,
    stdout: str,
    stderr: str = "",
    return_code: int = 0,
) -> dict:
    """Build a raw tool output document for MongoDB preservation."""
    return {
        "scan_id": scan_id,
        "tool": tool,
        "stdout": stdout,
        "stderr": stderr,
        "return_code": return_code,
        "created_at": utc_now_iso(),
    }
