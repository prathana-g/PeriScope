"""
Scan service layer for PeriScope.
All business logic for scan management lives here.
"""

from utils.db import (
    scans_collection,
    subdomains_collection,
    services_collection,
    vulnerabilities_collection,
    raw_tool_outputs_collection,
    scan_history_collection,
)
from models.scan_model import create_scan_document, ScanResponse, ScanListResponse
from tasks.recon_tasks import run_scan


async def create_scan(target: str, scan_type: str = "full", options: dict | None = None) -> ScanResponse:
    """
    Create a new scan and dispatch it to Celery.
    Returns immediately after queuing.
    """
    scan_doc = create_scan_document(target=target, scan_type=scan_type, options=options)
    await scans_collection().insert_one(scan_doc)

    # Dispatch to Celery (non-blocking)
    run_scan.delay(scan_doc["scan_id"])

    return _scan_doc_to_response(scan_doc)


async def get_scan(scan_id: str) -> ScanResponse | None:
    """Retrieve a single scan by ID."""
    scan = await scans_collection().find_one({"scan_id": scan_id}, {"_id": 0})
    if not scan:
        return None
    return _scan_doc_to_response(scan)


async def list_scans(
    skip: int = 0,
    limit: int = 20,
    status: str | None = None,
    target: str | None = None,
) -> ScanListResponse:
    """List scans with optional filters and pagination."""
    query = {}
    if status:
        query["status"] = status
    if target:
        query["target"] = {"$regex": target, "$options": "i"}

    total = await scans_collection().count_documents(query)
    cursor = scans_collection().find(query, {"_id": 0}).sort("created_at", -1).skip(skip).limit(limit)
    scans = await cursor.to_list(length=limit)

    return ScanListResponse(
        scans=[_scan_doc_to_response(s) for s in scans],
        total=total,
    )


async def delete_scan(scan_id: str) -> bool:
    """Delete a scan and all associated data."""
    result = await scans_collection().delete_one({"scan_id": scan_id})
    if result.deleted_count == 0:
        return False

    # Clean up associated data
    await subdomains_collection().delete_many({"scan_id": scan_id})
    await services_collection().delete_many({"scan_id": scan_id})
    await vulnerabilities_collection().delete_many({"scan_id": scan_id})
    await raw_tool_outputs_collection().delete_many({"scan_id": scan_id})
    await scan_history_collection().delete_many({"scan_id": scan_id})

    return True


async def get_scan_subdomains(scan_id: str) -> list[dict]:
    """Get all subdomains discovered in a scan."""
    cursor = subdomains_collection().find({"scan_id": scan_id}, {"_id": 0})
    return await cursor.to_list(length=10000)


async def get_scan_services(scan_id: str) -> list[dict]:
    """Get all services discovered in a scan."""
    cursor = services_collection().find({"scan_id": scan_id}, {"_id": 0})
    return await cursor.to_list(length=10000)


async def get_scan_vulnerabilities(scan_id: str) -> list[dict]:
    """Get all vulnerabilities found in a scan."""
    cursor = vulnerabilities_collection().find({"scan_id": scan_id}, {"_id": 0})
    return await cursor.to_list(length=10000)


async def get_scan_summary(scan_id: str) -> dict:
    """Get an aggregated summary of scan results."""
    total_subdomains = await subdomains_collection().count_documents({"scan_id": scan_id})
    total_services = await services_collection().count_documents({"scan_id": scan_id})
    total_vulns = await vulnerabilities_collection().count_documents({"scan_id": scan_id})

    # Severity breakdown
    pipeline = [
        {"$match": {"scan_id": scan_id}},
        {"$group": {"_id": "$severity", "count": {"$sum": 1}}},
    ]
    severity_cursor = vulnerabilities_collection().aggregate(pipeline)
    severity_list = await severity_cursor.to_list(length=100)
    severity_breakdown = {item["_id"]: item["count"] for item in severity_list}

    return {
        "scan_id": scan_id,
        "total_subdomains": total_subdomains,
        "total_services": total_services,
        "total_vulnerabilities": total_vulns,
        "severity_breakdown": severity_breakdown,
    }


async def compare_scans(scan_id_1: str, scan_id_2: str) -> dict:
    """Compare two scans and return delta information."""
    subs_1 = set()
    subs_2 = set()

    cursor1 = subdomains_collection().find({"scan_id": scan_id_1}, {"subdomain": 1})
    async for doc in cursor1:
        subs_1.add(doc["subdomain"])

    cursor2 = subdomains_collection().find({"scan_id": scan_id_2}, {"subdomain": 1})
    async for doc in cursor2:
        subs_2.add(doc["subdomain"])

    vuln_count_1 = await vulnerabilities_collection().count_documents({"scan_id": scan_id_1})
    vuln_count_2 = await vulnerabilities_collection().count_documents({"scan_id": scan_id_2})

    services_count_1 = await services_collection().count_documents({"scan_id": scan_id_1})
    services_count_2 = await services_collection().count_documents({"scan_id": scan_id_2})

    return {
        "scan_id_1": scan_id_1,
        "scan_id_2": scan_id_2,
        "subdomains": {
            "added": list(subs_2 - subs_1),
            "removed": list(subs_1 - subs_2),
            "common": list(subs_1 & subs_2),
        },
        "vulnerabilities": {
            "scan_1_count": vuln_count_1,
            "scan_2_count": vuln_count_2,
            "delta": vuln_count_2 - vuln_count_1,
        },
        "services": {
            "scan_1_count": services_count_1,
            "scan_2_count": services_count_2,
            "delta": services_count_2 - services_count_1,
        },
    }


# --- Helpers ---

def _scan_doc_to_response(scan: dict) -> ScanResponse:
    """Convert a MongoDB scan document to a ScanResponse."""
    return ScanResponse(
        scan_id=scan["scan_id"],
        target=scan["target"],
        status=scan["status"],
        scan_type=scan.get("scan_type", "full"),
        created_at=scan["created_at"],
        updated_at=scan["updated_at"],
        started_at=scan.get("started_at"),
        completed_at=scan.get("completed_at"),
        options=scan.get("options", {}),
        progress=scan.get("progress", {}),
    )
