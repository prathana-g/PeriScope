"""
API v1 scan routes for PeriScope.
Routes are thin: validate input, call service, return response.
"""

from fastapi import APIRouter, HTTPException, Query
from models.scan_model import ScanRequest, ScanResponse, ScanListResponse
from services import scan_service

router = APIRouter(prefix="/scans", tags=["Scans"])


@router.post("/", response_model=ScanResponse, status_code=201)
async def create_scan(request: ScanRequest):
    """Create and dispatch a new scan."""
    scan = await scan_service.create_scan(
        target=request.target,
        scan_type=request.scan_type,
        options=request.options,
    )
    return scan


@router.get("/", response_model=ScanListResponse)
async def list_scans(
    skip: int = Query(0, ge=0),
    limit: int = Query(20, ge=1, le=100),
    status: str | None = Query(None),
    target: str | None = Query(None),
):
    """List all scans with optional filtering and pagination."""
    return await scan_service.list_scans(
        skip=skip, limit=limit, status=status, target=target
    )


@router.get("/{scan_id}", response_model=ScanResponse)
async def get_scan(scan_id: str):
    """Get a specific scan by ID."""
    scan = await scan_service.get_scan(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    return scan


@router.delete("/{scan_id}")
async def delete_scan(scan_id: str):
    """Delete a scan and all associated data."""
    deleted = await scan_service.delete_scan(scan_id)
    if not deleted:
        raise HTTPException(status_code=404, detail="Scan not found")
    return {"message": "Scan deleted successfully"}


@router.get("/{scan_id}/subdomains")
async def get_scan_subdomains(scan_id: str):
    """Get all subdomains discovered in a scan."""
    scan = await scan_service.get_scan(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    subdomains = await scan_service.get_scan_subdomains(scan_id)
    return {"scan_id": scan_id, "subdomains": subdomains, "total": len(subdomains)}


@router.get("/{scan_id}/services")
async def get_scan_services(scan_id: str):
    """Get all services discovered in a scan."""
    scan = await scan_service.get_scan(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    services = await scan_service.get_scan_services(scan_id)
    return {"scan_id": scan_id, "services": services, "total": len(services)}


@router.get("/{scan_id}/vulnerabilities")
async def get_scan_vulnerabilities(scan_id: str):
    """Get all vulnerabilities found in a scan."""
    scan = await scan_service.get_scan(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    vulnerabilities = await scan_service.get_scan_vulnerabilities(scan_id)
    return {"scan_id": scan_id, "vulnerabilities": vulnerabilities, "total": len(vulnerabilities)}


@router.get("/{scan_id}/summary")
async def get_scan_summary(scan_id: str):
    """Get an aggregated summary of scan results."""
    scan = await scan_service.get_scan(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    return await scan_service.get_scan_summary(scan_id)


@router.get("/compare/{scan_id_1}/{scan_id_2}")
async def compare_scans(scan_id_1: str, scan_id_2: str):
    """Compare two scans and return the delta."""
    s1 = await scan_service.get_scan(scan_id_1)
    s2 = await scan_service.get_scan(scan_id_2)
    if not s1 or not s2:
        raise HTTPException(status_code=404, detail="One or both scans not found")
    return await scan_service.compare_scans(scan_id_1, scan_id_2)
