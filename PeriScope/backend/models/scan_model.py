"""
Scan model for PeriScope.
Defines scan document structure and state transition methods.
"""

from datetime import datetime
from typing import Optional
from pydantic import BaseModel, Field
from utils.helpers import generate_scan_id, utc_now_iso


# --- Valid scan states ---
VALID_STATES = {"queued", "running", "completed", "failed"}

VALID_TRANSITIONS = {
    "queued": {"running", "failed"},
    "running": {"completed", "failed"},
    "completed": set(),
    "failed": set(),
}


# --- Pydantic request/response models ---

class ScanRequest(BaseModel):
    """Request model for creating a new scan."""
    target: str = Field(..., description="Target domain or IP to scan")
    scan_type: str = Field(default="full", description="Type of scan: full, subdomain, port, vuln")
    options: dict = Field(default_factory=dict, description="Additional scan options")


class ScanResponse(BaseModel):
    """Response model for scan data."""
    scan_id: str
    target: str
    status: str
    scan_type: str
    created_at: str
    updated_at: str
    started_at: Optional[str] = None
    completed_at: Optional[str] = None
    options: dict = {}
    progress: dict = {}


class ScanListResponse(BaseModel):
    """Response model for scan list."""
    scans: list[ScanResponse]
    total: int


# --- Scan document builder ---

def create_scan_document(target: str, scan_type: str = "full", options: dict | None = None) -> dict:
    """Build a new scan document for MongoDB insertion."""
    now = utc_now_iso()
    return {
        "scan_id": generate_scan_id(),
        "target": target,
        "status": "queued",
        "scan_type": scan_type,
        "options": options or {},
        "progress": {
            "subdomain_enum": "pending",
            "dns_resolution": "pending",
            "port_scan": "pending",
            "http_probe": "pending",
            "tech_detect": "pending",
            "vuln_scan": "pending",
            "correlation": "pending",
        },
        "created_at": now,
        "updated_at": now,
        "started_at": None,
        "completed_at": None,
    }


# --- Scan state transition helpers (operate on dict documents) ---

class ScanStateManager:
    """
    Manages scan state transitions with validation and timestamp updates.
    Operates on scan dictionaries from MongoDB.
    """

    @staticmethod
    def validate_transition(current_state: str, new_state: str) -> bool:
        """Check if a state transition is valid."""
        if current_state not in VALID_TRANSITIONS:
            return False
        return new_state in VALID_TRANSITIONS[current_state]

    @staticmethod
    def set_running(scan: dict) -> dict:
        """Transition scan to running state."""
        if not ScanStateManager.validate_transition(scan["status"], "running"):
            raise ValueError(f"Cannot transition from '{scan['status']}' to 'running'")
        now = utc_now_iso()
        scan["status"] = "running"
        scan["started_at"] = now
        scan["updated_at"] = now
        return scan

    @staticmethod
    def set_completed(scan: dict) -> dict:
        """Transition scan to completed state."""
        if not ScanStateManager.validate_transition(scan["status"], "completed"):
            raise ValueError(f"Cannot transition from '{scan['status']}' to 'completed'")
        now = utc_now_iso()
        scan["status"] = "completed"
        scan["completed_at"] = now
        scan["updated_at"] = now
        return scan

    @staticmethod
    def set_failed(scan: dict, error: str = "") -> dict:
        """Transition scan to failed state."""
        if not ScanStateManager.validate_transition(scan["status"], "failed"):
            raise ValueError(f"Cannot transition from '{scan['status']}' to 'failed'")
        now = utc_now_iso()
        scan["status"] = "failed"
        scan["completed_at"] = now
        scan["updated_at"] = now
        scan["error"] = error
        return scan

    @staticmethod
    def update_progress(scan: dict, stage: str, status: str) -> dict:
        """Update progress for a specific scan stage."""
        if stage in scan.get("progress", {}):
            scan["progress"][stage] = status
            scan["updated_at"] = utc_now_iso()
        return scan
