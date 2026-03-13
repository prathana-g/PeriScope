"""
Utility helpers for PeriScope.
Common functions used across the application.
"""

import uuid
from datetime import datetime, timezone


def generate_scan_id() -> str:
    """Generate a unique scan identifier."""
    return f"scan_{uuid.uuid4().hex[:12]}"


def utc_now() -> datetime:
    """Return current UTC datetime."""
    return datetime.now(timezone.utc)


def utc_now_iso() -> str:
    """Return current UTC datetime as ISO 8601 string."""
    return utc_now().isoformat()


def calculate_risk_score(severity: str, exploitability: float = 0.5, impact: float = 0.5) -> float:
    """
    Calculate a risk score based on severity, exploitability, and impact.
    Returns a score between 0.0 and 10.0.
    """
    severity_weights = {
        "critical": 1.0,
        "high": 0.8,
        "medium": 0.5,
        "low": 0.2,
        "info": 0.05,
    }
    weight = severity_weights.get(severity.lower(), 0.1)
    score = round((weight * 5) + (exploitability * 2.5) + (impact * 2.5), 2)
    return min(score, 10.0)


def severity_to_priority(severity: str) -> str:
    """Map vulnerability severity to priority level."""
    mapping = {
        "critical": "Critical",
        "high": "High",
        "medium": "Medium",
        "low": "Low",
        "info": "Info",
    }
    return mapping.get(severity.lower(), "Unknown")


def build_tool_result(
    tool: str,
    success: bool,
    raw_output: str,
    parsed_data: dict | None = None,
    error: str | None = None,
) -> dict:
    """
    Build a standardized tool result dictionary.
    Every tool wrapper must return this format.
    """
    return {
        "tool": tool,
        "success": success,
        "raw_output": raw_output,
        "error": error,
        "parsed_data": parsed_data or {},
    }
