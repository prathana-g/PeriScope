"""
Vulnerability scanning tool wrappers.
Each wrapper returns a standardized result dictionary.
"""

import subprocess
import json
from config import settings
from utils.helpers import build_tool_result


def run_nuclei(target: str, templates: str = "", timeout: int | None = None) -> dict:
    """
    Run nuclei for vulnerability scanning.
    Args:
        target: URL or host to scan.
        templates: Path to specific template directory (optional).
        timeout: Execution timeout in seconds.
    Returns standardized tool result.
    """
    timeout = timeout or settings.DEFAULT_TOOL_TIMEOUT
    try:
        cmd = [settings.NUCLEI_PATH, "-u", target, "-json", "-silent"]
        if templates:
            cmd.extend(["-t", templates])

        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
        )

        raw_output = result.stdout
        vulnerabilities = _parse_nuclei_output(raw_output)

        return build_tool_result(
            tool="nuclei",
            success=result.returncode == 0,
            raw_output=raw_output,
            parsed_data={
                "vulnerabilities": vulnerabilities,
                "count": len(vulnerabilities),
            },
            error=result.stderr if result.returncode != 0 else None,
        )

    except subprocess.TimeoutExpired:
        return build_tool_result(
            tool="nuclei",
            success=False,
            raw_output="",
            error=f"Nuclei timed out after {timeout}s",
        )
    except FileNotFoundError:
        return build_tool_result(
            tool="nuclei",
            success=False,
            raw_output="",
            error=f"nuclei not found at '{settings.NUCLEI_PATH}'",
        )
    except Exception as e:
        return build_tool_result(
            tool="nuclei",
            success=False,
            raw_output="",
            error=str(e),
        )


def _parse_nuclei_output(output: str) -> list[dict]:
    """Parse nuclei JSON output into structured vulnerability records."""
    vulnerabilities = []

    for line in output.strip().splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            data = json.loads(line)
            info = data.get("info", {})
            vuln = {
                "vuln_id": data.get("template-id", ""),
                "name": info.get("name", "Unknown"),
                "severity": info.get("severity", "info"),
                "description": info.get("description", ""),
                "target": data.get("host", data.get("matched-at", "")),
                "reference": ", ".join(info.get("reference", [])) if isinstance(info.get("reference"), list) else str(info.get("reference", "")),
                "matcher_name": data.get("matcher-name", ""),
                "type": data.get("type", ""),
            }
            vulnerabilities.append(vuln)
        except json.JSONDecodeError:
            continue

    return vulnerabilities
