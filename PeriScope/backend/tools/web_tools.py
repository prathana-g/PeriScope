"""
Web technology detection and HTTP probing tool wrappers.
Each wrapper returns a standardized result dictionary.
"""

import subprocess
import json
from config import settings
from utils.helpers import build_tool_result


def run_httpx(targets: list[str], timeout: int | None = None) -> dict:
    """
    Run httpx to probe HTTP services.
    Args:
        targets: List of domains/IPs to probe.
        timeout: Execution timeout in seconds.
    Returns standardized tool result.
    """
    timeout = timeout or settings.DEFAULT_TOOL_TIMEOUT
    try:
        # Provide targets via stdin
        targets_input = "\n".join(targets)
        cmd = [
            settings.HTTPX_PATH,
            "-silent",
            "-json",
            "-status-code",
            "-title",
            "-tech-detect",
            "-follow-redirects",
        ]

        result = subprocess.run(
            cmd,
            input=targets_input,
            capture_output=True,
            text=True,
            timeout=timeout,
        )

        raw_output = result.stdout
        probes = _parse_httpx_output(raw_output)

        return build_tool_result(
            tool="httpx",
            success=result.returncode == 0,
            raw_output=raw_output,
            parsed_data={"probes": probes, "count": len(probes)},
            error=result.stderr if result.returncode != 0 else None,
        )

    except subprocess.TimeoutExpired:
        return build_tool_result(
            tool="httpx",
            success=False,
            raw_output="",
            error=f"httpx timed out after {timeout}s",
        )
    except FileNotFoundError:
        return build_tool_result(
            tool="httpx",
            success=False,
            raw_output="",
            error=f"httpx not found at '{settings.HTTPX_PATH}'",
        )
    except Exception as e:
        return build_tool_result(
            tool="httpx",
            success=False,
            raw_output="",
            error=str(e),
        )


def _parse_httpx_output(output: str) -> list[dict]:
    """Parse httpx JSON output into structured probe results."""
    probes = []

    for line in output.strip().splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            data = json.loads(line)
            probe = {
                "url": data.get("url", ""),
                "status_code": data.get("status_code", 0),
                "title": data.get("title", ""),
                "technologies": data.get("tech", []),
                "content_length": data.get("content_length", 0),
                "web_server": data.get("webserver", ""),
                "host": data.get("host", ""),
                "is_alive": True,
            }
            probes.append(probe)
        except json.JSONDecodeError:
            continue

    return probes


def run_tech_detect(target: str, timeout: int | None = None) -> dict:
    """
    Run technology detection on a single target URL.
    Falls back to httpx tech-detect if a standalone tool is unavailable.
    Returns standardized tool result.
    """
    timeout = timeout or settings.DEFAULT_TOOL_TIMEOUT
    try:
        cmd = [
            settings.HTTPX_PATH,
            "-u", target,
            "-silent",
            "-json",
            "-tech-detect",
        ]

        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
        )

        raw_output = result.stdout
        technologies = []

        for line in raw_output.strip().splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                data = json.loads(line)
                technologies.extend(data.get("tech", []))
            except json.JSONDecodeError:
                continue

        return build_tool_result(
            tool="tech_detect",
            success=result.returncode == 0,
            raw_output=raw_output,
            parsed_data={"technologies": technologies, "count": len(technologies)},
            error=result.stderr if result.returncode != 0 else None,
        )

    except subprocess.TimeoutExpired:
        return build_tool_result(
            tool="tech_detect",
            success=False,
            raw_output="",
            error=f"Tech detection timed out after {timeout}s",
        )
    except FileNotFoundError:
        return build_tool_result(
            tool="tech_detect",
            success=False,
            raw_output="",
            error="httpx not found for tech detection",
        )
    except Exception as e:
        return build_tool_result(
            tool="tech_detect",
            success=False,
            raw_output="",
            error=str(e),
        )
