"""
Port scanning tool wrappers.
Each wrapper returns a standardized result dictionary.
"""

import subprocess
import re
from config import settings
from utils.helpers import build_tool_result


def run_nmap(target: str, ports: str = "-", timeout: int | None = None) -> dict:
    """
    Run nmap for port scanning.
    Args:
        target: IP address or hostname to scan.
        ports: Port range (default "-" means all ports).
        timeout: Execution timeout in seconds.
    Returns standardized tool result.
    """
    timeout = timeout or settings.DEFAULT_TOOL_TIMEOUT
    try:
        cmd = [
            settings.NMAP_PATH,
            "-sV",             # Service version detection
            "-T4",             # Aggressive timing
            "--open",          # Only show open ports
            "-p", ports,
            target,
        ]

        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
        )

        raw_output = result.stdout
        services = _parse_nmap_output(raw_output)

        return build_tool_result(
            tool="nmap",
            success=result.returncode == 0,
            raw_output=raw_output,
            parsed_data={"services": services, "count": len(services)},
            error=result.stderr if result.returncode != 0 else None,
        )

    except subprocess.TimeoutExpired:
        return build_tool_result(
            tool="nmap",
            success=False,
            raw_output="",
            error=f"Nmap timed out after {timeout}s",
        )
    except FileNotFoundError:
        return build_tool_result(
            tool="nmap",
            success=False,
            raw_output="",
            error=f"nmap not found at '{settings.NMAP_PATH}'",
        )
    except Exception as e:
        return build_tool_result(
            tool="nmap",
            success=False,
            raw_output="",
            error=str(e),
        )


def _parse_nmap_output(output: str) -> list[dict]:
    """Parse nmap text output into structured service records."""
    services = []
    # Match lines like: 80/tcp   open  http    Apache httpd 2.4.41
    port_pattern = re.compile(
        r"^(\d+)/(tcp|udp)\s+open\s+(\S+)\s*(.*)?$", re.MULTILINE
    )

    for match in port_pattern.finditer(output):
        port = int(match.group(1))
        protocol = match.group(2)
        service_name = match.group(3)
        version_info = match.group(4).strip() if match.group(4) else ""

        services.append({
            "port": port,
            "protocol": protocol,
            "service": service_name,
            "version": version_info,
        })

    return services
