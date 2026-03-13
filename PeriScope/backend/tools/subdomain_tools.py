"""
Subdomain enumeration tool wrappers.
Each wrapper returns a standardized result dictionary.
"""

import subprocess
import json
from config import settings
from utils.helpers import build_tool_result


def run_subfinder(target: str, timeout: int | None = None) -> dict:
    """
    Run subfinder for subdomain enumeration.
    Returns standardized tool result.
    """
    timeout = timeout or settings.DEFAULT_TOOL_TIMEOUT
    try:
        result = subprocess.run(
            [
                settings.SUBFINDER_PATH,
                "-d", target,
                "-silent",
                "-json",
                "-timeout", str(min(timeout, 120)),
            ],
            capture_output=True,
            text=True,
            timeout=timeout,
        )

        raw_output = result.stdout
        subdomains = []

        for line in raw_output.strip().splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                data = json.loads(line)
                subdomains.append({
                    "subdomain": data.get("host", ""),
                    "source": data.get("source", "subfinder"),
                })
            except json.JSONDecodeError:
                # Treat as plain text subdomain
                subdomains.append({
                    "subdomain": line,
                    "source": "subfinder",
                })

        return build_tool_result(
            tool="subfinder",
            success=result.returncode == 0,
            raw_output=raw_output,
            parsed_data={"subdomains": subdomains, "count": len(subdomains)},
            error=result.stderr if result.returncode != 0 else None,
        )

    except subprocess.TimeoutExpired:
        return build_tool_result(
            tool="subfinder",
            success=False,
            raw_output="",
            error=f"Subfinder timed out after {timeout}s",
        )
    except FileNotFoundError:
        return build_tool_result(
            tool="subfinder",
            success=False,
            raw_output="",
            error=f"subfinder not found at '{settings.SUBFINDER_PATH}'",
        )
    except Exception as e:
        return build_tool_result(
            tool="subfinder",
            success=False,
            raw_output="",
            error=str(e),
        )


def run_amass(target: str, timeout: int | None = None) -> dict:
    """
    Run amass for subdomain enumeration.
    Returns standardized tool result.
    """
    timeout = timeout or settings.DEFAULT_TOOL_TIMEOUT
    # Quick check if amass binary exists to avoid useless waiting
    import shutil
    if not shutil.which(settings.AMASS_PATH):
        return build_tool_result(
            tool="amass",
            success=False,
            raw_output="",
            error=f"amass not found at '{settings.AMASS_PATH}' (skipped)",
        )
    try:
        result = subprocess.run(
            [settings.AMASS_PATH, "enum", "-passive", "-d", target],
            capture_output=True,
            text=True,
            timeout=timeout,
        )

        raw_output = result.stdout
        subdomains = []

        for line in raw_output.strip().splitlines():
            line = line.strip()
            if line:
                subdomains.append({
                    "subdomain": line,
                    "source": "amass",
                })

        return build_tool_result(
            tool="amass",
            success=result.returncode == 0,
            raw_output=raw_output,
            parsed_data={"subdomains": subdomains, "count": len(subdomains)},
            error=result.stderr if result.returncode != 0 else None,
        )

    except subprocess.TimeoutExpired:
        return build_tool_result(
            tool="amass",
            success=False,
            raw_output="",
            error=f"Amass timed out after {timeout}s",
        )
    except FileNotFoundError:
        return build_tool_result(
            tool="amass",
            success=False,
            raw_output="",
            error=f"amass not found at '{settings.AMASS_PATH}'",
        )
    except Exception as e:
        return build_tool_result(
            tool="amass",
            success=False,
            raw_output="",
            error=str(e),
        )
