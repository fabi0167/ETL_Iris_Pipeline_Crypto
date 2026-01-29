# extract.py
from __future__ import annotations

from pathlib import Path
from urllib.parse import urlparse
import shutil
import subprocess
import requests
import wget


def filename_from_url(url: str) -> str:
    """
    Extract the filename from a URL path without hardcoding it.
    Example: .../iris.csv -> iris.csv
    """
    parsed = urlparse(url)
    name = Path(parsed.path).name
    if not name:
        raise ValueError(f"Could not derive filename from URL: {url}")
    return name


def ensure_dir(dir_path: Path) -> None:
    dir_path.mkdir(parents=True, exist_ok=True)


def extract_with_requests(url: str, input_dir: Path, chunk_size: int = 1024 * 64) -> Path:
    """
    Method 1: requests (cross-platform)
    Security:
      - No shell commands -> avoids command-line injection risk.
      - HTTPS is used by the URL and requests verifies TLS by default.
    Robustness:
      - Streaming download via iter_content(chunk_size=...) to avoid loading all into memory.
      - Raises for HTTP errors; caller can retry if needed.
    """
    ensure_dir(input_dir)
    out_path = input_dir / filename_from_url(url)

    with requests.get(url, stream=True, timeout=(10, 60)) as r:
        r.raise_for_status()
        # Stream to disk in chunks
        with open(out_path, "wb") as f:
            for chunk in r.iter_content(chunk_size=chunk_size):
                if chunk:  # filter keep-alive chunks
                    f.write(chunk)

    return out_path


def extract_with_wget(url: str, input_dir: Path) -> Path:
    """
    Method 2: wget Python module (cross-platform)
    Security:
      - No shell invocation -> avoids command-line injection risk.
      - Relies on HTTPS and underlying SSL verification.
    Robustness:
      - Simpler API, but less control than requests over streaming/chunking behavior.
      - If network drops, it may fail; caller can retry.
    """
    ensure_dir(input_dir)
    out_path = input_dir / filename_from_url(url)

    # wget.download writes directly to file path if out is provided
    wget.download(url, out=str(out_path))

    return out_path


def extract_with_curl_subprocess(url: str, input_dir: Path) -> Path:
    """
    Method 3: subprocess + curl (depends on curl being available)
    Security:
      - IMPORTANT: We call subprocess with a list and shell=False (default),
        so user-controlled strings are NOT interpreted by a shell -> mitigates command injection.
      - curl uses HTTPS and verifies TLS by default unless told otherwise.
    Robustness:
      - '--fail' makes curl exit non-zero on HTTP errors.
      - '--retry' and '--retry-all-errors' help with flaky networks.
    """
    ensure_dir(input_dir)
    out_path = input_dir / filename_from_url(url)

    curl_cmd = [
        "curl",
        "--fail",
        "--location",            # follow redirects
        "--retry", "5",          # retry a few times
        "--retry-all-errors",
        "--connect-timeout", "10",
        "--max-time", "120",
        "--output", str(out_path),
        url,
    ]

    # shell=False => safer; no command-line injection via shell parsing
    result = subprocess.run(curl_cmd, capture_output=True, text=True)
    if result.returncode != 0:
        # Clean up partial file if created
        if out_path.exists():
            try:
                out_path.unlink()
            except OSError:
                pass
        raise RuntimeError(f"curl failed ({result.returncode}): {result.stderr.strip()}")

    return out_path
