"""Build a clean, reproducible source ZIP for Windows local acceptance."""
from __future__ import annotations

import re
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
INCLUDE = [
    "README.md",
    "CHANGELOG.md",
    "HARDWARE-VALIDATION.md",
    "LOCAL-ACCEPTANCE-0.6.md",
    "pyproject.toml",
    "requirements.txt",
    ".gitignore",
    ".github/workflows/ci.yml",
    "wifi_recon",
    "tests",
    "scripts",
]
EXCLUDED_PARTS = {
    ".git", ".venv", "venv", "__pycache__", ".pytest_cache",
    "build", "dist", ".mypy_cache", ".ruff_cache",
}
EXCLUDED_SUFFIXES = {
    ".pyc", ".pyo", ".sqlite", ".sqlite3", ".db",
    ".pcap", ".pcapng", ".geojson", ".nmea", ".log",
}


def source_files():
    for entry in INCLUDE:
        path = ROOT / entry
        if path.is_file():
            yield path
        elif path.is_dir():
            for candidate in path.rglob("*"):
                if not candidate.is_file():
                    continue
                relative = candidate.relative_to(ROOT)
                if any(part in EXCLUDED_PARTS for part in relative.parts):
                    continue
                if candidate.suffix.lower() in EXCLUDED_SUFFIXES:
                    continue
                yield candidate


def main() -> Path:
    project = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    match = re.search(r'version\s*=\s*"([^"]+)"', project)
    version = match.group(1) if match else "dev"
    output_dir = ROOT / "dist"
    output_dir.mkdir(exist_ok=True)
    output = output_dir / "wifi-recon-toolkit-hardware-first-source.zip"
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for path in sorted(set(source_files())):
            archive.write(path, path.relative_to(ROOT).as_posix())
    with zipfile.ZipFile(output) as archive:
        invalid = archive.testzip()
        if invalid:
            raise RuntimeError(f"ZIP integrity check failed at {invalid}")
    print(f"Created {output} ({output.stat().st_size} bytes)")
    return output


if __name__ == "__main__":
    main()
