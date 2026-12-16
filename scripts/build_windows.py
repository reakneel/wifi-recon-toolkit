"""Build the Windows desktop app as a portable folder and optional Inno Setup installer."""
from __future__ import annotations

import argparse
import os
import re
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
APP_NAME = "WiFiReconToolkit"
DOCS = ("README.md", "CHANGELOG.md", "HARDWARE-VALIDATION.md", "LOCAL-ACCEPTANCE-0.6.md")


def project_version() -> str:
    text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    match = re.search(r'(?m)^version\s*=\s*"([^"]+)"', text)
    if not match:
        raise RuntimeError("Cannot determine project version from pyproject.toml.")
    return match.group(1)


def find_iscc() -> str:
    configured = os.environ.get("ISCC_EXE")
    candidates = [
        Path(configured) if configured else None,
        Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")) / "Inno Setup 6" / "ISCC.exe",
        Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "Inno Setup 6" / "ISCC.exe",
    ]
    for candidate in candidates:
        if candidate and candidate.is_file():
            return str(candidate)
    found = shutil.which("ISCC.exe") or shutil.which("ISCC")
    if found:
        return found
    raise RuntimeError("Inno Setup 6 compiler (ISCC.exe) was not found.")


def make_portable_zip(app_dir: Path, version: str, output_dir: Path) -> Path:
    archive_path = output_dir / f"{APP_NAME}-Portable-{version}-win-x64.zip"
    with zipfile.ZipFile(archive_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
        for path in sorted(item for item in app_dir.rglob("*") if item.is_file()):
            archive.write(path, Path(APP_NAME) / path.relative_to(app_dir))
    with zipfile.ZipFile(archive_path) as archive:
        bad_member = archive.testzip()
        if bad_member:
            raise RuntimeError(f"Portable ZIP integrity check failed: {bad_member}")
    return archive_path


def build(installer: bool) -> list[Path]:
    if os.name != "nt":
        raise RuntimeError("The Windows executable must be built on Windows.")
    version = project_version()
    output_dir = ROOT / "dist"
    work_dir = ROOT / "build" / "pyinstaller"
    spec_dir = ROOT / "build" / "spec"
    output_dir.mkdir(exist_ok=True)

    command = [
        sys.executable, "-m", "PyInstaller",
        "--noconfirm", "--clean", "--windowed", "--onedir",
        "--name", APP_NAME,
        "--distpath", str(output_dir),
        "--workpath", str(work_dir),
        "--specpath", str(spec_dir),
        "--collect-all", "bleak",
        "--hidden-import", "serial",
        "--hidden-import", "serial.tools.list_ports",
        "--hidden-import", "winrt.windows.devices.bluetooth",
        "--hidden-import", "winrt.windows.devices.bluetooth.advertisement",
        "--hidden-import", "winrt.windows.devices.enumeration",
        "--hidden-import", "winrt.windows.devices.radios",
        "--hidden-import", "winrt.windows.foundation",
        "--hidden-import", "winrt.windows.storage.streams",
        "--paths", str(ROOT),
        str(ROOT / "wifi_recon" / "main.py"),
    ]
    subprocess.run(command, cwd=ROOT, check=True)

    app_dir = output_dir / APP_NAME
    executable = app_dir / f"{APP_NAME}.exe"
    if not executable.is_file():
        raise RuntimeError(f"PyInstaller completed without the expected executable: {executable}")
    for name in DOCS:
        source = ROOT / name
        if source.is_file():
            shutil.copy2(source, app_dir / name)

    artifacts = [executable, make_portable_zip(app_dir, version, output_dir)]
    if installer:
        compiler = find_iscc()
        installer_script = ROOT / "installer" / "WiFiReconToolkit.iss"
        subprocess.run([
            compiler,
            f"/DAppVersion={version}",
            f"/DSourceDir={app_dir}",
            f"/DOutputDir={output_dir}",
            str(installer_script),
        ], cwd=ROOT, check=True)
        installer_path = output_dir / f"WiFiReconToolkit-Setup-{version}.exe"
        if not installer_path.is_file():
            raise RuntimeError(f"Inno Setup did not produce the expected installer: {installer_path}")
        artifacts.append(installer_path)
    return artifacts


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--installer", action="store_true", help="also compile the Inno Setup installer")
    args = parser.parse_args()
    for artifact in build(installer=args.installer):
        print(f"Built: {artifact} ({artifact.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
