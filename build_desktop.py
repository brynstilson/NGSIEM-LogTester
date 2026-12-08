"""Build NG-SIEM Log Tester as one portable executable with PyInstaller.

    pip install -r requirements.txt -r requirements-desktop.txt
    python build_desktop.py

The result is one file: dist/NGSIEM-LogTester.exe on Windows and dist/NGSIEM-LogTester on Linux. On macOS
it is the app bundle dist/NGSIEM-LogTester.app, the form a windowed Mac app takes (PyInstaller no
longer supports single-file windowed apps there). PyInstaller can't
cross-compile: build on the operating system the executable is for. The GitHub Actions workflow
.github/workflows/desktop.yml builds all three.
"""
import os
import sys
from pathlib import Path

import PyInstaller.__main__

ROOT = Path(__file__).resolve().parent
NAME = "NGSIEM-LogTester"


def main():
    sep = os.pathsep  # PyInstaller's --add-data separator is ; on Windows and : elsewhere.
    args = [
        str(ROOT / "desktop.py"),
        "--name", NAME,
        "--onedir" if sys.platform == "darwin" else "--onefile",
        "--windowed",          # No console window on Windows and macOS.
        "--noconfirm",
        "--clean",
        "--distpath", str(ROOT / "dist"),
        "--workpath", str(ROOT / "build"),
        "--specpath", str(ROOT / "build"),
        "--add-data", f"{ROOT / 'templates'}{sep}templates",
        "--add-data", f"{ROOT / 'VERSION'}{sep}.",
        # Packages loaded by name at runtime, so PyInstaller's import scan can't see them.
        "--collect-submodules", "webview",
        "--collect-data", "webview",
        "--collect-data", "tzdata",
        "--additional-hooks-dir", str(ROOT / "packaging" / "hooks"),
        "--exclude-module", "tests",
        "--exclude-module", "pytest",
    ]
    if sys.platform.startswith("linux"):
        args += ["--hidden-import", "qtpy", "--collect-submodules", "qtpy", "--exclude-module", "gi"]
    PyInstaller.__main__.run(args)


if __name__ == "__main__":
    main()
