"""Where the app reads its bundled files and writes its data.

From source, both are the application directory, as before. In the desktop executable (PyInstaller),
bundled files (templates, VERSION) are unpacked to a temporary folder that is deleted on exit, so
data goes to a folder that persists:

1. NGSIEM_LOGTESTER_DATA_DIR, if set.
2. A "NGSIEM-LogTester-data" folder beside the executable, so a portable copy keeps its data with it.
3. If that folder can't be written (for example under Program Files), the user's application data:
   %LOCALAPPDATA%\\NGSIEM-LogTester on Windows, ~/Library/Application Support/NGSIEM-LogTester on macOS,
   and $XDG_DATA_HOME/NGSIEM-LogTester (~/.local/share) elsewhere.
"""
import os
import sys
from pathlib import Path

APP_NAME = "NGSIEM-LogTester"
SOURCE_DIR = Path(__file__).resolve().parent


def frozen():
    return bool(getattr(sys, "frozen", False))


def resource_dir():
    """Read-only files shipped with the app."""
    return Path(getattr(sys, "_MEIPASS", SOURCE_DIR))


def _writable(folder):
    try:
        folder.mkdir(parents=True, exist_ok=True)
        probe = folder / ".write-test"
        probe.write_text("", encoding="utf-8")
        probe.unlink()
        return True
    except OSError:
        return False


def _user_data_dir():
    if sys.platform == "win32":
        base = Path(os.environ.get("LOCALAPPDATA") or Path.home() / "AppData" / "Local")
    elif sys.platform == "darwin":
        base = Path.home() / "Library" / "Application Support"
    else:
        base = Path(os.environ.get("XDG_DATA_HOME") or Path.home() / ".local" / "share")
    return base / APP_NAME


_data_dir = None


def data_dir():
    """The folder for settings, saved logs, the forensic log, the parser cache and .env."""
    global _data_dir
    if _data_dir is None:
        override = os.environ.get("NGSIEM_LOGTESTER_DATA_DIR")
        if override:
            _data_dir = Path(override).expanduser().resolve()
        elif not frozen():
            _data_dir = SOURCE_DIR
        else:
            beside = Path(sys.executable).resolve().parent / f"{APP_NAME}-data"
            _data_dir = beside if _writable(beside) else _user_data_dir()
        _data_dir.mkdir(parents=True, exist_ok=True)
    return _data_dir
