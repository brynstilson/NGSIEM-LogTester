"""Custom log entries that operators save and load again from the page.

Entries live in custom_logs.json in the application directory, left out of Git, so each installation
keeps its own. They are shared by everyone who uses the installation. The same {{ISO_MS}}-style
timestamp tokens as the built-in samples are filled in when an entry is loaded.
"""
import json
import os
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path

from paths import data_dir

APP_DIR = data_dir()
MAX_NAME = 80
MAX_LOG_CHARS = 256 * 1024
MAX_ENTRIES = 500


class CustomLogError(ValueError):
    """An entry that can't be saved."""


class CustomLogs:
    def __init__(self, path=None):
        self.path = Path(path or os.environ.get("APP_CUSTOM_LOGS_PATH") or APP_DIR / "custom_logs.json").resolve()
        self._lock = threading.Lock()

    def list(self):
        """What the dropdown needs, without the logs themselves, sorted by name."""
        entries = [{key: entry.get(key) for key in ("id", "name", "mode", "saved_by", "updated")}
                   for entry in self._read()]
        return sorted(entries, key=lambda entry: entry["name"].lower())

    def get(self, entry_id):
        return next((entry for entry in self._read() if entry["id"] == entry_id), None)

    def save(self, name, log, mode, saved_by=None, modes=()):
        """Save an entry, replacing one with the same name. Returns (entry, replaced)."""
        if not isinstance(name, str) or not isinstance(log, str) or not isinstance(mode, str):
            raise CustomLogError("The name, log and send mode must be text.")
        name = " ".join(name.split())
        if not name:
            raise CustomLogError("Enter a name for the log.")
        if len(name) > MAX_NAME:
            raise CustomLogError(f"The name can be at most {MAX_NAME} characters.")
        if any(ord(c) < 32 for c in name):
            raise CustomLogError("The name contains control characters.")
        if not log.strip():
            raise CustomLogError("The log is empty, so there's nothing to save.")
        if len(log) > MAX_LOG_CHARS:
            raise CustomLogError(f"The log can be at most {MAX_LOG_CHARS // 1024} KB.")
        if modes and mode not in modes:
            raise CustomLogError("Unknown send mode.")
        now = datetime.now(timezone.utc).isoformat(timespec="seconds")
        with self._lock:
            entries = self._read()
            existing = next((e for e in entries if e["name"].lower() == name.lower()), None)
            if existing is None and len(entries) >= MAX_ENTRIES:
                raise CustomLogError(f"There are already {MAX_ENTRIES} saved logs. Delete some first.")
            entry = {
                "id": existing["id"] if existing else uuid.uuid4().hex,
                "name": name,
                "log": log,
                "mode": mode,
                "saved_by": saved_by,
                "created": existing.get("created", now) if existing else now,
                "updated": now,
            }
            entries = [e for e in entries if e is not existing] + [entry]
            self._write(entries)
        return entry, existing is not None

    def delete(self, entry_id):
        """Remove an entry. Returns it, or None if there was no such entry."""
        with self._lock:
            entries = self._read()
            entry = next((e for e in entries if e["id"] == entry_id), None)
            if entry is not None:
                self._write([e for e in entries if e is not entry])
        return entry

    def _read(self):
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return []
        entries = data.get("entries") if isinstance(data, dict) else None
        return [e for e in entries or [] if isinstance(e, dict) and isinstance(e.get("id"), str)
                and isinstance(e.get("name"), str) and isinstance(e.get("log"), str)]

    def _write(self, entries):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        temporary = self.path.with_suffix(".tmp")
        temporary.write_text(json.dumps({"entries": entries}, indent=2), encoding="utf-8")
        temporary.replace(self.path)
