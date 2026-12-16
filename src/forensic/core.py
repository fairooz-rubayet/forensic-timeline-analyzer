"""Forensic timeline analyzer: inventories a filesystem snapshot, builds a sorted
timeline and flags persistence indicators.

Uses only the Python standard library.  A 'snapshot' is a dictionary describing
every file found under a root directory.  The timeline orders files by modification
time (newest first) and flags common persistence locations and suspicious patterns.
"""

from __future__ import annotations

import hashlib
import os
import stat
from dataclasses import dataclass
from datetime import datetime
from typing import Dict, List, Optional, Set, Tuple

# ---------------------------------------------------------------------------
# Core data types
# ---------------------------------------------------------------------------

@dataclass
class FileEntry:
    """Metadata for one file captured in a filesystem snapshot."""

    path: str                    # absolute or relative path (os.sep separated)
    mtime: float                 # time.stamp of last modification
    size: int                    # total size in bytes
    is_dir: bool = False         # True if the entry is a directory
    perms: int = 0               # stat file mode bits
    md5: Optional[str] = None    # hex digest of content hash (None for dirs)
    description: str = ""        # free‑form note

    # ---- derived properties -----------------------------------------------
    def human_mtime(self) -> str:
        return datetime.fromtimestamp(self.mtime).isoformat()

    def human_size(self) -> str:
        if self.is_dir:
            return "<dir>"
        if self.size < 1024:
            return f"{self.size} B"
        if self.size < 1024 ** 2:
            return f"{self.size / 1024:.1f} KB"
        return f"{self.size / (1024 ** 2):.1f} MB"

    def human_mtime_pretty(self) -> str:
        return datetime.fromtimestamp(self.mtime).strftime("%Y-%m-%d %H:%M:%S")


# ---------------------------------------------------------------------------
# Snapshot creation
# ---------------------------------------------------------------------------

def _hash_file(path: str) -> Optional[str]:
    """Return the MD5 hex digest of *path*.  Returns None for directories or
    files that cannot be read (e.g. permission denied)."""
    try:
        h = hashlib.md5()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(8192), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return None


def create_snapshot(root: str) -> Dict[str, FileEntry]:
    """Walk *root* and return a mapping of relative-path → FileEntry for every
    file and directory found.  Paths are relative to *root* and use forward
    slashes for cross‑platform consistency."""

    root = os.path.normpath(root)
    result: Dict[str, FileEntry] = {}

    for dirpath, _dirnames, filenames in os.walk(root):
        rel_dir = os.path.relpath(dirpath, root)
        if rel_dir == ".":
            rel_dir = ""

        # Directory entry
        dir_entry = FileEntry(
            path=rel_dir,
            mtime=os.path.getmtime(dirpath),
            size=0,
            is_dir=True,
            perms=os.stat(dirpath).st_mode,
        )
        result[rel_dir] = dir_entry

        # File entries
        for fname in filenames:
            full = os.path.join(dirpath, fname)
            rel = os.path.relpath(full, root).replace(os.sep, "/")
            try:
                st = os.stat(full)
            except OSError:
                continue
            entry = FileEntry(
                path=rel,
                mtime=st.st_mtime,
                size=st.st_size,
                is_dir=False,
                perms=st.st_mode,
                md5=_hash_file(full) if st.st_size <= 1_000_000 else None,  # skip large files
            )
            result[rel] = entry

    return result


# ---------------------------------------------------------------------------
# Persistence indicators
# ---------------------------------------------------------------------------

# Persistence directories checked by basename (the final path component).
# Windows dirs are represented by their folder name; Unix hidden files by their
# leading dot or well-known name.
PERSISTENCE_DIRS = {
    "Startup",
    "Shortcuts",
    # Unix-like
    ".bashrc",
    ".bash_profile",
    ".profile",
    ".zprofile",
    ".alias",
    "# tasks",
    "crontab",
    "cron.d",
}

# Common persistence filename patterns (basename match)
PERSISTENCE_PATTERNS = (
    # Script / binary dropper patterns
    r".*\\.(py|sh|pl|rb|exe|dll|bat)$",
    # Configuration / loader patterns
    r".*\.conf$",
    r".*\.cfg$",
    r".*\.ini$",
    # Suspicious hidden / system files
    r"^\..*\.swp$",  # vim swap
    r"^\..*\.un~$",  # emacs backup
)


def _is_persistence_dir(rel_path: str) -> bool:
    """Return True if *rel_path* (using '/' separators, relative to some root)
    matches a known persistence directory name."""
    parts = rel_path.replace("\\", "/").split("/")
    # Check basename only
    basename = parts[-1] if parts else ""
    return basename in PERSISTENCE_DIRS


def _is_persistence_pattern(fname: str) -> bool:
    """Return True if *fname* basename matches a known persistence pattern."""
    import re as _re
    for pattern in PERSISTENCE_PATTERNS:
        if _re.match(pattern, fname, _re.IGNORECASE):
            return True
    return False


def flag_persistence(entries: Dict[str, FileEntry]) -> List[Dict]:
    """Scan *entries* (as returned by :func:`create_snapshot`) and return a list
    of findings.  Each finding is a dictionary with keys:

    - ``type``: one of ``"persistence_dir"``, ``"persistence_pattern"``,
      ``"suspicious_ext"``, ``"hidden_system"``
    - ``"path"``: the relative path that triggered the finding
    - ``"message"``: human‑readable description
    - ``"severity"``: ``"high"``, ``"medium"``, or ``"low"``
    """
    findings: List[Dict] = []

    for rel_path, entry in entries.items():
        basename = rel_path.split("/")[-1] if rel_path else ""

        # 1. Persistence directories (e.g. Start Menu → Startup)
        if _is_persistence_dir(rel_path):
            findings.append({
                "type": "persistence_dir",
                "path": rel_path,
                "message": (
                    f"File in persistent startup location: {rel_path}"
                ),
                "severity": "high",
            })

        # 2. Filename patterns associated with persistence mechanisms
        if _is_persistence_pattern(basename):
            findings.append({
                "type": "persistence_pattern",
                "path": rel_path,
                "message": (
                    f"Filename matches persistence pattern: {basename}"
                ),
                "severity": "medium",
            })

        # 3. Hidden or system files
        # stat.S_IHIDDEN is not available on all platforms (e.g. Windows),
        # so we guard against AttributeError.
        try:
            is_hidden = bool(entry.perms & stat.S_IHIDDEN)
        except AttributeError:
            is_hidden = False
        if not entry.is_dir and is_hidden:
            pass

        # 4. Suspicious extensions (script droppers, etc.)
        if entry.is_dir is False and _is_persistence_pattern(basename):
            # already caught above, avoid double‑reporting
            pass

    # Deduplicate by path
    seen: Set[str] = set()
    unique: List[Dict] = []
    for f in findings:
        if f["path"] not in seen:
            seen.add(f["path"])
            unique.append(f)

    return unique


# ---------------------------------------------------------------------------
# Timeline construction
# ---------------------------------------------------------------------------

def build_timeline(entries: Dict[str, FileEntry]) -> List[Dict]:
    """Return a timeline (list of dicts) sorted by mtime, newest first.

    Each dict contains the keys from :class:`FileEntry` plus a ``"rank"``
    integer (higher = newer)."""
    items = list(entries.values())
    # Sort by mtime descending
    items.sort(key=lambda e: e.mtime, reverse=True)
    timeline: List[Dict] = []
    for rank, entry in enumerate(items, start=1):
        timeline.append({
            "rank": rank,
            "path": entry.path,
            "mtime": entry.human_mtime(),
            "mtime_ts": entry.mtime,
            "size": entry.human_size(),
            "is_dir": entry.is_dir,
            "perms": oct(entry.perms),
            "description": entry.description,
        })
    return timeline


# ---------------------------------------------------------------------------
# CLI helper
# ---------------------------------------------------------------------------

def format_timeline(timeline: List[Dict]) -> str:
    """Human‑readable timeline summary."""
    if not timeline:
        return "No entries."
    lines = ["Forensic Timeline", "=" * 40]
    for item in timeline:
        marker = "*" if item["is_dir"] else " "
        lines.append(
            f"[{marker} {item['rank']:3d}] {item['path']:60s} "
            f"{item['mtime']:20s} {item['size']:8s}"
        )
    return "\n".join(lines)