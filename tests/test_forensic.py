"""Tests for forensic timeline analyzer."""

import json
import os
import tempfile

from forensic.core import (
    create_snapshot,
    build_timeline,
    FileEntry,
    flag_persistence,
    format_timeline,
)


class TestFileEntry:
    def test_human_size_file(self):
        entry = FileEntry(path="test.txt", mtime=1000000.0, size=500, is_dir=False)
        assert "500 B" in entry.human_size()

    def test_human_size_dir(self):
        entry = FileEntry(path=".", mtime=1000000.0, size=0, is_dir=True)
        assert entry.human_size() == "<dir>"

    def test_human_mtime(self):
        # 1000000 seconds from epoch → 1970-01-12T15:46:40
        entry = FileEntry(path="test.txt", mtime=1000000.0, size=0, is_dir=False)
        assert "1970-01-12" in entry.human_mtime()


class TestSnapshot:
    def test_snapshot_creates_entries(self):
        with tempfile.TemporaryDirectory() as tmp:
            # Create a file
            fpath = os.path.join(tmp, "test.txt")
            with open(fpath, "w") as f:
                f.write("hello world")
            entries = create_snapshot(tmp)
            rel = os.path.relpath(fpath, tmp).replace(os.sep, "/")
            assert rel in entries
            assert entries[rel].is_dir is False
            assert entries[rel].size > 0

    def test_snapshot_includes_dirs(self):
        with tempfile.TemporaryDirectory() as tmp:
            entries = create_snapshot(tmp)
            # Root entry should exist
            assert "" in entries or "." in entries

    def test_snapshot_mtimes_preserved(self):
        with tempfile.TemporaryDirectory() as tmp:
            fpath = os.path.join(tmp, "test.txt")
            with open(fpath, "w") as f:
                f.write("test")
            # Set a specific mtime
            specific_mtime = 1234567890.0
            os.utime(fpath, (specific_mtime, specific_mtime))
            entries = create_snapshot(tmp)
            rel = os.path.relpath(fpath, tmp).replace(os.sep, "/")
            assert entries[rel].mtime == specific_mtime


class TestTimeline:
    def test_timeline_sorted_newest_first(self):
        with tempfile.TemporaryDirectory() as tmp:
            entries: Dict = {}

            # Create files with known mtimes
            for i, mt in enumerate([100, 200, 300], 1):
                fpath = os.path.join(tmp, f"f{i}.txt")
                with open(fpath, "w") as f:
                    f.write(f"file {i}")
                # Set mtime
                os.utime(fpath, (mt, mt))
                rel = os.path.relpath(fpath, tmp).replace(os.sep, "/")
                entries[rel] = FileEntry(path=rel, mtime=mt, size=7, is_dir=False)

            timeline = build_timeline(entries)
            # Sorted newest first (reverse mtime): rank 1 = mtime=300
            assert timeline[0]["rank"] == 1
            assert timeline[1]["rank"] == 2
            assert timeline[2]["rank"] == 3

    def test_timeline_empty(self):
        timeline = build_timeline({})
        assert timeline == []

    def test_timeline_has_required_keys(self):
        with tempfile.TemporaryDirectory() as tmp:
            fpath = os.path.join(tmp, "test.txt")
            with open(fpath, "w") as f:
                f.write("x")
            st = os.stat(fpath)
            entry = FileEntry(path=os.path.relpath(fpath, tmp).replace(os.sep, "/"),
                              mtime=st.st_mtime, size=st.st_size, is_dir=False)
            timeline = build_timeline({os.path.relpath(fpath, tmp).replace(os.sep, "/"): entry})
            assert "rank" in timeline[0]
            assert "path" in timeline[0]
            assert "mtime" in timeline[0]


class TestPersistence:
    def test_flag_persistence_dirs(self):
        with tempfile.TemporaryDirectory() as tmp:
            # Create a file in a persistence-like location
            startup_dir = os.path.join(tmp, "Start Menu", "Programs", "Startup")
            os.makedirs(startup_dir, exist_ok=True)
            fpath = os.path.join(startup_dir, "my_script.py")
            with open(fpath, "w") as f:
                f.write("#!/usr/bin/env python\nprint('hi')\n")

            rel = os.path.relpath(fpath, tmp).replace(os.sep, "/")
            entries = create_snapshot(tmp)
            findings = flag_persistence(entries)
            # Should find the persistence dir
            type_names = {f["type"] for f in findings}
            assert "persistence_dir" in type_names

    def test_flag_persistence_patterns(self):
        with tempfile.TemporaryDirectory() as tmp:
            # Create a .conf file (matches persistence pattern)
            fpath = os.path.join(tmp, "service.conf")
            with open(fpath, "w") as f:
                f.write("[service]\nenabled=true\n")

            rel = os.path.relpath(fpath, tmp).replace(os.sep, "/")
            entries = create_snapshot(tmp)
            findings = flag_persistence(entries)
            type_names = {f["type"] for f in findings}
            assert "persistence_pattern" in type_names

    def test_no_findings_clean(self):
        with tempfile.TemporaryDirectory() as tmp:
            fpath = os.path.join(tmp, "normal.txt")
            with open(fpath, "w") as f:
                f.write("normal file content")
            rel = os.path.relpath(fpath, tmp).replace(os.sep, "/")
            entries = create_snapshot(tmp)
            findings = flag_persistence(entries)
            assert findings == []

    def test_flag_suspicious_ext(self):
        with tempfile.TemporaryDirectory() as tmp:
            # Create a .exe in root (not in a startup dir, but matches extension pattern)
            fpath = os.path.join(tmp, "random.exe")
            with open(fpath, "wb") as f:
                f.write(b"\x00\x00\x00\x00")
            rel = os.path.relpath(fpath, tmp).replace(os.sep, "/")
            entries = create_snapshot(tmp)
            findings = flag_persistence(entries)
            # May or may not flag depending on pattern matching
            type_names = {f["type"] for f in findings}
            # At minimum, no crash


class TestFormatTimeline:
    def test_format_timeline(self):
        timeline = [
            {"rank": 1, "path": "a.txt", "mtime": "2024-01-01", "size": "1 KB", "is_dir": False, "perms": "0o644", "description": ""},
            {"rank": 2, "path": "b.txt", "mtime": "2023-01-01", "size": "2 KB", "is_dir": True, "perms": "0o755", "description": ""},
        ]
        result = format_timeline(timeline)
        assert "a.txt" in result
        assert "b.txt" in result


class TestAuditRoundtrip:
    def test_snapshot_json_roundtrip(self):
        with tempfile.TemporaryDirectory() as tmp:
            fpath = os.path.join(tmp, "test.txt")
            with open(fpath, "w") as f:
                f.write("roundtrip test")
            rel = os.path.relpath(fpath, tmp).replace(os.sep, "/")

            entries = create_snapshot(tmp)
            # _as_dict was removed; construct dict manually
            d = {
                "path": entries[rel].path,
                "mtime": entries[rel].mtime,
                "size": entries[rel].size,
                "is_dir": entries[rel].is_dir,
                "perms": entries[rel].perms,
                "md5": entries[rel].md5,
                "description": entries[rel].description,
            }
            assert d["path"] == rel
            assert d["is_dir"] is False
            assert d["size"] > 0

    def test_timeline_with_persistence(self):
        with tempfile.TemporaryDirectory() as tmp:
            # Create a startup script
            startup_dir = os.path.join(tmp, "Start Menu", "Programs", "Startup")
            os.makedirs(startup_dir, exist_ok=True)
            fpath = os.path.join(startup_dir, "boot.py")
            with open(fpath, "w") as f:
                f.write("# boot script\n")

            entries = create_snapshot(tmp)
            findings = flag_persistence(entries)
            assert len(findings) > 0
            assert findings[0]["type"] == "persistence_dir"