"""Command-line interface: ``python -m forensic`` or ``forensic``.

Usage:
    forensic snapshot PATH > snapshot.json
    forensic timeline PATH [--json] [--persistence]
    forensic demo
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import List

from .core import create_snapshot, build_timeline, format_timeline, flag_persistence


def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="forensic",
        description="Forensic timeline analyzer: inventories a filesystem snapshot, "
                    "builds a sorted timeline and flags persistence indicators",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_snap = sub.add_parser("snapshot", help="Create a filesystem snapshot")
    p_snap.add_argument("root", help="Root directory to snapshot")
    p_snap.add_argument(
        "--out", default="-", help="Output file (default: stdout)"
    )

    p_timeline = sub.add_parser("timeline", help="Build a forensic timeline")
    p_timeline.add_argument("root", help="Root directory to analyze")
    p_timeline.add_argument(
        "--json", action="store_true", default=False,
        help="Output timeline as JSON"
    )
    p_timeline.add_argument(
        "--persistence", action="store_true", default=False,
        help="Also flag persistence indicators"
    )

    p_demo = sub.add_parser("demo", help="Run a demo")

    return parser


def _cmd_snapshot(args: argparse.Namespace) -> int:
    root = os.path.abspath(args.root)
    entries = create_snapshot(root)
    out = args.out
    if out == "-":
        print(json.dumps({k: _as_dict(v) for k, v in entries.items()}, indent=2))
    else:
        Path(out).write_text(
            json.dumps({k: _as_dict(v) for k, v in entries.items()}, indent=2),
            encoding="utf-8",
        )
    return 0


def _as_dict(entry) -> dict:
    """Convert a FileEntry to a serialisable dict."""
    return {
        "path": entry.path,
        "mtime": entry.mtime,
        "size": entry.size,
        "is_dir": entry.is_dir,
        "perms": entry.perms,
        "md5": entry.md5,
        "description": entry.description,
    }


def _cmd_timeline(args: argparse.Namespace) -> int:
    root = os.path.abspath(args.root)
    entries = create_snapshot(root)

    findings: List[Dict] = []
    if args.persistence:
        findings = flag_persistence(entries)

    timeline = build_timeline(entries)

    if args.json:
        output = {
            "timeline": timeline,
            "persistence_findings": findings,
            "total_entries": len(timeline),
        }
        print(json.dumps(output, indent=2))
    else:
        print(format_timeline(timeline))
        if findings:
            print("\nPersistence indicators:")
            for f in findings:
                print(f"  [{f['severity']}] {f['type']}: {f['message']}")
        else:
            print("\nNo persistence indicators flagged.")

    return 0


def _cmd_demo() -> int:
    print("forensic demo")
    print("=" * 50)

    # Create a temporary demo directory structure
    import tempfile
    import os

    with tempfile.TemporaryDirectory() as tmp:
        # Build a small filesystem tree
        demo_dir = os.path.join(tmp, "demo")
        sub_dir = os.path.join(demo_dir, "subdir")
        os.makedirs(sub_dir)

        # Create some files with different mtimes
        now = __import__("time").time()
        with open(os.path.join(demo_dir, "config.conf"), "w") as f:
            f.write("# configuration file\n")
        with open(os.path.join(demo_dir, "startup_script.py"), "w") as f:
            f.write("#!/usr/bin/env python\nprint('hello')\n")
        with open(os.path.join(sub_dir, "data.log"), "w") as f:
            f.write("log data\n")

        # Set different mtimes
        # config.conf: recent
        os.utime(os.path.join(demo_dir, "config.conf"), (now, now))
        # data.log: older
        os.utime(os.path.join(sub_dir, "data.log"), (now - 86400, now - 86400))
        # startup_script.py: oldest
        os.utime(os.path.join(demo_dir, "startup_script.py"), (now - 604800, now - 604800))

        # Snapshot
        from .core import create_snapshot
        entries = create_snapshot(demo_dir)

        # Timeline
        from .core import build_timeline, format_timeline, flag_persistence

        timeline = build_timeline(entries)
        print("\n--- Timeline (newest first) ---")
        print(format_timeline(timeline))

        # Persistence
        findings = flag_persistence(entries)
        if findings:
            print("\n--- Persistence indicators ---")
            for f in findings:
                print(f"  [{f['severity']}] {f['type']}: {f['message']}")
        else:
            print("\n--- No persistence indicators ---")

    return 0


def main(argv: Optional[List[str]] = None) -> int:
    parser = _parse_args()
    args = parser.parse_args(argv)
    if args.command == "snapshot":
        return _cmd_snapshot(args)
    if args.command == "timeline":
        return _cmd_timeline(args)
    if args.command == "demo":
        return _cmd_demo()
    parser.print_help()
    return 2


if __name__ == "__main__":
    sys.exit(main())