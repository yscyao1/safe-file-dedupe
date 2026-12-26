#!/usr/bin/env python3
"""Find byte-identical files without moving, deleting, or modifying them."""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import stat
import sys
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import TextIO

VERSION = "1.0.0"
CHUNK_SIZE = 1024 * 1024


@dataclass(frozen=True)
class Snapshot:
    """Metadata used to detect files that change during a scan."""

    device: int
    inode: int
    size: int
    modified_ns: int
    changed_ns: int
    mode: int
    links: int

    @classmethod
    def from_stat(cls, st: os.stat_result) -> Snapshot:
        return cls(
            st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns,
            st.st_mode, st.st_nlink,
        )


@dataclass
class PhysicalFile:
    snapshot: Snapshot
    paths: list[Path] = field(default_factory=list)
    digest: str | None = None


class ScanError(Exception):
    """A file is inaccessible, no longer regular, or was changed."""


def checked_snapshot(path: Path) -> Snapshot:
    st = path.lstat()
    if not stat.S_ISREG(st.st_mode) or (
        getattr(st, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
    ):
        raise ScanError("not a regular file (possibly replaced or linked)")
    return Snapshot.from_stat(st)


def hash_file(path: Path, expected: Snapshot) -> str:
    """Hash only a file matching the original lstat, and recheck afterwards.

    O_NOFOLLOW prevents following a substituted final-component symlink where
    available. O_NONBLOCK avoids hanging if a FIFO appears during a race.
    No data or attributes are written.
    """
    fd = None
    try:
        if checked_snapshot(path) != expected:
            raise ScanError("changed since discovery")
        flags = os.O_RDONLY
        for optional in ("O_BINARY", "O_NOFOLLOW", "O_NONBLOCK"):
            flags |= getattr(os, optional, 0)
        fd = os.open(path, flags)
        opened = Snapshot.from_stat(os.fstat(fd))
        if opened != expected or not stat.S_ISREG(opened.mode):
            raise ScanError("changed while opening")
        digest = hashlib.sha256()
        total = 0
        while True:
            block = os.read(fd, CHUNK_SIZE)
            if not block:
                break
            digest.update(block)
            total += len(block)
            if total > expected.size:
                raise ScanError("grew while hashing")
        if (
            total != expected.size
            or Snapshot.from_stat(os.fstat(fd)) != expected
            or checked_snapshot(path) != expected
        ):
            raise ScanError("changed while hashing")
        return digest.hexdigest()
    except OSError as exc:
        raise ScanError(str(exc)) from exc
    finally:
        if fd is not None:
            os.close(fd)


def _identity(path: Path, snapshot: Snapshot) -> tuple[int, int] | Path:
    # Most ordinary local filesystems provide meaningful nonzero inode numbers.
    # Do not merge files if an unusual filesystem returns an unknown inode.
    return (snapshot.device, snapshot.inode) if snapshot.inode else path


def scan(root: Path, min_size: int = 0) -> dict:
    """Scan one directory recursively; return a deterministic JSON-ready report."""
    if min_size < 0:
        raise ValueError("minimum size must be non-negative")
    root = root.absolute()
    st = root.lstat()
    if not stat.S_ISDIR(st.st_mode) or (
        getattr(st, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
    ):
        raise ValueError("root must be a real directory (not a symlink)")
    pending = [root]
    visited_dirs: set[tuple[int, int] | Path] = set()
    files: dict[tuple[int, int] | Path, PhysicalFile] = {}
    warnings: list[dict[str, str]] = []
    stats = dict(
        files_seen=0, physical_files=0, below_min_size=0,
        symlinks_skipped=0, special_files_skipped=0, directories_revisited=0,
        hardlink_aliases=0, files_hashed=0, duplicate_groups=0,
        duplicate_physical_files=0, potential_duplicate_bytes=0,
    )

    def warn(path: Path, reason: str) -> None:
        warnings.append({"path": str(path), "reason": reason})

    while pending:
        directory = pending.pop()
        try:
            dir_st = directory.lstat()
            if not stat.S_ISDIR(dir_st.st_mode):
                warn(directory, "directory changed type since discovery")
                continue
            # Windows junctions are reparse points even if not reported as
            # symbolic links. Do not traverse these filesystem redirects.
            if getattr(dir_st, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0):
                stats["symlinks_skipped"] += 1
                continue
            identity = (
                (dir_st.st_dev, dir_st.st_ino) if dir_st.st_ino else directory
            )
            if identity in visited_dirs:
                stats["directories_revisited"] += 1
                continue
            visited_dirs.add(identity)
            with os.scandir(directory) as iterator:
                entries = sorted(iterator, key=lambda item: item.name)
            for entry in entries:
                path = Path(entry.path)
                try:
                    entry_st = entry.stat(follow_symlinks=False)
                except OSError as exc:
                    warn(path, str(exc))
                    continue
                mode = entry_st.st_mode
                if stat.S_ISLNK(mode) or (
                    getattr(entry_st, "st_file_attributes", 0)
                    & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
                ):
                    stats["symlinks_skipped"] += 1
                elif stat.S_ISDIR(mode):
                    pending.append(path)
                elif not stat.S_ISREG(mode):
                    stats["special_files_skipped"] += 1
                else:
                    stats["files_seen"] += 1
                    if entry_st.st_size < min_size:
                        stats["below_min_size"] += 1
                        continue
                    snap = Snapshot.from_stat(entry_st)
                    key = _identity(path, snap)
                    if key in files:
                        record = files[key]
                        stats["hardlink_aliases"] += 1
                        if record.snapshot != snap:
                            warn(path, "hardlinked file changed during discovery")
                            # Exclude all paths of this physical file.
                            record.digest = "STALE"
                        record.paths.append(path)
                    else:
                        files[key] = PhysicalFile(snap, [path])
        except OSError as exc:
            warn(directory, str(exc))

    stats["physical_files"] = len(files)
    buckets: dict[int, list[PhysicalFile]] = defaultdict(list)
    for record in files.values():
        record.paths.sort()
        if record.digest != "STALE":
            buckets[record.snapshot.size].append(record)

    # Do not read contents of unique-sized physical files.
    digests: dict[tuple[int, str], list[PhysicalFile]] = defaultdict(list)
    for size, candidates in sorted(buckets.items()):
        if len(candidates) < 2:
            continue
        for record in candidates:
            primary = record.paths[0]
            try:
                record.digest = hash_file(primary, record.snapshot)
            except ScanError as exc:
                warn(primary, str(exc))
                continue
            stats["files_hashed"] += 1
            digests[(size, record.digest)].append(record)

    groups = []
    for (size, digest), candidates in sorted(digests.items()):
        if len(candidates) < 2:
            continue
        valid = []
        for record in candidates:
            # Re-check every alias, including the path used for hashing.
            # Drop the whole record if any alias changed.
            changed = False
            for path in record.paths:
                try:
                    if checked_snapshot(path) != record.snapshot:
                        raise ScanError("changed before report")
                except (ScanError, OSError) as exc:
                    warn(path, str(exc))
                    changed = True
            if not changed:
                valid.append(record)
        if len(valid) < 2:
            continue
        valid.sort(key=lambda r: r.paths)
        potential = size * (len(valid) - 1)
        groups.append(
            {
                "sha256": digest,
                "size_bytes": size,
                "physical_file_count": len(valid),
                "potential_duplicate_bytes": potential,
                "files": [
                    {
                        "path": str(r.paths[0]),
                        "hardlink_aliases": [str(p) for p in r.paths[1:]],
                        "total_link_count": r.snapshot.links,
                    }
                    for r in valid
                ],
            }
        )
        stats["duplicate_physical_files"] += len(valid)
        stats["potential_duplicate_bytes"] += potential

    # Largest possible saving first, then hash to make ordering stable.
    groups.sort(key=lambda g: (-g["potential_duplicate_bytes"], g["sha256"]))
    stats["duplicate_groups"] = len(groups)
    warnings.sort(key=lambda w: (w["path"], w["reason"]))
    return {
        "version": VERSION,
        "root": str(root),
        "min_size_bytes": min_size,
        "summary": stats,
        "warnings": warnings,
        "groups": groups,
    }


def write_report(report: dict, output: TextIO, fmt: str) -> None:
    if fmt == "json":
        # Escape all non-ASCII characters to keep even unusual filenames
        # (including undecodable POSIX bytes) round-trippable as JSON.
        json.dump(report, output, ensure_ascii=True, indent=2)
        output.write("\n")
    elif fmt == "csv":
        writer = csv.writer(output, lineterminator="\n")
        writer.writerow([
            "group", "sha256", "size_bytes", "physical_file_count",
            "potential_duplicate_bytes", "path", "hardlink_aliases_json",
            "total_link_count",
        ])
        for index, group in enumerate(report["groups"], 1):
            for entry in group["files"]:
                writer.writerow([
                    index, group["sha256"], group["size_bytes"],
                    group["physical_file_count"], group["potential_duplicate_bytes"],
                    entry["path"], json.dumps(entry["hardlink_aliases"], ensure_ascii=True),
                    entry["total_link_count"],
                ])
    else:
        s = report["summary"]
        output.write(f"Scanned: {report['root']!r}\n")
        output.write(
            f"Files: {s['files_seen']} | unique physical files: {s['physical_files']} | "
            f"hashed: {s['files_hashed']} | hardlink aliases: {s['hardlink_aliases']}\n"
        )
        output.write(
            f"Groups: {s['duplicate_groups']} | potential duplicate bytes: "
            f"{s['potential_duplicate_bytes']:,}\n"
        )
        output.write(
            f"Skipped: {s['symlinks_skipped']} symlinks/reparse points, "
            f"{s['special_files_skipped']} special files, {s['below_min_size']} below minimum\n"
        )
        for i, group in enumerate(report["groups"], 1):
            output.write(
                f"\n[{i}] {group['size_bytes']:,} bytes x "
                f"{group['physical_file_count']} physical files\n"
                f"    SHA-256: {group['sha256']}\n"
            )
            for entry in group["files"]:
                output.write(f"    {entry['path']!r}\n")
                for alias in entry["hardlink_aliases"]:
                    output.write(f"      [hardlink alias] {alias!r}\n")
        output.write("\nRead-only report. No files were deleted or moved.\n")
        if report["warnings"]:
            output.write(f"Warning: {len(report['warnings'])} paths changed or could not be read.\n")


def positive_or_zero(raw: str) -> int:
    try:
        number = int(raw)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be a whole number of bytes") from exc
    if number < 0:
        raise argparse.ArgumentTypeError("must be non-negative")
    return number


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="safe-file-dedupe",
        description="Report duplicate regular files by size and SHA-256. Never deletes anything.",
    )
    parser.add_argument("directory", type=Path, help="root directory to scan recursively")
    parser.add_argument("--min-size", type=positive_or_zero, default=0, metavar="BYTES")
    parser.add_argument("--format", choices=("text", "json", "csv"), default="text")
    parser.add_argument("--strict", action="store_true", help="exit 2 if any path changed or was inaccessible")
    parser.add_argument("--version", action="version", version=f"%(prog)s {VERSION}")
    args = parser.parse_args(argv)
    try:
        report = scan(args.directory, args.min_size)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    except KeyboardInterrupt:
        print("Scan cancelled; no files were modified.", file=sys.stderr)
        return 130
    # Keep redirected reports portable, particularly on Windows. Backslash
    # escape unencodable raw filename bytes rather than crashing on output.
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="backslashreplace", newline="")
    try:
        write_report(report, sys.stdout, args.format)
    except BrokenPipeError:
        return 1
    for warning in report["warnings"]:
        print(f"Warning: {warning['path']!r}: {warning['reason']!r}", file=sys.stderr)
    return 2 if args.strict and report["warnings"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
