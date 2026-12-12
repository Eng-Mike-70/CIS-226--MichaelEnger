"""
Digital Forensics Analyzer
Compares recovered evidence with a SHA-256 baseline.
Evidence and baseline are read only. Reports are written outside evidence.
"""

import csv
import hashlib
from pathlib import Path
from datetime import datetime, timezone


BASE_DIR = Path(__file__).resolve().parent
BASELINE_FILE = BASE_DIR / "baseline_hashes.csv"
EVIDENCE_DIR = BASE_DIR / "evidence"
REPORT_DIR = BASE_DIR / "reports"
CSV_REPORT = REPORT_DIR / "forensic_report.csv"
SUMMARY_REPORT = REPORT_DIR / "investigation_summary.txt"


def sha256_file(file_path):
    """Return the SHA-256 hash of a file without changing it."""
    digest = hashlib.sha256()
    with file_path.open("rb") as evidence_file:
        for chunk in iter(lambda: evidence_file.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def utc_timestamp(timestamp):
    """Convert a filesystem timestamp to an ISO-8601 UTC string."""
    return datetime.fromtimestamp(timestamp, tz=timezone.utc).isoformat(
        timespec="seconds"
    )


def relative_path(path):
    """Return a normalized path relative to the evidence directory."""
    return path.relative_to(EVIDENCE_DIR).as_posix()


def take_integrity_snapshot():
    """
    Record each evidence file's relative path, SHA-256, size, and mtime_ns.
    This snapshot is used to check that analysis did not alter evidence.
    """
    snapshot = {}
    for path in sorted(p for p in EVIDENCE_DIR.rglob("*") if p.is_file()):
        rel = relative_path(path)
        stat = path.stat()
        snapshot[rel] = {
            "sha256": sha256_file(path),
            "size": stat.st_size,
            "mtime_ns": stat.st_mtime_ns,
        }
    return snapshot


def load_baseline():
    """Read baseline_hashes.csv and return {relative_path: sha256}."""
    baseline = {}
    with BASELINE_FILE.open("r", newline="", encoding="utf-8-sig") as csv_file:
        reader = csv.DictReader(csv_file)
        required_columns = {"relative_path", "sha256"}
        if not required_columns.issubset(reader.fieldnames or []):
            raise ValueError(
                "Baseline CSV must contain 'relative_path' and 'sha256' columns."
            )

        for row_number, row in enumerate(reader, start=2):
            rel = row["relative_path"].strip().replace("\\", "/")
            digest = row["sha256"].strip().lower()

            if not rel or not digest:
                raise ValueError(f"Missing path or hash on CSV row {row_number}.")
            if len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
                raise ValueError(f"Invalid SHA-256 hash on CSV row {row_number}.")
            if rel in baseline:
                raise ValueError(f"Duplicate baseline path: {rel}")

            baseline[rel] = digest

    return baseline


def analyze_files(baseline):
    """Classify every baseline path and every recovered path."""
    current_files = {
        relative_path(path): path
        for path in EVIDENCE_DIR.rglob("*")
        if path.is_file()
    }

    results = []

    # First classify all paths listed in the original baseline.
    for rel in sorted(baseline):
        original_hash = baseline[rel]
        path = current_files.get(rel)

        if path is None:
            results.append({
                "filename": Path(rel).name,
                "relative_path": rel,
                "original_hash": original_hash,
                "current_hash": "",
                "file_size_bytes": "",
                "last_modified_utc": "",
                "classification": "MISSING",
            })
            continue

        current_hash = sha256_file(path)
        stat = path.stat()
        classification = "UNCHANGED" if current_hash == original_hash else "MODIFIED"

        results.append({
            "filename": path.name,
            "relative_path": rel,
            "original_hash": original_hash,
            "current_hash": current_hash,
            "file_size_bytes": stat.st_size,
            "last_modified_utc": utc_timestamp(stat.st_mtime),
            "classification": classification,
        })

    # Any recovered path not present in the baseline is NEW.
    for rel in sorted(set(current_files) - set(baseline)):
        path = current_files[rel]
        stat = path.stat()
        results.append({
            "filename": path.name,
            "relative_path": rel,
            "original_hash": "",
            "current_hash": sha256_file(path),
            "file_size_bytes": stat.st_size,
            "last_modified_utc": utc_timestamp(stat.st_mtime),
            "classification": "NEW",
        })

    return sorted(results, key=lambda item: item["relative_path"])


def export_csv(results):
    """Write the detailed forensic report outside the evidence directory."""
    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    columns = [
        "filename",
        "relative_path",
        "original_hash",
        "current_hash",
        "file_size_bytes",
        "last_modified_utc",
        "classification",
    ]
    with CSV_REPORT.open("w", newline="", encoding="utf-8") as csv_file:
        writer = csv.DictWriter(csv_file, fieldnames=columns)
        writer.writeheader()
        writer.writerows(results)


def export_summary(results, integrity_passed, baseline_count, before, after):
    """Write a human-readable investigation summary."""
    counts = {name: 0 for name in ("UNCHANGED", "MODIFIED", "MISSING", "NEW")}
    for item in results:
        counts[item["classification"]] += 1

    with SUMMARY_REPORT.open("w", encoding="utf-8") as report:
        report.write("DIGITAL FORENSICS INVESTIGATION SUMMARY\n")
        report.write("=" * 48 + "\n\n")
        report.write(f"Investigation time (UTC): {datetime.now(timezone.utc).isoformat()}\n")
        report.write(f"Baseline records: {baseline_count}\n")
        report.write(f"Recovered evidence files: {len(after)}\n\n")
        report.write("CLASSIFICATION TOTALS\n")
        for name, count in counts.items():
            report.write(f"{name}: {count}\n")
        report.write(f"Total classified paths: {len(results)}\n\n")
        report.write("EVIDENCE INTEGRITY CHECK\n")
        report.write(
            "PASS - evidence file hashes, sizes, and modification times "
            "were unchanged during analysis.\n"
            if integrity_passed
            else
            "FAIL - one or more evidence files changed or could not be verified.\n"
        )
        report.write("\nINTERPRETATION\n")
        report.write(
            "A SHA-256 mismatch establishes that the recovered file's content "
            "differs from the content represented by the baseline hash. It does "
            "not, by itself, establish who changed the file, when or why it was "
            "changed, or whether the change was malicious. Legitimate updates, "
            "routine editing, software activity, corruption, or an incorrect "
            "baseline may also explain a mismatch. Additional corroborating "
            "evidence is required to determine intent.\n"
        )
        report.write("\nINTEGRITY VERIFICATION DETAILS\n")
        report.write(f"Files in before snapshot: {len(before)}\n")
        report.write(f"Files in after snapshot:  {len(after)}\n")


def main():
    if not BASELINE_FILE.is_file():
        raise FileNotFoundError(f"Baseline file not found: {BASELINE_FILE}")
    if not EVIDENCE_DIR.is_dir():
        raise FileNotFoundError(f"Evidence directory not found: {EVIDENCE_DIR}")

    print("=" * 60)
    print("          DIGITAL FORENSICS ANALYZER")
    print("=" * 60)

    # Capture evidence state before analysis.
    before = take_integrity_snapshot()
    baseline = load_baseline()
    results = analyze_files(baseline)

    # Reports are deliberately stored outside the evidence directory.
    export_csv(results)

    # Capture evidence state after analysis and compare all integrity fields.
    after = take_integrity_snapshot()
    integrity_passed = before == after

    export_summary(results, integrity_passed, len(baseline), before, after)

    counts = {name: 0 for name in ("UNCHANGED", "MODIFIED", "MISSING", "NEW")}
    for item in results:
        counts[item["classification"]] += 1

    print(f"Baseline records:       {len(baseline)}")
    print(f"Recovered files:        {len(after)}")
    for name, count in counts.items():
        print(f"{name:22} {count}")
    print(f"Evidence integrity:     {'PASS' if integrity_passed else 'FAIL'}")
    print(f"\nCSV report: {CSV_REPORT}")
    print(f"Summary:    {SUMMARY_REPORT}")

    if not integrity_passed:
        raise RuntimeError(
            "Evidence integrity verification failed. Preserve the environment "
            "and investigate before relying on the results."
        )


if __name__ == "__main__":
    main()
