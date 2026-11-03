import argparse
import csv
import io
import shutil
import sys
import zipfile
from pathlib import Path, PurePosixPath


PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

import data_prep


JULIET_EXTENSIONS = {".c", ".cc", ".cpp", ".cxx"}


def _find_archives(source_dir):
    archives = sorted(source_dir.glob("*.zip"))
    juliet_archive = next((path for path in archives if "juliet" in path.name.lower()), None)
    cvefixes_archive = None
    for path in archives:
        try:
            with zipfile.ZipFile(path) as archive:
                if "CVEFixes.csv" in archive.namelist():
                    cvefixes_archive = path
                    break
        except zipfile.BadZipFile:
            continue
    return juliet_archive, cvefixes_archive


def _safe_destination(root, member_name):
    member = PurePosixPath(member_name)
    if (member.is_absolute() or ".." in member.parts
            or any("\\" in part or ":" in part for part in member.parts)):
        raise ValueError(f"Unsafe ZIP member path: {member_name}")
    root = root.resolve()
    destination = root.joinpath(*member.parts).resolve()
    destination.relative_to(root)
    return destination


def _extract_juliet(archive_path, raw_dir):
    allowed_cwes = {
        cwe for cwe_set in data_prep.VALID_CWES.values() for cwe in cwe_set
    }
    target_root = raw_dir / "juliet"
    target_root.mkdir(parents=True, exist_ok=True)
    extracted = 0
    skipped = 0
    total_bytes = 0

    with zipfile.ZipFile(archive_path) as archive:
        for member in archive.infolist():
            if member.is_dir() or "/testcases/" not in member.filename:
                continue
            if Path(member.filename).suffix.lower() not in JULIET_EXTENSIONS:
                continue
            cwe_match = data_prep.CWE_FILENAME_RE.search(Path(member.filename).name)
            if not cwe_match:
                continue
            cwe = f"CWE-{int(cwe_match.group(1))}"
            if cwe not in allowed_cwes:
                continue

            destination = _safe_destination(target_root, member.filename)
            if destination.exists():
                if destination.stat().st_size != member.file_size:
                    raise FileExistsError(f"Existing Juliet file differs: {destination}")
                skipped += 1
                total_bytes += member.file_size
                continue

            destination.parent.mkdir(parents=True, exist_ok=True)
            temporary = destination.with_name(destination.name + ".partial")
            try:
                with archive.open(member) as source, open(temporary, "wb") as target:
                    shutil.copyfileobj(source, target, length=1024 * 1024)
                temporary.replace(destination)
            finally:
                if temporary.exists():
                    temporary.unlink()
            extracted += 1
            total_bytes += member.file_size

    print(
        f"Juliet: {extracted} files extracted, {skipped} already present, "
        f"{total_bytes / (1024 * 1024):.1f} MiB selected."
    )


def _extract_cvefixes(archive_path, raw_dir):
    with zipfile.ZipFile(archive_path) as archive:
        member = archive.getinfo("CVEFixes.csv")
        with archive.open(member) as binary_source:
            text_source = io.TextIOWrapper(binary_source, encoding="utf-8-sig", newline="")
            columns = {name.strip().lower() for name in next(csv.reader(text_source), [])}

        if not {"code", "language", "safety"}.issubset(columns):
            raise ValueError("CVEFixes.csv has an unexpected schema; refusing to extract it as this dataset.")

        target_root = raw_dir / "cvefixes_unmapped"
        target_root.mkdir(parents=True, exist_ok=True)
        if "LICENSE.txt" in archive.namelist():
            license_path = target_root / "LICENSE.txt"
            if not license_path.exists():
                license_path.write_bytes(archive.read("LICENSE.txt"))
        destination = target_root / "CVEFixes.csv"
        if destination.exists():
            if destination.stat().st_size == member.file_size:
                print(f"CVEFixes CSV already present: {destination}")
                return
            raise FileExistsError(f"Existing CVEFixes file differs: {destination}")

        temporary = destination.with_name(destination.name + ".partial")
        try:
            with archive.open(member) as source, open(temporary, "wb") as target:
                shutil.copyfileobj(source, target, length=4 * 1024 * 1024)
            temporary.replace(destination)
        finally:
            if temporary.exists():
                temporary.unlink()

    print(
        f"CVEFixes: extracted {member.file_size / (1024 * 1024):.1f} MiB to {destination}. "
        "Its code/language/safety fields lack CVE/CWE and fix pairing, so data_prep skips it."
    )


def main():
    parser = argparse.ArgumentParser(description="Safely stage downloaded CVEFixes and Juliet archives")
    parser.add_argument("--source-dir", default=str(PROJECT_ROOT / "verisetleri"))
    parser.add_argument("--raw-dir", default=str(PROJECT_ROOT / "data" / "raw"))
    parser.add_argument("--skip-cvefixes", action="store_true", help="Do not expand the 1.5 GB CVEFixes CSV")
    args = parser.parse_args()

    source_dir = Path(args.source_dir)
    raw_dir = Path(args.raw_dir)
    raw_dir.mkdir(parents=True, exist_ok=True)
    juliet_archive, cvefixes_archive = _find_archives(source_dir)

    if juliet_archive is None:
        print(f"Juliet ZIP not found in {source_dir}")
    else:
        _extract_juliet(juliet_archive, raw_dir)

    if args.skip_cvefixes:
        print("CVEFixes extraction skipped by request.")
    elif cvefixes_archive is None:
        print(f"CVEFixes CSV ZIP not found in {source_dir}")
    else:
        _extract_cvefixes(cvefixes_archive, raw_dir)


if __name__ == "__main__":
    raise SystemExit(main())