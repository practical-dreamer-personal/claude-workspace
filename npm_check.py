#!/usr/bin/env python3
"""
Checks packages listed in input.csv against the live npm registry.
Flags any package whose current latest version matches a known compromised
version, and writes the full result set to output.csv.

Usage: python3 npm_check.py [input.csv] [output.csv]
Deps: stdlib only. Target: Python 3.6.8.

Input CSV needs a package-name column and a compromised-versions column.
Header names are matched case-insensitively against a few common spellings
(Package/Name, Malicious Versions/Compromised Versions/Versions); a
headerless file falls back to column 0 = package, column 1 = versions.
Multiple versions in one cell may be separated by commas, semicolons or
whitespace.

Exit codes: 0 = no alerts, 1 = at least one alert, 2 = input unusable.
"""

import csv
import json
import os
import re
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.request import urlopen, Request
from urllib.error import HTTPError, URLError
from urllib.parse import quote

INPUT_FILE = "input.csv"
OUTPUT_FILE = "output.csv"
NPM_REGISTRY = "https://registry.npmjs.org"
MAX_WORKERS = 20
RETRIES = 3

PACKAGE_HEADERS = ("package", "package name", "name", "pkg", "module")
VERSION_HEADERS = (
    "malicious versions",
    "compromised versions",
    "bad versions",
    "affected versions",
    "versions",
    "version",
)

# Colors are noise when output is piped into a file or another program.
COLOR = sys.stdout.isatty() and os.environ.get("NO_COLOR") is None
RED = "\033[91m" if COLOR else ""
GREEN = "\033[92m" if COLOR else ""
RESET = "\033[0m" if COLOR else ""


class InputError(Exception):
    """The input CSV could not be understood."""


def get_npm_info(package_name):
    """Fetch full package metadata from npm (includes publish times).

    Returns None only for a genuine 404 (package never existed or was
    unpublished). Transient network failures are retried and then raised,
    so they get reported as ERROR rather than silently as UNPUBLISHED.
    """
    encoded = quote(package_name, safe="@/")
    url = "{}/{}".format(NPM_REGISTRY, encoded)
    req = Request(url, headers={"Accept": "application/json"})
    last_error = None
    for attempt in range(RETRIES):
        try:
            with urlopen(req, timeout=30) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except HTTPError as e:
            if e.code == 404:
                return None
            # 429/5xx are worth another go; other 4xx are not.
            if e.code != 429 and e.code < 500:
                raise
            last_error = e
        except (URLError, OSError, ValueError) as e:
            last_error = e
    raise last_error


def get_latest_version(info):
    """Extract the dist-tags.latest version from npm metadata."""
    dist_tags = info.get("dist-tags") or {}
    return dist_tags.get("latest")


def get_all_versions(info):
    """Get all published versions."""
    return set((info.get("versions") or {}).keys())


def split_versions(cell):
    """Split a versions cell on commas, semicolons, pipes or whitespace."""
    if not cell:
        return set()
    return {v.strip() for v in re.split(r"[,;|\s]+", cell) if v.strip()}


def _pick_column(fieldnames, candidates):
    """Find the first header matching one of candidates, case-insensitively."""
    normalized = {(name or "").strip().lower(): name for name in fieldnames}
    for candidate in candidates:
        if candidate in normalized:
            return normalized[candidate]
    return None


def load_compromised_packages(csv_path):
    """Parse the input CSV into a dict of {package: set of bad versions}."""
    try:
        handle = open(csv_path, newline="", encoding="utf-8-sig")
    except IOError as e:
        raise InputError("cannot read {}: {}".format(csv_path, e))

    packages = {}
    with handle as f:
        sample = f.read(8192)
        f.seek(0)
        if not sample.strip():
            raise InputError("{} is empty".format(csv_path))

        reader = csv.reader(f)
        try:
            header = next(reader)
        except StopIteration:
            raise InputError("{} is empty".format(csv_path))

        pkg_col = _pick_column(header, PACKAGE_HEADERS)
        ver_col = _pick_column(header, VERSION_HEADERS)
        if pkg_col is not None:
            pkg_idx = header.index(pkg_col)
            ver_idx = header.index(ver_col) if ver_col is not None else None
        else:
            # No recognizable header: treat the first row as data.
            if len(header) < 1:
                raise InputError("{} has no usable columns".format(csv_path))
            pkg_idx, ver_idx = 0, 1 if len(header) > 1 else None
            reader = _chain_rows(header, reader)

        for row in reader:
            if not row or len(row) <= pkg_idx:
                continue
            name = row[pkg_idx].strip()
            if not name:
                continue
            versions = set()
            if ver_idx is not None and len(row) > ver_idx:
                versions = split_versions(row[ver_idx])
            # A package can legitimately appear on several rows; merge them
            # instead of letting the last row win.
            packages.setdefault(name, set()).update(versions)

    if not packages:
        raise InputError("no packages found in {}".format(csv_path))
    return packages


def _chain_rows(first, rest):
    yield first
    for row in rest:
        yield row


def get_publish_date(info, version):
    """Get the publish date for a specific version."""
    time_info = info.get("time") or {}
    ts = time_info.get(version) or ""
    return ts[:10] if ts else "unknown"


def check_package(pkg, bad_versions):
    """Check a single package and return a result tuple."""
    url = "https://www.npmjs.com/package/{}?activeTab=versions".format(pkg)
    try:
        info = get_npm_info(pkg)
    except Exception as e:
        return ("ERROR", pkg, "???", "unknown", url, bad_versions,
                "{}: {}".format(type(e).__name__, e))

    if info is None:
        return ("UNPUBLISHED", pkg, "N/A", "N/A", url, bad_versions,
                "not found on npm")

    latest = get_latest_version(info)
    if latest is None:
        return ("NO-LATEST", pkg, "???", "unknown", url, bad_versions,
                "no dist-tags.latest")

    published = get_publish_date(info, latest)

    if latest in bad_versions:
        return ("!! ALERT !!", pkg, latest, published, url, bad_versions,
                "latest version is compromised")

    still_published = bad_versions & get_all_versions(info)
    if still_published:
        return ("WARN", pkg, latest, published, url, bad_versions,
                "compromised versions still on npm: {}".format(
                    ", ".join(sorted(still_published))))
    return ("OK", pkg, latest, published, url, bad_versions, "")


def write_results(out_file, results):
    """Write all results to the output CSV, sorted by package name."""
    results.sort(key=lambda r: r[1].lower())
    with open(out_file, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["Status", "Package", "URL", "Published Date",
                         "Latest Version", "Compromised Versions", "Notes"])
        writer.writerows(results)


def main(argv):
    in_file = argv[1] if len(argv) > 1 else INPUT_FILE
    out_file = argv[2] if len(argv) > 2 else OUTPUT_FILE

    try:
        compromised = load_compromised_packages(in_file)
    except InputError as e:
        sys.stderr.write("error: {}\n".format(e))
        return 2

    print("Loaded {} packages from {}".format(len(compromised), in_file))
    print("Checking with {} threads...\n".format(MAX_WORKERS))
    print("{:<12} {:<55} {:<15} {:<12} {}".format(
        "STATUS", "PACKAGE", "LATEST", "PUBLISHED", "URL"))
    print("-" * 155)

    alerts = []
    warns = []
    removed = []
    clean = []
    errors = []
    results = []

    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as executor:
        futures = {
            executor.submit(check_package, pkg, bad_versions): pkg
            for pkg, bad_versions in compromised.items()
        }

        for future in as_completed(futures):
            status, pkg, latest, published, url, bad_vers, note = future.result()
            results.append((status, pkg, url, published, latest,
                            ", ".join(sorted(bad_vers)), note))

            line = "{:<12} {:<55} {:<15} {:<12} {}".format(
                status, pkg, latest, published, url)
            if status == "!! ALERT !!":
                alerts.append((pkg, latest))
                print("{}{}{}".format(RED, line, RESET))
            elif status == "WARN":
                warns.append((pkg, latest))
                print(line)
            elif status == "UNPUBLISHED":
                removed.append(pkg)
                print(line)
            elif status in ("ERROR", "NO-LATEST"):
                errors.append((pkg, note))
                print(line)
            else:
                clean.append((pkg, latest))
                print(line)

    # Summary
    print("\n" + "=" * 120)
    print("SUMMARY")
    print("=" * 120)
    print("  Total packages checked: {}".format(len(compromised)))
    print("  {}Clean (latest is safe):  {}{}".format(GREEN, len(clean), RESET))
    print("  Bad versions still up:  {}".format(len(warns)))
    print("  Removed/unpublished:    {}".format(len(removed)))
    print("  Errors:                 {}".format(len(errors)))
    print("  {}ALERTS (latest = compromised): {}{}".format(
        RED, len(alerts), RESET))

    if errors:
        print("\n  Could not be checked:")
        for pkg, note in sorted(errors):
            print("    - {} ({})".format(pkg, note))

    if alerts:
        print("\n{}{}{}".format(RED, "!" * 80, RESET))
        print("{}  CRITICAL: The following packages have a compromised latest "
              "version on npm:{}".format(RED, RESET))
        print("{}{}{}".format(RED, "!" * 80, RESET))
        for pkg, ver in sorted(alerts):
            print("  {}  - {}@{}{}".format(RED, pkg, ver, RESET))
        print()

    try:
        write_results(out_file, results)
    except IOError as e:
        sys.stderr.write("error: cannot write {}: {}\n".format(out_file, e))
        return 2
    print("  Results exported to {}".format(out_file))

    if alerts:
        return 1

    print("\n  No packages have a compromised version as their current latest.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
