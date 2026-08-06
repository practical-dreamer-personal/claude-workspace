#!/usr/bin/env python3
"""
Checks packages from keyv-packages.csv against the live npm registry.
Flags any package whose current latest version matches a known compromised version.
"""

import csv
import json
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.request import urlopen, Request
from urllib.error import HTTPError, URLError
from urllib.parse import quote

CSV_FILE = "keyv-packages.csv"
NPM_REGISTRY = "https://registry.npmjs.org"
MAX_WORKERS = 20
MAX_RETRIES = 3
RETRYABLE_HTTP_CODES = {429, 500, 502, 503, 504}


def get_npm_info(package_name):
    """Fetch full package metadata from npm (includes publish times).

    Returns None only for a genuine 404 (package not in the registry).
    Transient failures (network errors, timeouts, 429/5xx) are retried with
    backoff and raised if they persist, so they surface as ERROR rather than
    being mistaken for an unpublished package.
    """
    encoded = quote(package_name, safe="@/")
    url = f"{NPM_REGISTRY}/{encoded}"
    req = Request(url, headers={"Accept": "application/json"})
    delay = 2
    for attempt in range(MAX_RETRIES + 1):
        try:
            with urlopen(req, timeout=30) as resp:
                return json.loads(resp.read())
        except HTTPError as e:
            if e.code == 404:
                return None
            if e.code in RETRYABLE_HTTP_CODES and attempt < MAX_RETRIES:
                time.sleep(delay)
                delay *= 2
                continue
            raise
        except (URLError, TimeoutError, OSError):
            if attempt < MAX_RETRIES:
                time.sleep(delay)
                delay *= 2
                continue
            raise


def get_latest_version(info):
    """Extract the dist-tags.latest version from npm metadata."""
    dist_tags = info.get("dist-tags", {})
    return dist_tags.get("latest")


def get_all_versions(info):
    """Get all published versions."""
    return list(info.get("versions", {}).keys())


def load_compromised_packages(csv_path):
    """Parse the CSV into a dict of {package: set of bad versions}."""
    packages = {}
    # utf-8-sig strips the BOM that Excel/Sheets exports prepend, which would
    # otherwise corrupt the first column name into "﻿Package".
    with open(csv_path, newline="", encoding="utf-8-sig") as f:
        reader = csv.DictReader(f)
        required = {"Package", "Malicious Versions"}
        if reader.fieldnames is None or not required.issubset(reader.fieldnames):
            sys.exit(
                f"error: {csv_path} must have columns {sorted(required)}, "
                f"found {reader.fieldnames}"
            )
        for row in reader:
            name = (row["Package"] or "").strip()
            if not name:
                continue
            versions = {
                v.strip()
                for v in (row["Malicious Versions"] or "").split(",")
                if v.strip()
            }
            packages.setdefault(name, set()).update(versions)
    return packages


def get_publish_date(info, version):
    """Get the publish date for a specific version."""
    time_info = info.get("time", {})
    ts = time_info.get(version, "")
    return ts[:10] if ts else "unknown"


def check_package(pkg, bad_versions):
    """Check a single package and return a result tuple."""
    url = f"https://www.npmjs.com/package/{pkg}?activeTab=versions"
    try:
        info = get_npm_info(pkg)
    except Exception:
        return ("ERROR", pkg, "???", "unknown", url, bad_versions)

    if info is None:
        return ("UNPUBLISHED", pkg, "N/A", "N/A", url, bad_versions)

    latest = get_latest_version(info)
    all_versions = get_all_versions(info)

    if latest is None:
        return ("NO-LATEST", pkg, "???", "unknown", url, bad_versions)

    published = get_publish_date(info, latest)

    if latest in bad_versions:
        return ("!! ALERT !!", pkg, latest, published, url, bad_versions)

    still_published = bad_versions & set(all_versions)
    status = "WARN" if still_published else "OK"
    return (status, pkg, latest, published, url, bad_versions)


def main():
    try:
        compromised = load_compromised_packages(CSV_FILE)
    except FileNotFoundError:
        sys.exit(f"error: {CSV_FILE} not found in the current directory")

    print(f"Loaded {len(compromised)} packages from {CSV_FILE}")
    print(f"Checking with {MAX_WORKERS} threads...\n")
    print(f"{'STATUS':<12} {'PACKAGE':<55} {'LATEST':<15} {'PUBLISHED':<12} {'URL'}")
    print("-" * 120)

    alerts = []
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
            status, pkg, latest, published, url, bad_vers = future.result()
            results.append((status, pkg, url, published, latest, ", ".join(sorted(bad_vers))))

            if status == "!! ALERT !!":
                alerts.append((pkg, latest))
                print(f"\033[91m{status:<12} {pkg:<55} {latest:<15} {published:<12} {url}\033[0m")
            elif status == "UNPUBLISHED":
                removed.append(pkg)
                print(f"{status:<12} {pkg:<55} {latest:<15} {published:<12} {url}")
            elif status == "ERROR" or status == "NO-LATEST":
                errors.append((pkg, url))
                print(f"{status:<12} {pkg:<55} {latest:<15} {published:<12} {url}")
            else:
                clean.append((pkg, latest))
                print(f"{status:<12} {pkg:<55} {latest:<15} {published:<12} {url}")

    # Summary
    print("\n" + "=" * 120)
    print("SUMMARY")
    print("=" * 120)
    print(f"  Total packages checked: {len(compromised)}")
    print(f"  \033[92mClean (latest is safe):  {len(clean)}\033[0m")
    print(f"  Removed/unpublished:    {len(removed)}")
    print(f"  Errors:                 {len(errors)}")
    print(f"  \033[91mALERTS (latest = compromised): {len(alerts)}\033[0m")

    if alerts:
        print(f"\n\033[91m{'!' * 80}\033[0m")
        print(f"\033[91m  CRITICAL: The following packages have a compromised latest version on npm:\033[0m")
        print(f"\033[91m{'!' * 80}\033[0m")
        for pkg, ver in alerts:
            print(f"  \033[91m  - {pkg}@{ver}\033[0m")
        print()

    # Export results to CSV
    out_file = "npm_check_results.csv"
    results.sort(key=lambda r: r[1])
    with open(out_file, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["Status", "Package", "URL", "Published Date", "Latest Version", "Compromised Versions"])
        writer.writerows(results)
    print(f"  Results exported to {out_file}")

    if alerts:
        return 1

    print("\n  No packages have a compromised version as their current latest.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
