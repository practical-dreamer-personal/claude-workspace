#!/usr/bin/env python3
"""
GitHub Security Advisory (GHSA) hourly threat barometer.

Source: api.github.com/advisories - curated, CVE-mapped, ecosystem-tagged.
Tier-1/authoritative but LAGS live exploitation by hours-to-days (shai-hulud
was first spotted via the preinstall-script pattern, before any GHSA existed).
Read spikes here as "confirmed damage", not "first warning".

Usage: GITHUB_TOKEN=ghp_xxx python3 barometer.py [hours_back] [out_csv]
Unauth GitHub API calls cap at 60/hr; set GITHUB_TOKEN for 5000/hr.
Deps: stdlib only. Target: Python 3.6.8.
"""
import csv, json, os, sys, urllib.error, urllib.request
from datetime import datetime, timedelta

API = "https://api.github.com/advisories"
TOKEN = os.environ.get("GITHUB_TOKEN")
UA = "advisory-barometer/1.0 (+security-monitoring-script)"

# ecosystem -> weight, based on where 2024-2026 supply-chain worm/compromise
# incidents concentrated (npm and Actions >> pip for blast radius/frequency).
ECOSYSTEMS = {"npm": 3, "pip": 2, "actions": 3}
CRITICAL_WEIGHT = 5  # bonus: severity critical/high, any ecosystem above

def _request(url):
    headers = {"User-Agent": UA, "Accept": "application/vnd.github+json"}
    if TOKEN:
        headers["Authorization"] = "Bearer " + TOKEN
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=20) as resp:
        return json.loads(resp.read().decode("utf-8")), resp.getheader("Link") or ""

def _next_url(link_header):
    for part in link_header.split(","):
        if 'rel="next"' in part:
            return part[part.find("<") + 1:part.find(">")]
    return None

def fetch_ecosystem(ecosystem, since_iso, max_pages=5):
    """Pull every GHSA advisory for `ecosystem` published since since_iso."""
    url = (API + "?ecosystem=" + ecosystem + "&per_page=100&sort=published"
           "&direction=asc&published=" + since_iso + "..")
    advisories = []
    for _ in range(max_pages):
        try:
            page, link = _request(url)
        except (urllib.error.HTTPError, urllib.error.URLError) as e:
            sys.stderr.write("WARN: GHSA fetch failed for {}: {}\n".format(ecosystem, e))
            break
        advisories.extend(page)
        url = _next_url(link)
        if not url:
            break
    return advisories

def hour_bucket(published_at):
    dt = datetime.strptime(published_at, "%Y-%m-%dT%H:%M:%SZ")
    return dt.strftime("%Y-%m-%dT%H:00:00Z")

def main():
    hours_back = int(sys.argv[1]) if len(sys.argv) > 1 else 24
    out_path = sys.argv[2] if len(sys.argv) > 2 else "barometer.csv"

    now = datetime.utcnow().replace(minute=0, second=0, microsecond=0)
    hours = [now - timedelta(hours=i) for i in range(hours_back - 1, -1, -1)]
    hour_keys = [h.strftime("%Y-%m-%dT%H:00:00Z") for h in hours]
    since_iso = hours[0].strftime("%Y-%m-%dT%H:%M:%S") + "Z"
    counts = {h: dict.fromkeys(list(ECOSYSTEMS) + ["critical"], 0) for h in hour_keys}

    for eco in ECOSYSTEMS:
        for adv in fetch_ecosystem(eco, since_iso):
            pub = adv.get("published_at")
            hb = hour_bucket(pub) if pub else None
            if hb not in counts:
                continue
            counts[hb][eco] += 1
            if adv.get("severity") in ("critical", "high"):
                counts[hb]["critical"] += 1

    fieldnames = ["hour", "threat_level"]
    fieldnames += ["ghsa_{}_w{}".format(eco, w) for eco, w in ECOSYSTEMS.items()]
    fieldnames.append("ghsa_critical_high_w{}".format(CRITICAL_WEIGHT))

    with open(out_path, "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(fieldnames)
        for h in hour_keys:
            c = counts[h]
            level = (sum(c[eco] * w for eco, w in ECOSYSTEMS.items()) +
                     c["critical"] * CRITICAL_WEIGHT)
            writer.writerow([h, level] + [c[eco] for eco in ECOSYSTEMS] + [c["critical"]])

    print("Wrote {} hourly rows to {}".format(len(hour_keys), out_path))

if __name__ == "__main__":
    main()
