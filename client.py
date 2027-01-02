#!/usr/bin/env python3
"""Bulk CSV Tech Stack Detector (BuiltWith / Wappalyzer alternative) & DNS MX Email Enricher.

Usage:
    export APIFY_TOKEN="apify_api_..."
    python client.py --domains gymshark.com,allbirds.com --out enriched.csv
    python client.py --csv-in targets.csv --col domain --out enriched.csv
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import urllib.request
from typing import Any

STANDBY_URL = "https://api.apify.com/v2/acts/api_scope~contact-details-tech-stack-scraper/run-sync-get-dataset-items"


def enrich_batch(token: str, domains: list[str], fetch_contact: bool = True, force_live: bool = False) -> list[dict[str, Any]]:
    payload = {
        "domains": domains,
        "fetch_contact_page": fetch_contact,
        "only_active": False,
        "force_live": force_live,
    }
    req = urllib.request.Request(
        STANDBY_URL,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=120) as resp:
        data = json.loads(resp.read().decode("utf-8"))
        return data if isinstance(data, list) else (data.get("items") or [])


def load_domains(domains_arg: str, csv_in: str, col: str) -> list[str]:
    found: list[str] = []
    if domains_arg:
        found.extend(d.strip() for d in domains_arg.split(",") if d.strip())
    if csv_in:
        with open(csv_in, newline="", encoding="utf-8-sig") as fh:
            for row in csv.DictReader(fh):
                val = (row.get(col) or "").strip()
                if val:
                    found.append(val)
    seen: set[str] = set()
    return [d for d in found if not (d.lower() in seen or seen.add(d.lower()))]


def main() -> None:
    ap = argparse.ArgumentParser(description="Bulk detect 55+ tech stack tools and DNS MX-verified emails ($0 if no contact).")
    ap.add_argument("--domains", default="", help="Comma-separated domains (up to 2,500)")
    ap.add_argument("--csv-in", default="", help="Input CSV path")
    ap.add_argument("--col", default="domain", help="Domain column name in --csv-in")
    ap.add_argument("--chunk-size", type=int, default=100, help="Domains per HTTP request")
    ap.add_argument("--force-live", action="store_true", help="Bypass 14-day pre-indexed cache")
    ap.add_argument("--out", default="", help="Optional output CSV path")
    args = ap.parse_args()

    token = os.environ.get("APIFY_TOKEN", "").strip()
    if not token:
        raise SystemExit("Set APIFY_TOKEN first (free trial: https://apify.com/api_scope/contact-details-tech-stack-scraper)")

    targets = load_domains(args.domains, args.csv_in, args.col)
    if not targets:
        raise SystemExit("Provide --domains or --csv-in with at least one domain.")

    all_rows: list[dict[str, Any]] = []
    for i in range(0, len(targets), max(1, args.chunk_size)):
        chunk = targets[i : i + args.chunk_size]
        all_rows.extend(enrich_batch(token, chunk, force_live=args.force_live))

    if args.out:
        cols = ["domain", "companyName", "platformType", "primaryEmail", "mxValid", "mxProvider", "techStack"]
        with open(args.out, "w", newline="", encoding="utf-8") as fh:
            w = csv.DictWriter(fh, fieldnames=cols)
            w.writeheader()
            for r in all_rows:
                stack = r.get("techStack") or []
                stack_str = ", ".join(x.get("name", str(x)) if isinstance(x, dict) else str(x) for x in stack)
                w.writerow({
                    "domain": r.get("domain", ""),
                    "companyName": r.get("companyName", ""),
                    "platformType": r.get("platformType", ""),
                    "primaryEmail": r.get("primaryEmail", ""),
                    "mxValid": r.get("mxValid", ""),
                    "mxProvider": r.get("mxProvider", ""),
                    "techStack": stack_str,
                })
        print(f"Wrote {len(all_rows)} enriched domains -> {args.out}")
    else:
        print(json.dumps(all_rows, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
