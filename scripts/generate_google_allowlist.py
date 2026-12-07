#!/usr/bin/env python3
"""Generate an Nginx allowlist from Google's official service IP ranges.

Fetches Google's published ``goog.json`` and ``cloud.json`` feeds over HTTPS
and subtracts GCP customer ranges (``cloud.json``) from global Google ranges
(``goog.json``), printing collapsed IPv4 and IPv6 directives in either:

- ``allow`` format (default): ``allow <cidr>;`` for direct Nginx allow/deny
- ``geo`` format: ``<cidr> 1;`` for Nginx ``geo`` blocks behind Cloudflare/CDN
"""

from __future__ import annotations

import argparse
import http.client
import ipaddress
import json
from collections.abc import Iterable

GSTATIC_HOST = "www.gstatic.com"
GOOG_PATH = "/ipranges/goog.json"
CLOUD_PATH = "/ipranges/cloud.json"

type IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network


def fetch_prefixes(path: str) -> list[IPNetwork]:
    """Fetch IPv4 and IPv6 CIDR prefixes from a gstatic JSON feed."""
    conn = http.client.HTTPSConnection(GSTATIC_HOST, timeout=15)
    try:
        conn.request("GET", path)
        resp = conn.getresponse()
        if resp.status != 200:
            raise RuntimeError(
                f"Failed to fetch {path}: HTTP {resp.status}",
            )
        payload = json.loads(resp.read().decode("utf-8"))
    finally:
        conn.close()

    networks: list[IPNetwork] = []
    for entry in payload.get("prefixes", []):
        if "ipv4Prefix" in entry:
            networks.append(ipaddress.ip_network(entry["ipv4Prefix"]))
        elif "ipv6Prefix" in entry:
            networks.append(ipaddress.ip_network(entry["ipv6Prefix"]))
    return networks


def subtract_networks(
    base: Iterable[IPNetwork],
    excluded: Iterable[IPNetwork],
) -> tuple[list[ipaddress.IPv4Network], list[ipaddress.IPv6Network]]:
    """Subtract overlapping excluded subnets from base IPv4/IPv6 networks."""
    v4_base = [n for n in base if isinstance(n, ipaddress.IPv4Network)]
    v6_base = [n for n in base if isinstance(n, ipaddress.IPv6Network)]
    v4_excl = [n for n in excluded if isinstance(n, ipaddress.IPv4Network)]
    v6_excl = [n for n in excluded if isinstance(n, ipaddress.IPv6Network)]

    return (
        _subtract_family(v4_base, v4_excl),
        _subtract_family(v6_base, v6_excl),
    )


def _subtract_family[NetT: (ipaddress.IPv4Network, ipaddress.IPv6Network)](
    base: list[NetT],
    excluded: list[NetT],
) -> list[NetT]:
    remaining = list(ipaddress.collapse_addresses(base))
    collapsed_excl = list(ipaddress.collapse_addresses(excluded))
    for excl in collapsed_excl:
        next_remaining: list[NetT] = []
        for net in remaining:
            if not net.overlaps(excl):
                next_remaining.append(net)
            elif net.subnet_of(excl):
                continue
            else:
                next_remaining.extend(net.address_exclude(excl))
        remaining = next_remaining
    return list(ipaddress.collapse_addresses(remaining))


def main() -> None:
    """Fetch Google IP feeds and print Nginx allowlist lines to stdout."""
    parser = argparse.ArgumentParser(
        description="Generate Nginx IP allowlist for Google service ranges.",
    )
    parser.add_argument(
        "--format",
        choices=("allow", "geo"),
        default="allow",
        help="Output 'allow <cidr>;' (default) or '<cidr> 1;' for geo blocks.",
    )
    args = parser.parse_args()

    goog_nets = fetch_prefixes(GOOG_PATH)
    cloud_nets = fetch_prefixes(CLOUD_PATH)
    v4_nets, v6_nets = subtract_networks(goog_nets, cloud_nets)

    print("# Auto-generated from gstatic.com goog.json minus cloud.json")
    for net in (*v4_nets, *v6_nets):
        if args.format == "geo":
            print(f"{net} 1;")
        else:
            print(f"allow {net};")


if __name__ == "__main__":
    main()
