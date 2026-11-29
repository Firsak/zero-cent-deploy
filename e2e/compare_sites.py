#!/usr/bin/env python3
"""Compare the same set of paths across two or more base URLs.

For every path it fetches each site WITHOUT following redirects and compares the status code,
the Location header and the sha256 of the body. The first site is the reference (for example
the current Coolify setup); every other site must match it exactly.

Usage:
    compare_sites.py --paths paths.txt REF_BASE OTHER_BASE [OTHER_BASE ...]

paths.txt holds one absolute path per line (e.g. /my-blog/01-post/). Exit code 0 when
every path matches on every site, 1 otherwise. Standard library only.
"""

import argparse
import hashlib
import sys
import urllib.error
import urllib.request


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Return 3xx responses as they are instead of following them."""

    def redirect_request(self, *args, **kwargs):  # noqa: D401 - urllib hook
        return None


_OPENER = urllib.request.build_opener(_NoRedirect)


def fetch(url: str) -> tuple[int, str, str]:
    """Return (status, Location header, sha256 of body) for one GET."""
    try:
        with _OPENER.open(url, timeout=30) as resp:
            body, status, location = resp.read(), resp.status, resp.headers.get("Location", "")
    except urllib.error.HTTPError as err:  # 3xx/4xx/5xx land here with no redirect handler
        body, status, location = err.read(), err.code, err.headers.get("Location", "")
    return status, location, hashlib.sha256(body).hexdigest()[:16]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--paths", required=True, help="file with one path per line")
    parser.add_argument("bases", nargs="+", help="base URLs; the first one is the reference")
    args = parser.parse_args()
    if len(args.bases) < 2:
        parser.error("need at least two base URLs")

    with open(args.paths, encoding="utf-8") as fh:
        paths = [line.strip() for line in fh if line.strip()]

    mismatches = 0
    for path in paths:
        results = [fetch(base.rstrip("/") + path) for base in args.bases]
        if any(r != results[0] for r in results[1:]):
            mismatches += 1
            print(f"DIFF {path}")
            for base, (status, location, digest) in zip(args.bases, results):
                print(f"    {base}: {status} {location or '-'} {digest}")
    print(f"{len(paths)} paths, {mismatches} mismatches, {len(args.bases)} sites")
    return 1 if mismatches else 0


if __name__ == "__main__":
    sys.exit(main())
