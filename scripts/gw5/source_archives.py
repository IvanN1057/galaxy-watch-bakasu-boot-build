#!/usr/bin/env python3
"""Extract and merge Samsung Galaxy Watch 5 / Watch 5 Pro source archives."""
from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from common import download, write_json
from gw7.source_archives import merge_archives


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--urls', help='Semicolon-separated links (or SOURCE_URLS environment variable)')
    parser.add_argument('--archive', type=Path, action='append', help='Local archive, for local builds/tests')
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--manifest', type=Path, required=True)
    parser.add_argument('--downloads', type=Path, required=True)
    args = parser.parse_args()
    urls = args.urls if args.urls is not None else os.environ.get('SOURCE_URLS', '')
    values = [part.strip() for part in urls.split(';') if part.strip()]
    if bool(values) == bool(args.archive):
        raise SystemExit('Supply either semicolon-separated source URLs or local --archive arguments')
    paths, identities = [], []
    for index, url in enumerate(values):
        path = args.downloads / f'source-{index + 1}.archive'
        identities.append(download(url, path))
        paths.append(path)
    report = merge_archives(paths or args.archive, args.output, args.manifest, identities or None)
    report['device_family'] = 'galaxy-watch5'
    write_json(args.manifest, report)


if __name__ == '__main__':
    main()
