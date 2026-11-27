#!/usr/bin/env python3
"""Start the ARC Blast Shield CSV Analyst.

Usage:
    python3 run.py [--port 8080]

Reads .env next to this file if present (ZAI_API_KEY is optional; the
local fallback analyst runs with zero keys). No other setup needed:
Python 3.10+ standard library only.
"""

from __future__ import annotations

import argparse
import os
import sys

ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, ROOT)


def load_dotenv(path):
    if not os.path.exists(path):
        return
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, _, value = line.partition("=")
            key = key.strip()
            value = value.strip().strip('"').strip("'")
            os.environ.setdefault(key, value)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=int(os.environ.get("PORT", "8080")))
    parser.add_argument("--host", default=os.environ.get("HOST", "127.0.0.1"))
    args = parser.parse_args()
    load_dotenv(os.path.join(ROOT, ".env"))
    from src.server import serve
    serve(ROOT, host=args.host, port=args.port)


if __name__ == "__main__":
    main()
