#!/usr/bin/env python3
"""Compatibility shim — Loophole was renamed to Loophalt in v1.4.0.

Existing commands like `python3 loophole.py scan .` keep working: this
file forwards everything to loophalt.py and prints a one-line rename
notice to stderr. New work should use loophalt.py (or `pip install
loophalt`).
"""
import os
import sys

sys.stderr.write(
    "loophole: renamed to Loophalt - please use loophalt.py "
    "(this command still works).\n")

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from loophalt import *  # noqa: F401,F403
from loophalt import main

if __name__ == "__main__":
    sys.exit(main())
