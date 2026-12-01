#!/usr/bin/env python3
"""Compatibility shim — the Loophole MCP server was renamed to
Loophalt in v1.4.0. This file forwards to loophalt_mcp.py so existing
MCP client configs keep working. New configs should point at
loophalt_mcp.py.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from loophalt_mcp import main

if __name__ == "__main__":
    main()
