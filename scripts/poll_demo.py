"""CLI entry point for the live MCP poll flow demo."""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from sec_event_mcp.poll_demo import main  # noqa: E402

if __name__ == "__main__":
    main()
