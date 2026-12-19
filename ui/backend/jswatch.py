"""recon-ui side of tools/js_watch.py: daily counts of routes that appeared in watched hosts' JS,
and the newest of them. Read-only; the watcher itself runs in the daemon's jswatch lane."""
from __future__ import annotations

import sys

from . import config

if str(config.REPO_DIR / "tools") not in sys.path:
    sys.path.insert(0, str(config.REPO_DIR / "tools"))
import js_watch  # noqa: E402


def view(days: int = 14) -> dict:
    return {**js_watch.stats(days), "recent": js_watch.recent(7, 300)}
