"""Shared paths for development tools, independent of the caller's cwd."""
from pathlib import Path

TOOLS = Path(__file__).resolve().parent
ROOT = TOOLS.parent
BUILD = ROOT / 'build'
SMOKE = TOOLS / 'driver-smoke'
