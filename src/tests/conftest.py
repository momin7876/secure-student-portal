import sys
from pathlib import Path

SRC = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(SRC / "portal"), str(SRC / "audit")]
