import sys
from pathlib import Path

SITEPROBE_DIR = Path(__file__).resolve().parent.parent / "siteprobe"
if str(SITEPROBE_DIR) not in sys.path:
    sys.path.insert(0, str(SITEPROBE_DIR))
