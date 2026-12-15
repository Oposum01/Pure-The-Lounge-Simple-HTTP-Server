"""Make the repo root (server, lounge_crypto) and re/ (RE helpers) importable
from the tests, which now live in tests/."""
import os
import sys

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for _p in (_ROOT, os.path.join(_ROOT, "re")):
    if _p not in sys.path:
        sys.path.insert(0, _p)
