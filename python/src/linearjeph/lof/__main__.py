"""``python -m linearjeph.lof scan|kobo-plan ...`` is the same as ``lj lof scan|kobo-plan ...``."""
import sys

from ..cli import main

if __name__ == "__main__":
    sys.exit(main(["lof"] + sys.argv[1:]))
