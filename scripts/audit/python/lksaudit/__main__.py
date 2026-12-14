"""Allow `python3 -m lksaudit`."""
import sys

from .cli import main

sys.exit(main())
