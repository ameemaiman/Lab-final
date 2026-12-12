"""Entry point: refuse to start unless the host is 127.0.0.1, then serve."""

import os
import sys

from demo_bank.app import create_app
from demo_bank.db import DB_PATH
from demo_bank.seed import seed


def main() -> int:
    host = os.environ.get("BANK_HOST", "127.0.0.1")
    if host != "127.0.0.1":
        print("demo_bank refuses to start: BANK_HOST must be 127.0.0.1.", file=sys.stderr)
        return 1
    if not os.path.exists(DB_PATH) or os.path.getsize(DB_PATH) == 0:
        seed()
    app = create_app()
    app.run(host=host, port=int(os.environ.get("BANK_PORT", "5001")))
    return 0


if __name__ == "__main__":
    sys.exit(main())