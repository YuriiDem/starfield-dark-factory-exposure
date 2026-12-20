"""Start the service: `python -m exposure`. Reads `PORT` (default 8080) and `EXPOSURE_DATA`,
the folder that keeps the state across restarts (default `/data`)."""
from __future__ import annotations

import os

from .service.app import Service
from .service.server import serve


def main() -> None:
    """Rebuild the state from disk, then answer requests."""
    service = Service(os.environ.get("EXPOSURE_DATA", "/data"))
    serve(service, int(os.environ.get("PORT", "8080")))


if __name__ == "__main__":
    main()
