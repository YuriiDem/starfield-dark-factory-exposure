"""The operations dashboard (stage 2): a static page, its script and its stylesheet, served by
the service itself. The page reads `GET /summary` and `GET /exposures` with the token the
user enters; it needs no token to load and fetches nothing from any other host."""
from __future__ import annotations

from pathlib import Path

FOLDER = Path(__file__).resolve().parent
ASSETS = {                                  # path segments after /dashboard -> (file, type)
    (): ("index.html", "text/html; charset=utf-8"),
    ("dashboard.js",): ("dashboard.js", "text/javascript; charset=utf-8"),
    ("dashboard.css",): ("dashboard.css", "text/css; charset=utf-8"),
}
# Everything the page loads comes from this service: the browser refuses anything else.
HEADERS = {
    "Content-Security-Policy": "default-src 'self'; script-src 'self'; style-src 'self'; "
                               "img-src 'self' data:; connect-src 'self'; base-uri 'none'; "
                               "form-action 'none'; frame-ancestors 'none'",
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
}


def load_assets() -> dict[tuple, tuple[bytes, str]]:
    """Every asset's bytes and content type, read once at start-up."""
    return {path: ((FOLDER / name).read_bytes(), kind) for path, (name, kind) in ASSETS.items()}
