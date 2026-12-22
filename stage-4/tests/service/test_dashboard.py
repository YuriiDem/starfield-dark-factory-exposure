"""The dashboard page in a real browser (Playwright, skipped when it is not installed). The
service serves the page; `GET /summary` and `GET /exposures` are answered by route handlers,
so each check controls exactly what the page reads."""
import json
import threading
from urllib.parse import parse_qs, urlsplit

import pytest

from exposure.service.app import Service
from exposure.service.server import Handler, Server

sync_api = pytest.importorskip("playwright.sync_api")

OPS = "ops-token"
SUMMARY = {"day": 41, "open_exposures": 212, "overdue": 9, "exploited_open": 14,
           "risk": 187400}


def tid(name):
    return f"[data-testid='{name}']"


def exposure(deployment_id, advisory_id, ecosystem="heron", **changes):
    row = {"deployment_id": deployment_id, "advisory_id": advisory_id, "ecosystem": ecosystem,
           "package": "libz", "version": "1.9", "opened_day": 4, "fix_by": 34,
           "exploited": False, "overdue": False, "via": ["api", "worker"]}
    return {**row, **changes}


@pytest.fixture(scope="module")
def base_url(tmp_path_factory):
    handler = type("DashboardHandler", (Handler,),
                   {"service": Service(str(tmp_path_factory.mktemp("data")))})
    server = Server(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()
    server.server_close()


@pytest.fixture(scope="module")
def browser():
    with sync_api.sync_playwright() as driver:
        try:
            instance = driver.chromium.launch()
        except Exception as error:  # pylint: disable=broad-exception-caught
            pytest.skip(f"no browser: {error}")
        yield instance
        instance.close()


class FakeApi:
    """Answers the page's reads; records each request."""

    def __init__(self, exposures=(), summary=None, status=200):
        self.exposures, self.summary, self.status = list(exposures), summary or SUMMARY, status
        self.seen = []

    def __call__(self, route):
        request = route.request
        url = urlsplit(request.url)
        self.seen.append((url.path, parse_qs(url.query), request.headers.get("authorization")))
        if request.headers.get("authorization") != f"Bearer {OPS}":
            route.fulfill(status=self.status if self.status != 200 else 401,
                          json={"error": {"code": "unauthenticated", "message": "no"}})
            return
        if url.path == "/summary":
            route.fulfill(status=200, body=json.dumps(self.summary),
                          content_type="application/json")
            return
        wanted = parse_qs(url.query).get("ecosystem", [None])[0]
        rows = [e for e in self.exposures if wanted in (None, e["ecosystem"])]
        limit = int(parse_qs(url.query)["limit"][0])
        route.fulfill(status=200, content_type="application/json", body=json.dumps(
            {"exposures": rows[:limit], "has_more": len(rows) > limit}))


@pytest.fixture
def page(browser, base_url):
    context = browser.new_context(base_url=base_url)
    context.set_default_timeout(10_000)
    outside = []
    context.route(lambda url: not url.startswith(base_url),
                  lambda route: (outside.append(route.request.url), route.abort()))
    tab = context.new_page()
    tab.outside = outside
    yield tab
    tab.unroute_all(behavior="ignoreErrors")
    context.close()


def open_with(page, api, token=OPS):
    page.route("**/summary", api)
    page.route("**/exposures*", api)
    page.goto("/dashboard")
    page.fill(tid("dashboard-token"), token)
    page.click(tid("dashboard-open"))
    page.locator(f"{tid('summary-day')}:visible, {tid('dashboard-error')}:visible") \
        .first.wait_for()


def test_nothing_of_the_fleet_shows_before_open(page):
    page.goto("/dashboard")
    for name in ("summary-day", "summary-risk", "dashboard-error"):
        assert not page.locator(tid(name)).is_visible()
    assert page.locator(f"[data-testid^='exposure-']").count() == 0
    assert page.locator(tid("exposures-ecosystem") + " option").evaluate_all(
        "options => options.map(o => o.value)") == ["", "plain", "wren", "heron", "crane"]


def test_open_shows_the_summary_and_rows(page):
    api = FakeApi([exposure("d1", "A1"), exposure("d1", "A2", exploited=True, overdue=True),
                   exposure("d2", "A1", ecosystem="crane", overdue=True, version="2:0.9~rc1-1")])
    open_with(page, api)
    for name, value in SUMMARY.items():
        assert page.inner_text(tid(f"summary-{name.replace('_', '-')}")).strip() == str(value)
    rows = page.locator(f"{tid('exposures')} > *")
    assert rows.evaluate_all("rows => rows.map(r => r.dataset.testid)") == \
        ["exposure-d1/A1", "exposure-d1/A2", "exposure-d2/A1"]
    assert page.inner_text(tid("exposure-d1/A1-package")).strip() == "heron libz"
    assert page.inner_text(tid("exposure-d1/A1-version")).strip() == "1.9"
    assert page.inner_text(tid("exposure-d1/A1-due")).strip() == "34"
    assert [page.inner_text(tid(f"{r}-state")).strip() for r in
            ("exposure-d1/A1", "exposure-d1/A2", "exposure-d2/A1")] == \
        ["open", "exploited", "overdue"]
    assert page.inner_text(tid("exposure-d2/A1-version")).strip() == "2:0.9~rc1-1"
    assert page.inner_text(tid("exposure-d1/A1-via")).strip() == "api, worker"
    assert not page.locator(tid("dashboard-error")).is_visible()
    assert all(path in ("/summary", "/exposures") for path, _, _ in api.seen)
    assert all(OPS not in json.dumps(query) for _, query, _ in api.seen)
    assert page.outside == []


def test_at_most_fifty_rows_in_order(page):
    open_with(page, FakeApi([exposure(f"d{i:03}", "A1") for i in range(80)]))
    ids = page.locator(f"{tid('exposures')} > *").evaluate_all(
        "rows => rows.map(r => r.dataset.testid)")
    assert ids == [f"exposure-d{i:03}/A1" for i in range(50)]


def test_a_wrong_token_shows_only_the_error(page):
    open_with(page, FakeApi([exposure("d1", "A1")], status=403), token="team-token")
    error = page.locator(tid("dashboard-error"))
    assert error.is_visible() and error.inner_text().strip()
    assert not page.locator(tid("summary-day")).is_visible()
    assert page.locator(f"[data-testid^='exposure-']").count() == 0


def test_a_later_success_hides_the_error(page):
    api = FakeApi([exposure("d1", "A1")])
    open_with(page, api, token="nope")
    assert page.locator(tid("dashboard-error")).is_visible()
    page.fill(tid("dashboard-token"), OPS)
    page.click(tid("dashboard-open"))
    page.locator(tid("summary-day")).wait_for(state="visible")
    assert not page.locator(tid("dashboard-error")).is_visible()


def test_the_filter_and_refresh(page):
    api = FakeApi([exposure("d1", "A1"), exposure("d2", "A1", ecosystem="wren")])
    open_with(page, api)
    page.select_option(tid("exposures-ecosystem"), "wren")
    page.locator(tid("exposure-d1/A1")).wait_for(state="detached")
    assert page.locator(f"{tid('exposures')} > *").count() == 1
    api.exposures.append(exposure("d3", "A9", ecosystem="wren"))
    page.fill(tid("dashboard-token"), "")
    page.click(tid("dashboard-refresh"))
    page.locator(tid("exposure-d3/A9")).wait_for()
    assert api.seen[-1][1]["ecosystem"] == ["wren"]
    assert api.seen[-1][2] == f"Bearer {OPS}"


def test_big_numbers_stay_exact_and_text_is_escaped(page):
    summary = {**SUMMARY, "risk": 123456789012345678901234567890}
    api = FakeApi([exposure("d1", "A1", version="<b>1.9</b>")], summary=summary)
    page.route("**/summary", lambda route: route.fulfill(
        status=200, content_type="application/json",
        body=json.dumps(summary)) if route.request.headers.get("authorization")
        == f"Bearer {OPS}" else api(route))
    open_with(page, api)
    assert page.inner_text(tid("summary-risk")).strip() == "123456789012345678901234567890"
    assert page.inner_text(tid("exposure-d1/A1-version")).strip() == "<b>1.9</b>"


def test_an_empty_fleet_says_so(page):
    open_with(page, FakeApi([]))
    assert page.locator(f"{tid('exposures')} > *").count() == 0
    assert page.get_by_text("No open exposures.").is_visible()


def test_a_narrow_screen_still_shows_every_field(page):
    page.set_viewport_size({"width": 380, "height": 800})
    open_with(page, FakeApi([exposure("d1", "A1")]))
    for name in ("summary-risk", "exposure-d1/A1-package", "exposure-d1/A1-state"):
        assert page.locator(tid(name)).is_visible()
    width = page.evaluate("document.documentElement.scrollWidth")
    assert width <= 380
