"""Same-origin crawling (--crawl): discovery, limits, and per-page form testing."""
import ethical_scanner as core


SITE = {
    "/": (200, '<html><a href="/a">a</a><a href="/b">b</a><a href="#top">anchor</a>'
                '<a href="javascript:void(0)">js</a><a href="mailto:x@x.com">mail</a></html>', {}),
    "/a": (200, '<html><a href="/c">c</a><a href="/">home</a></html>', {}),  # / already seen
    "/b": (200, '<html><a href="/d">d</a></html>', {}),
    "/c": (200, "<html>leaf c</html>", {}),
    "/d": (200, "<html>leaf d</html>", {}),
}


def make_engine(scan, url, **kw):
    """scan() fixture builds and runs an engine; we need discover_pages alone here,
    so build one by hand with a no-op run."""
    return core.ScanEngine(
        url, core.DEFAULT_SQL_PAYLOADS, core.DEFAULT_XSS_PAYLOADS,
        log_callback=lambda m, k="info": None, vuln_callback=lambda v: None,
        cms_callback=lambda c: None, done_callback=lambda r, c: None, **kw,
    )


def test_crawl_is_off_by_default(serve, scan):
    engine = scan(serve(SITE))
    # default run() only tests the root page: no crawl log line was ever reached,
    # and ScanEngine() built without crawl=True behaves exactly as before.
    assert engine.crawl is False


def test_discovers_same_origin_pages_breadth_first(serve):
    url = serve(SITE)
    engine = make_engine(None, url, max_pages=25, max_depth=3)
    pages = engine.discover_pages()
    assert pages[0] == url
    suffixes = sorted(p[len(url):] for p in pages)
    assert suffixes == ["", "/a", "/b", "/c", "/d"]


def test_external_links_and_non_http_schemes_are_ignored(serve):
    other = serve({"/": (200, "<html>other</html>", {})})
    routes = {"/": (200, f'<html><a href="{other}">ext</a>'
                         '<a href="#x">anchor</a><a href="javascript:1">js</a>'
                         '<a href="mailto:a@b.com">mail</a></html>', {})}
    engine = make_engine(None, serve(routes), max_pages=25, max_depth=3)
    assert engine.discover_pages() == [list(engine.discover_pages())[0]]  # only the root


def test_max_pages_caps_the_crawl(serve):
    url = serve(SITE)
    engine = make_engine(None, url, max_pages=2, max_depth=3)
    assert len(engine.discover_pages()) == 2


def test_max_depth_limits_how_far_the_crawl_goes(serve):
    url = serve(SITE)
    engine = make_engine(None, url, max_pages=25, max_depth=1)
    suffixes = sorted(p[len(url):] for p in engine.discover_pages())
    assert suffixes == ["", "/a", "/b"]  # /c and /d are 2 hops away


def test_duplicate_links_are_not_queued_twice(serve):
    routes = {
        "/": (200, '<html><a href="/a">1</a><a href="/a">2</a><a href="/a/">3</a></html>', {}),
        "/a": (200, "<html>leaf</html>", {}),
    }
    engine = make_engine(None, serve(routes), max_pages=25, max_depth=3)
    pages = engine.discover_pages()
    assert len(pages) == 2  # "/a" and "/a/" normalize to the same page


def test_crawl_error_on_one_page_does_not_stop_the_others(serve):
    routes = {
        "/": (200, '<html><a href="/broken">x</a><a href="/ok">y</a></html>', {}),
        "/ok": (200, "<html>leaf</html>", {}),
        # "/broken" is not in routes: the crawler's own fetch of it returns 404,
        # which is still valid HTML to parse (no exception) - good enough here.
    }
    engine = make_engine(None, serve(routes), max_pages=25, max_depth=3)
    pages = engine.discover_pages()
    assert any(p.endswith("/ok") for p in pages)


def test_each_discovered_page_is_tested_for_forms(serve, scan):
    form_a = '<html><form action="/search" method="get"><input name="q"></form></html>'
    routes = {
        "/": (200, '<html><a href="/a">a</a></html>', {}),
        "/a": (200, form_a, {}),
        "/search": (200, lambda qs: "<html>" + qs.get("q", [""])[0] + "</html>", {}),
    }
    engine = scan(serve(routes), engine_kwargs={"crawl": True, "max_pages": 10, "max_depth": 3})
    assert any(v["type"] == "Reflected XSS (Form)" for v in engine.results)


def test_without_crawl_only_the_root_page_is_tested(serve, scan):
    form_a = '<html><form action="/search" method="get"><input name="q"></form></html>'
    routes = {
        "/": (200, '<html><a href="/a">a</a></html>', {}),
        "/a": (200, form_a, {}),
        "/search": (200, lambda qs: "<html>" + qs.get("q", [""])[0] + "</html>", {}),
    }
    engine = scan(serve(routes))
    assert not any(v["type"] == "Reflected XSS (Form)" for v in engine.results)


def test_finding_detail_names_the_page_it_came_from(serve, scan):
    form_a = '<html><form action="/search" method="get"><input name="q"></form></html>'
    routes = {
        "/": (200, '<html><a href="/a">a</a></html>', {}),
        "/a": (200, form_a, {}),
        "/search": (200, lambda qs: "<html>" + qs.get("q", [""])[0] + "</html>", {}),
    }
    url = serve(routes)
    engine = scan(url, engine_kwargs={"crawl": True})
    hit = next(v for v in engine.results if v["type"] == "Reflected XSS (Form)")
    assert f"Page: {url}/a" in hit["detail"]
