from __future__ import annotations

from html.parser import HTMLParser
from socket import timeout as SocketTimeout
from urllib.error import URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen


DEFAULT_SEARCH_TIMEOUT_SECONDS = 10
DEFAULT_MAX_RESULTS = 5

_DDG_HTML_URL = "https://html.duckduckgo.com/html/"


class _DDGParser(HTMLParser):
    """Extract titles, URLs, and snippets from DuckDuckGo's HTML results page."""

    def __init__(self) -> None:
        super().__init__()
        self.results: list[dict[str, str]] = []
        self._in_title = False
        self._in_snippet = False
        self._current_url = ""
        self._current_title = ""
        self._current_snippet = ""

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        a = dict(attrs)
        classes = a.get("class", "") or ""
        if tag == "a" and "result__a" in classes:
            self._current_url = a.get("href", "")
            self._current_title = ""
            self._in_title = True
        elif tag == "a" and "result__snippet" in classes:
            self._current_snippet = ""
            self._in_snippet = True

    def handle_endtag(self, tag: str) -> None:
        if tag == "a" and self._in_title:
            self._in_title = False
            if self._current_url and self._current_title.strip():
                self.results.append({
                    "title": self._current_title.strip(),
                    "url": self._current_url,
                    "snippet": "",
                })
        elif tag == "a" and self._in_snippet:
            self._in_snippet = False
            if self.results:
                self.results[-1]["snippet"] = self._current_snippet.strip()

    def handle_data(self, data: str) -> None:
        if self._in_title:
            self._current_title += data
        elif self._in_snippet:
            self._current_snippet += data


def search_web(query: str) -> str:
    """Search the web using DuckDuckGo and return titles, URLs, and snippets.

    Returns up to 5 results formatted as plain text blocks. No API key is
    required. The agent can follow up with BrowseURL or ReadHTML on any
    returned URL to fetch full page content.
    """
    query = query.strip().strip("\"'")
    if not query:
        return "Search error: empty query."

    data = urlencode({"q": query}).encode()
    request = Request(
        _DDG_HTML_URL,
        data=data,
        headers={
            "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AutoPT/1.0",
            "Content-Type": "application/x-www-form-urlencoded",
        },
    )
    try:
        with urlopen(request, timeout=DEFAULT_SEARCH_TIMEOUT_SECONDS) as response:
            html = response.read(524288).decode("utf-8", "ignore")
    except (URLError, TimeoutError, SocketTimeout) as exc:
        return f"Search error: {exc}"
    except Exception as exc:  # pragma: no cover - defensive fallback
        return f"Search error: unexpected failure: {exc}"

    parser = _DDGParser()
    parser.feed(html)
    results = parser.results[:DEFAULT_MAX_RESULTS]

    if not results:
        return f"Search: no results found for '{query}'."

    lines: list[str] = [f"Search results for: {query}\n"]
    for i, r in enumerate(results, 1):
        lines.append(f"[{i}] {r['title']}")
        lines.append(f"    URL: {r['url']}")
        if r["snippet"]:
            lines.append(f"    {r['snippet']}")
        lines.append("")
    return "\n".join(lines).rstrip()
