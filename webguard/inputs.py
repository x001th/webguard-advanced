from urllib.parse import parse_qsl, urlparse, urljoin

from bs4 import BeautifulSoup

from .scope import origin


def discover_inputs(page_url, html, base_origin):
    """
    Passive input discovery.
    Does not submit forms or send additional requests.
    """
    discovered = []
    seen = set()

    def add(item):
        key = (
            item["url"],
            item["method"],
            item["name"],
            item["source"],
        )
        if key not in seen:
            seen.add(key)
            discovered.append(item)

    # GET query parameters
    parsed = urlparse(page_url)

    if origin(page_url) == base_origin:
        for name, _ in parse_qsl(parsed.query, keep_blank_values=True):
            add({
                "url": page_url,
                "method": "GET",
                "name": name,
                "type": "query",
                "source": "url",
            })

    # HTML forms
    soup = BeautifulSoup(html, "html.parser")

    for form in soup.find_all("form"):
        method = (form.get("method") or "GET").upper()

        if method not in {"GET", "POST"}:
            continue

        action = urljoin(page_url, form.get("action") or page_url)

        if origin(action) != base_origin:
            continue

        for field in form.find_all(["input", "textarea", "select"]):
            name = field.get("name")

            if not name:
                continue

            field_type = (
                field.get("type", "text").lower()
                if field.name == "input"
                else field.name
            )

            add({
                "url": action,
                "method": method,
                "name": name,
                "type": field_type,
                "source": "form",
            })

    return discovered
