from urllib.parse import parse_qsl, urlparse
import re


def _reflection_context(html, position):
    prefix = html[:position]
    lower = prefix.lower()

    script_open = lower.rfind("<script")
    script_close = lower.rfind("</script>")

    if script_open > script_close:
        return "javascript"

    tag_start = prefix.rfind("<")
    tag_end = prefix.rfind(">")

    if tag_start > tag_end:
        tag = prefix[tag_start:]

        assignments = list(re.finditer(
            r"""([a-zA-Z_:][\w:.-]*)\s*=\s*(["'])""",
            tag,
        ))

        if assignments:
            match = assignments[-1]
            quote = match.group(2)
            value_prefix = tag[match.end():]

            # The reflection is inside the attribute only if its
            # matching HTML delimiter has not appeared yet.
            if quote not in value_prefix:
                attribute = match.group(1).lower()

                if attribute.startswith("on"):
                    return "javascript-attribute"

                if attribute in {
                    "href", "src", "action", "formaction",
                    "xlink:href", "data",
                }:
                    return "url-attribute"

                return "html-attribute"

        return "html-tag"

    return "html-body"


def detect_reflected_parameters(page_url, html):
    """
    Passive detection only.
    Examines existing GET parameter values against the already-fetched HTML.
    Does not send requests or retain reflected values.
    """
    if not isinstance(page_url, str) or not isinstance(html, str):
        return []

    parsed = urlparse(page_url)
    results = []
    seen = set()

    for parameter, value in parse_qsl(
        parsed.query,
        keep_blank_values=True,
    ):
        # Avoid noisy matches such as one-character values.
        if len(value) < 3:
            continue

        position = html.find(value)

        if position < 0:
            continue

        context = _reflection_context(html, position)
        key = (parameter, context)

        if key in seen:
            continue

        seen.add(key)

        results.append({
            "parameter": parameter,
            "method": "GET",
            "context": context,
            "reflection_count": html.count(value),
            "evidence": "raw-parameter-value-reflected",
        })

    return results
