import re
import time
from collections import deque
from urllib.parse import urljoin, urlsplit, urlunsplit

import requests
from bs4 import BeautifulSoup

from .scope import normalize_target, origin, same_origin



SKIP_SCHEMES = ("javascript:", "mailto:", "tel:", "data:")

API_PATTERNS = [
    re.compile(
        r"""[`"']((?:https?://[^`"' ]+)?/(?:api|rest|graphql)(?:/[^`"' ]*)?)[`"']""",
        re.I,
    ),
    re.compile(
        r"""(?:fetch|axios\.(?:get|post|put|delete|patch))\s*\(\s*[`"']([^`"']+)[`"']""",
        re.I,
    ),
    re.compile(
        r"""(?:baseURL|baseUrl)\s*:\s*[`"']([^`"']+)[`"']""",
        re.I,
    ),
]




TECHNOLOGY_SIGNATURES = {
    "WordPress": [
        (r"/wp-content/", "html", "high"),
        (r"/wp-includes/", "html", "high"),
        (r"wp-json", "html", "medium"),
    ],
    "Drupal": [
        (r"/sites/(?:default|all)/", "html", "high"),
        (r"drupalSettings", "html", "high"),
    ],
    "Joomla": [
        (r"/media/system/js/", "html", "high"),
        (r"/components/com_", "html", "medium"),
    ],
    "React": [
        (r"react(?:-dom)?(?:\.production)?\.min\.js", "html", "medium"),
        (r"__REACT_DEVTOOLS_GLOBAL_HOOK__", "body", "medium"),
        (r"react\.development\.js", "body", "medium"),
    ],
    "Angular": [
        (r"ng-version\s*=", "html", "high"),
        (r"@angular/core", "javascript", "high"),
        (r"(?:_ngZone|ngZone)\.runOutsideAngular\s*\(", "javascript", "high"),
        (r"angular\.min\.js", "html", "medium"),
    ],
    "Vue.js": [
        (r"data-v-[0-9a-f]+", "html", "medium"),
        (r"__VUE__", "body", "medium"),
        (r"vue(?:\.runtime)?\.global(?:\.prod)?\.js", "html", "high"),
    ],
    "Next.js": [
        (r"/_next/static/", "html", "high"),
        (r"__NEXT_DATA__", "html", "high"),
    ],
    "Nuxt": [
        (r"__NUXT__", "html", "high"),
        (r"/_nuxt/", "html", "high"),
    ],
    "Laravel": [
        (r"laravel_session", "headers", "high"),
        (r"XSRF-TOKEN", "headers", "medium"),
    ],
    "Django": [
        (r"csrftoken", "headers", "medium"),
        (r"__django__", "body", "low"),
    ],
    "Express.js": [
        (r"Express", "headers", "medium"),
    ],
    "ASP.NET": [
        (r"ASP\.NET", "headers", "high"),
        (r"__VIEWSTATE", "html", "high"),
    ],
    "Ruby on Rails": [
        (r"_rails_session", "headers", "high"),
        (r"csrf-param", "html", "low"),
    ],
}


def detect_technologies(body="", source_type="body"):
    """Detect technologies from already-fetched response content."""
    detected = []

    for technology, signatures in TECHNOLOGY_SIGNATURES.items():
        for pattern, expected_source, confidence in signatures:
            if expected_source != source_type:
                continue

            if re.search(pattern, body, re.I):
                detected.append({
                    "name": technology,
                    "source": source_type,
                    "evidence": pattern,
                    "confidence": confidence,
                })
                break

    return detected


def clean_url(url):
    """Remove fragments and normalize a discovered URL."""
    p = urlsplit(url)
    return urlunsplit((p.scheme, p.netloc, p.path or "/", p.query, ""))


def extract_api_candidates(source, base_url):
    """Extract likely API paths from static JavaScript text."""
    found = set()

    for pattern in API_PATTERNS:
        for match in pattern.findall(source):
            candidate = match.strip()

            if not candidate or candidate.lower().startswith(SKIP_SCHEMES):
                continue

            resolved = urljoin(base_url, candidate)

            if same_origin(base_url, resolved):
                found.add(clean_url(resolved))

    return found




JS_INPUT_PATTERNS = [
    (
        "query-parameter",
        re.compile(
            r"""\b(?:params|searchParams|query)\s*\.\s*get\s*\(\s*(['"`])([A-Za-z_][\w.-]*)\1\s*\)"""
        ),
        "unknown",
        "low",
    ),
    (
        "formdata-append",
        re.compile(
            r"""\b[A-Za-z_$][\w$]*\s*\.\s*append\s*\(\s*(['"`])([A-Za-z_][\w.-]*)\1"""
        ),
        "unknown",
        "medium",
    ),
    (
        "angular-form-control",
        re.compile(
            r"""formControlName\s*["'`]\s*,\s*["'`]([A-Za-z_][\w.-]*)["'`]"""
        ),
        "unknown",
        "medium",
    ),
    (
        "angular-form-control-attribute",
        re.compile(
            r"""formControlName\s*=\s*["'`]([A-Za-z_][\w.-]*)["'`]""",
            re.I,
        ),
        "unknown",
        "medium",
    ),
]



FORMDATA_DECL_PATTERN = re.compile(
    r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*new\s+FormData\b",
    re.I,
)

FORMDATA_REQUEST_PATTERN = re.compile(
    r"\b(?:this\.)?(?:http|client)\s*\.\s*"
    r"(post|put|patch)\s*\(\s*[^,;]+,\s*"
    r"([A-Za-z_$][\w$]*)\s*\)",
    re.I,
)


def extract_formdata_http_methods(source):
    """Associate FormData fields with explicit HTTP request methods."""
    declared = set(FORMDATA_DECL_PATTERN.findall(source))
    variable_methods = {}

    for method, variable in FORMDATA_REQUEST_PATTERN.findall(source):
        if variable in declared:
            variable_methods.setdefault(variable, set()).add(method.upper())

    field_methods = {}

    for variable, methods in variable_methods.items():
        if len(methods) != 1:
            continue

        pattern = re.compile(
            r"\b" + re.escape(variable)
            + r"\s*\.\s*append\s*\(\s*(['\"`])"
            + r"([A-Za-z_][\w.-]*)\1"
        )

        for match in pattern.finditer(source):
            field_methods.setdefault(match.group(2), set()).add(
                next(iter(methods))
            )

    return {
        name: next(iter(methods))
        for name, methods in field_methods.items()
        if len(methods) == 1
    }


FORMDATA_ENDPOINT_REQUEST_PATTERN = re.compile(
    r"\b(?:this\.)?(?:http|client)\s*\.\s*"
    r"(post|put|patch)\s*\(\s*(['\"`])"
    r"([^'\"`]+)\2\s*,\s*"
    r"([A-Za-z_$][\w$]*)\s*\)",
    re.I,
)




def _javascript_class_bodies(source):
    """Yield class bodies using JavaScript-aware brace matching."""

    regex_prefix_keywords = {
        "return", "throw", "case", "delete", "void", "typeof",
        "instanceof", "in", "of", "yield", "await", "new",
        "else", "do",
    }

    def skip_quoted(text, index, quote):
        index += 1
        while index < len(text):
            if text[index] == "\\":
                index += 2
                continue
            if text[index] == quote:
                return index + 1
            index += 1
        return len(text)

    def regex_can_start(text, index):
        """Conservative check for a regex literal at index."""
        j = index - 1
        while j >= 0 and text[j].isspace():
            j -= 1

        if j < 0:
            return True

        if text[j] in "=(:,[!&|?{};+-*%^~<>":
            return True

        if text[j].isalnum() or text[j] in "_$":
            end = j + 1
            while j >= 0 and (text[j].isalnum() or text[j] in "_$"):
                j -= 1
            return text[j + 1:end] in regex_prefix_keywords

        return False

    def skip_regex(text, index):
        """Skip a JavaScript regex literal, including its character class."""
        index += 1
        in_character_class = False

        while index < len(text):
            char = text[index]

            if char == "\\":
                index += 2
                continue

            if char in "\r\n":
                return index

            if char == "[" and not in_character_class:
                in_character_class = True
            elif char == "]" and in_character_class:
                in_character_class = False
            elif char == "/" and not in_character_class:
                index += 1
                while index < len(text) and text[index].isalpha():
                    index += 1
                return index

            index += 1

        return index

    def skip_template(text, index):
        index += 1

        while index < len(text):
            char = text[index]

            if char == "\\":
                index += 2
                continue

            if char == "`":
                return index + 1

            if char == "$" and index + 1 < len(text) and text[index + 1] == "{":
                index = matching_brace(text, index + 1)
                continue

            index += 1

        return len(text)

    def matching_brace(text, opening):
        depth = 1
        index = opening + 1

        while index < len(text):
            char = text[index]
            pair = text[index:index + 2]

            if pair == "//":
                newline = text.find("\n", index + 2)
                index = len(text) if newline < 0 else newline + 1
                continue

            if pair == "/*":
                close = text.find("*/", index + 2)
                index = len(text) if close < 0 else close + 2
                continue

            if char in ("'", '"'):
                index = skip_quoted(text, index, char)
                continue

            if char == "`":
                index = skip_template(text, index)
                continue

            if char == "/" and regex_can_start(text, index):
                index = skip_regex(text, index)
                continue

            if char == "{":
                depth += 1
            elif char == "}":
                depth -= 1
                if depth == 0:
                    return index + 1

            index += 1

        return len(text)

    pattern = re.compile(r"\bclass\s+[A-Za-z_$][\w$]*\s*\{")
    position = 0

    while True:
        match = pattern.search(source, position)
        if not match:
            break

        opening = match.end() - 1
        end = matching_brace(source, opening)

        if end <= opening + 1 or source[end - 1:end] != "}":
            break

        yield match.start(), end, source[opening + 1:end - 1]
        position = end

def _correlate_api_inputs_in_scope(source, source_url):
    """Correlate FormData and requests only inside this JavaScript scope."""
    declared = set(FORMDATA_DECL_PATTERN.findall(source))
    fields_by_variable = {}

    for variable in declared:
        pattern = re.compile(
            r"\b" + re.escape(variable)
            + r"\s*\.\s*append\s*\(\s*(['\"`])"
            + r"([A-Za-z_][\w.-]*)\1"
        )
        fields = sorted({
            match.group(2) for match in pattern.finditer(source)
        })
        if fields:
            fields_by_variable[variable] = fields

    if not fields_by_variable:
        return []

    alias_pattern = re.compile(
        r"\b(?:this\.)?([A-Za-z_$][\w$]*)\s*=\s*"
        r"this\.[A-Za-z_$][\w$]*\s*\+\s*(['\"`])"
        r"(/[^'\"`?#]*)\2"
    )
    aliases = {}
    for alias, quote, endpoint_path in alias_pattern.findall(source):
        aliases.setdefault(alias, set()).add(endpoint_path)

    requests_by_variable = {}

    literal_pattern = re.compile(
        r"\b(?:this\.)?(?:http|client)\s*\.\s*"
        r"(post|put|patch)\s*\(\s*(['\"`])"
        r"([^'\"`]+)\2\s*,\s*"
        r"([A-Za-z_$][\w$]*)\s*\)",
        re.I,
    )
    for method, quote, endpoint, variable in literal_pattern.findall(source):
        if variable in declared:
            requests_by_variable.setdefault(variable, set()).add(
                ("literal", method.upper(), endpoint.strip())
            )

    alias_request_pattern = re.compile(
        r"\b(?:this\.)?(?:http|client)\s*\.\s*"
        r"(post|put|patch)\s*\(\s*this\.([A-Za-z_$][\w$]*)"
        r"\s*,\s*([A-Za-z_$][\w$]*)\s*\)",
        re.I,
    )
    for method, alias, variable in alias_request_pattern.findall(source):
        if variable in declared:
            requests_by_variable.setdefault(variable, set()).add(
                ("alias", method.upper(), alias)
            )

    results = []

    for variable, parameters in sorted(fields_by_variable.items()):
        requests = requests_by_variable.get(variable, set())
        record = {
            "source": "javascript",
            "source_url": source_url,
            "formdata_variable": variable,
            "parameters": parameters,
            "endpoint": None,
            "endpoint_path": None,
            "method": "unknown",
            "confidence": "low",
            "status": "unresolved",
            "evidence": "formdata-request-association",
        }

        if len(requests) != 1:
            if len(requests) > 1:
                record["evidence"] = "conflicting-request-associations"
            results.append(record)
            continue

        request_type, method, endpoint_value = next(iter(requests))

        if request_type == "literal":
            resolved = clean_url(urljoin(source_url, endpoint_value))
            if not same_origin(source_url, resolved):
                record["evidence"] = "out-of-scope-request-association"
                results.append(record)
                continue

            record.update({
                "endpoint": resolved,
                "endpoint_path": urljoin("/", endpoint_value),
                "method": method,
                "confidence": "high",
                "status": "correlated",
            })
        else:
            paths = aliases.get(endpoint_value, set())
            if len(paths) != 1:
                record["evidence"] = (
                    "unresolved-endpoint-alias"
                    if not paths else "conflicting-endpoint-aliases"
                )
                results.append(record)
                continue

            record.update({
                "endpoint_path": next(iter(paths)),
                "method": method,
                "confidence": "high",
                "status": "alias-path-resolved",
                "evidence": "class-scoped-endpoint-alias",
            })

        results.append(record)

    return results


def extract_api_input_correlations(source, source_url):
    """Correlate inputs and endpoints within bounded JavaScript scopes."""
    class_ranges = list(_javascript_class_bodies(source))
    results = []

    for _, _, body in class_ranges:
        results.extend(_correlate_api_inputs_in_scope(body, source_url))

    # Preserve support for standalone snippets and code outside classes.
    outside = list(source)
    for start, end, _ in class_ranges:
        outside[start:end] = " " * (end - start)

    results.extend(
        _correlate_api_inputs_in_scope("".join(outside), source_url)
    )
    return results


def extract_js_inputs(source, source_url):
    """Extract likely input names from static JavaScript without executing it."""
    found = {}

    for evidence, pattern, method, confidence in JS_INPUT_PATTERNS:
        for match in pattern.finditer(source):
            name = match.group(2) if evidence in {
                "query-parameter",
                "formdata-append",
            } else match.group(1)

            if name.lower() in {"name", "key"}:
                continue

            key = (name, evidence)

            found[key] = {
                "name": name,
                "source": "javascript",
                "source_url": source_url,
                "method": method,
                "confidence": confidence,
                "evidence": evidence,
            }

    field_methods = extract_formdata_http_methods(source)

    for item in found.values():
        if item["evidence"] == "formdata-append":
            method = field_methods.get(item["name"])
            if method:
                item["method"] = method
                item["confidence"] = "high"

    return sorted(
        found.values(),
        key=lambda item: (item["name"], item["evidence"]),
    )


def classify_api_endpoint(url):
    """Classify an API candidate using its URL path only."""
    path = urlsplit(url).path.lower()

    rules = [
        ("authentication", (
            "/login", "/logout", "/auth",
            "/authentication", "/reset-password",
            "/change-password", "/security-question",
        )),
        ("administration", (
            "/admin", "/management",
        )),
        ("user-management", (
            "/user", "/users", "/securityanswers",
            "/securityquestions", "/address",
        )),
        ("products", (
            "/product", "/products", "/catalog",
        )),
        ("commerce", (
            "/basket", "/card", "/delivery",
            "/order", "/wallet", "/payment",
            "/quantity",
        )),
        ("challenges", (
            "/challenge", "/hint",
        )),
        ("communication", (
            "/feedback", "/complaint",
            "/chat", "/notification",
        )),
        ("web3", (
            "/web3", "/nft",
        )),
    ]

    for category, markers in rules:
        if any(marker in path for marker in markers):
            return category

    return "other"


HTTP_METHOD_PATTERN = re.compile(
    r'\b(?:this\.)?(?:http|client)\s*\.\s*'
    r'(get|post|put|delete|patch)\s*\(',
    re.I,
)


def extract_http_methods(source):
    """Extract explicitly declared HTTP methods from JavaScript."""
    return sorted({
        match.group(1).upper()
        for match in HTTP_METHOD_PATTERN.finditer(source)
    })


def classify_http_status(status):
    if 200 <= status < 300:
        return "reachable"
    if status == 401:
        return "authentication-required"
    if status == 403:
        return "forbidden"
    if status == 404:
        return "not-found"
    if status == 405:
        return "method-not-allowed"
    if 500 <= status < 600:
        return "server-error"
    return "http-response"



class ReconEngine:
    def __init__(
        self,
        target,
        max_pages=50,
        max_js_files=40,
        max_requests=100,
        timeout=10,
        delay=0.25,
        max_bytes=2_000_000,
        verify_endpoints=False,
    ):
        self.target = normalize_target(target)
        self.base_origin = origin(self.target)

        self.max_pages = max(1, min(int(max_pages), 500))
        self.max_js_files = max(0, min(int(max_js_files), 200))
        self.max_requests = max(1, min(int(max_requests), 1000))
        self.timeout = max(1, int(timeout))
        self.delay = max(0, float(delay))
        self.max_bytes = max(1024, int(max_bytes))
        self.verify_endpoints = bool(verify_endpoints)

        self.session = requests.Session()
        self.session.headers.update({
            "User-Agent": "WebGuard-Advanced/4.0 (authorized reconnaissance)"
        })

        self.pages = []
        self.javascript = set()
        self.api_endpoints = set()
        self.input_inventory = []
        self.api_input_correlations = []
        self._input_keys = set()
        self.endpoint_verification = []
        self.forms = []
        self.technologies = set()
        self.technology_details = []
        self._technology_keys = set()
        self.errors = []

        self.visited = set()
        self.request_count = 0

    def in_scope(self, url):
        return same_origin(self.target, url)

    def _record_technology(self, item):
        key = (item["name"], item["source"], item["evidence"])
        if key not in self._technology_keys:
            self._technology_keys.add(key)
            self.technology_details.append(item)
            self.technologies.add(item["name"])

    def _get(self, url):
        """GET only, with bounded same-origin redirect handling."""
        current = url

        if not self.in_scope(current):
            return None, ""

        for _ in range(6):
            if self.request_count >= self.max_requests:
                return None, ""

            try:
                response = self.session.get(
                    current,
                    timeout=self.timeout,
                    allow_redirects=False,
                    stream=True,
                )
                self.request_count += 1

                if response.status_code in (301, 302, 303, 307, 308):
                    location = response.headers.get("Location")
                    response.close()

                    if not location:
                        return None, ""

                    next_url = clean_url(urljoin(current, location))

                    if not self.in_scope(next_url):
                        self.errors.append({
                            "url": current,
                            "error": "Out-of-scope redirect blocked",
                        })
                        return None, ""

                    current = next_url
                    continue

                body = response.raw.read(
                    self.max_bytes + 1,
                    decode_content=True,
                )

                if len(body) > self.max_bytes:
                    body = body[:self.max_bytes]

                encoding = response.encoding or "utf-8"
                text = body.decode(encoding, errors="replace")

                return response, text

            except requests.RequestException as exc:
                self.errors.append({
                    "url": current,
                    "error": type(exc).__name__,
                })
                return None, ""

        self.errors.append({
            "url": current,
            "error": "Redirect limit reached",
        })
        return None, ""

    def _record_form(self, page_url, form):
        action = urljoin(page_url, form.get("action") or page_url)

        if not self.in_scope(action):
            return

        fields = []

        for element in form.find_all(["input", "textarea", "select", "button"]):
            name = element.get("name")
            if not name:
                continue

            fields.append({
                "name": name[:120],
                "type": element.get("type", element.name)[:40],
            })

        self.forms.append({
            "page": page_url,
            "action": clean_url(action),
            "method": (form.get("method") or "GET").upper(),
            "fields": fields,
        })

    def _inspect_html(self, page_url, body):
        soup = BeautifulSoup(body, "html.parser")

        for form in soup.find_all("form"):
            self._record_form(page_url, form)

        for script in soup.find_all("script", src=True):
            src = clean_url(urljoin(page_url, script["src"]))

            if self.in_scope(src) and len(self.javascript) < self.max_js_files:
                self.javascript.add(src)

        discovered_links = set()

        for tag in soup.find_all(["a", "area"], href=True):
            href = tag.get("href", "").strip()

            if not href or href.lower().startswith(SKIP_SCHEMES):
                continue

            candidate = clean_url(urljoin(page_url, href))

            if self.in_scope(candidate):
                discovered_links.add(candidate)

        return discovered_links

    def _merge_input_item(self, item):
        """Merge evidence for the same JavaScript input."""
        key = (item["name"], item["source_url"])

        existing = next(
            (
                entry for entry in self.input_inventory
                if (entry["name"], entry["source_url"]) == key
            ),
            None,
        )

        if existing is None:
            self._input_keys.add(key)
            if item.get("evidence"):
                item["evidence_types"] = [item["evidence"]]
            self.input_inventory.append(item)
            return

        evidence_types = existing.setdefault(
            "evidence_types",
            [existing["evidence"]] if existing.get("evidence") else [],
        )

        evidence = item.get("evidence")
        if evidence and evidence not in evidence_types:
            evidence_types.append(evidence)

        known = {"GET", "POST", "PUT", "PATCH", "DELETE"}
        old_method = existing.get("method", "unknown")
        new_method = item.get("method", "unknown")

        conflict = existing.get("method_conflict", False)

        if old_method in known and new_method in known:
            if old_method != new_method:
                conflict = True
        elif old_method not in known and new_method in known and not conflict:
            existing["method"] = new_method

        if conflict:
            existing["method"] = "unknown"
            existing["confidence"] = "low"
            existing["method_conflict"] = True
            return

        confidence_rank = {"low": 1, "medium": 2, "high": 3}
        old_confidence = existing.get("confidence", "low")
        new_confidence = item.get("confidence", "low")

        if confidence_rank.get(new_confidence, 0) > confidence_rank.get(
            old_confidence, 0
        ):
            existing["confidence"] = new_confidence

    def _inspect_javascript(self):
        for js_url in sorted(self.javascript):
            if self.request_count >= self.max_requests:
                break

            response, body = self._get(js_url)

            if response is None:
                continue

            content_type = response.headers.get("Content-Type", "").lower()
            response.close()

            if "javascript" not in content_type and "text/plain" not in content_type:
                if not js_url.lower().endswith((".js", ".mjs")):
                    continue

            for item in detect_technologies(body, "javascript"):
                self._record_technology(item)

            for item in extract_js_inputs(body, js_url):
                self._merge_input_item(item)

            for correlation in extract_api_input_correlations(body, js_url):
                if correlation not in self.api_input_correlations:
                    self.api_input_correlations.append(correlation)

            self.api_endpoints.update(
                extract_api_candidates(body, js_url)
            )

    def _verify_api_endpoints(self):
        """Verify discovered API candidates using bounded same-origin GET requests."""
        for endpoint in sorted(self.api_endpoints):
            if self.request_count >= self.max_requests:
                break

            if not self.in_scope(endpoint):
                continue

            response, _ = self._get(endpoint)

            if response is None:
                self.endpoint_verification.append({
                    "url": endpoint,
                    "status": None,
                    "result": "request-failed",
                    "content_type": "",
                    "response_time_seconds": None,
                })
            else:
                status = response.status_code
                elapsed = response.elapsed.total_seconds()
                content_type = response.headers.get("Content-Type", "")

                self.endpoint_verification.append({
                    "url": endpoint,
                    "status": status,
                    "result": classify_http_status(status),
                    "content_type": content_type,
                    "response_time_seconds": round(elapsed, 4),
                })

                response.close()

            if self.delay:
                time.sleep(self.delay)




    def run(self):
        queue = deque([self.target])

        while (
            queue
            and len(self.pages) < self.max_pages
            and self.request_count < self.max_requests
        ):
            url = clean_url(queue.popleft())

            if url in self.visited or not self.in_scope(url):
                continue

            self.visited.add(url)

            response, body = self._get(url)

            if response is None:
                continue

            final_url = clean_url(response.url)

            if not self.in_scope(final_url):
                response.close()
                continue

            content_type = response.headers.get("Content-Type", "")
            status = response.status_code

            self.pages.append({
                "url": final_url,
                "status": status,
                "content_type": content_type,
            })

            server = response.headers.get("Server")
            powered_by = response.headers.get("X-Powered-By")

            if server:
                self._record_technology({
                    "name": f"Server: {server[:120]}",
                    "source": "headers",
                    "evidence": "Server response header",
                    "confidence": "medium",
                })

            if powered_by:
                self._record_technology({
                    "name": f"X-Powered-By: {powered_by[:120]}",
                    "source": "headers",
                    "evidence": "X-Powered-By response header",
                    "confidence": "medium",
                })

            # Only successful responses are eligible for content analysis.
            if not 200 <= status < 300:
                response.close()

                if self.delay:
                    time.sleep(self.delay)

                continue

            for item in detect_technologies(body, "html"):
                self._record_technology(item)

            for item in detect_technologies(body, "body"):
                self._record_technology(item)

            response.close()

            if "html" in content_type.lower() or "<html" in body[:500].lower():
                links = self._inspect_html(final_url, body)

                for link in sorted(links):
                    if link not in self.visited:
                        queue.append(link)

            if self.delay:
                time.sleep(self.delay)

        self._inspect_javascript()

        if self.verify_endpoints:
            self._verify_api_endpoints()

        return self



    def results(self):
        api_inventory = [
            {
                "url": url,
                "category": classify_api_endpoint(url),
                "verification": next(
                    (
                        item for item in self.endpoint_verification
                        if item["url"] == url
                    ),
                    None,
                ),
            }
            for url in sorted(self.api_endpoints)
        ]

        status_counts = {}
        for page in self.pages:
            key = str(page["status"])
            status_counts[key] = status_counts.get(key, 0) + 1

        successful_pages = sum(
            1 for page in self.pages
            if 200 <= page["status"] < 300
        )

        forbidden_pages = status_counts.get("403", 0)

        error_pages = sum(
            count for status, count in status_counts.items()
            if int(status) >= 400
        )

        if successful_pages:
            access_status = "accessible"
        elif forbidden_pages:
            access_status = "access-restricted"
        elif self.pages:
            access_status = "no-successful-pages"
        else:
            access_status = "request-failed"

        return {
            "target": self.target,

            "access": {
                "status": access_status,
                "successful_pages": successful_pages,
                "forbidden_pages": forbidden_pages,
                "error_pages": error_pages,
                "http_status_counts": status_counts,
            },

            "statistics": {
                "pages": len(self.pages),
                "javascript_files": len(self.javascript),
                "api_candidates": len(self.api_endpoints),
                "javascript_inputs": len(self.input_inventory),
                "forms": len(self.forms),
                "requests": self.request_count,
            },
            "pages": self.pages,
            "javascript_files": sorted(self.javascript),
            "api_candidates": sorted(self.api_endpoints),
            "api_inventory": api_inventory,
            "javascript_input_inventory": self.input_inventory,
            "api_input_correlations": self.api_input_correlations,
            "endpoint_verification": self.endpoint_verification,
            "forms": self.forms,
            "technologies": sorted(self.technologies),
            "technology_details": self.technology_details,
            "errors": self.errors,
        }
