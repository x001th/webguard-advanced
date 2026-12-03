import re, time, socket, ssl, subprocess, shutil, json
from urllib.parse import urljoin, urlparse
import requests
from bs4 import BeautifulSoup
from .models import Finding, SEVERITY_ORDER
from .scope import origin, host_of, is_local_host
from .config import ScanConfig
from .inputs import discover_inputs
from .sqli import detect_sql_error_signatures
from .xss import detect_reflected_parameters

SECRET_PATTERNS = [
    ("AWS access key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("Private key material", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("Generic API token", re.compile(r"(?i)\b(?:api[_-]?key|access[_-]?token|client[_-]?secret)\b\s*[:=]\s*['\"][^'\"]{12,}['\"]")),
]

NUCLEI_TECH_TAGS = {
    "WordPress": "wordpress",
    "Drupal": "drupal",
    "Joomla": "joomla",
    "Laravel": "laravel",
    "Django": "django",
    "Express.js": "nodejs",
    "Next.js": "nextjs",
    "Nuxt": "nuxtjs",
    "React": "react",
    "Angular": "angular",
    "Vue.js": "vue",
    "ASP.NET": "aspnet",
    "Ruby on Rails": "rubyonrails",
}

SECURITY_HEADERS = {
    "strict-transport-security": ("HSTS header missing", "medium", "Add Strict-Transport-Security on HTTPS after confirming all subdomains support HTTPS."),
    "content-security-policy": ("Content Security Policy missing", "medium", "Deploy a restrictive Content-Security-Policy, initially in report-only mode."),
    "x-content-type-options": ("X-Content-Type-Options missing", "low", "Set X-Content-Type-Options: nosniff."),
    "referrer-policy": ("Referrer-Policy missing", "low", "Set an appropriate Referrer-Policy such as strict-origin-when-cross-origin."),
    "permissions-policy": ("Permissions-Policy missing", "info", "Define browser feature permissions required by the application."),
}

class Scanner:
    def __init__(self, target, max_pages=30, delay=0.5, timeout=10,
                 max_bytes=2_000_000, config=None):
        self.target = target
        self.base_origin = origin(target)
        self.config = config or ScanConfig(
            max_pages=max_pages,
            delay=delay,
            timeout=timeout,
            max_bytes=max_bytes,
        )
        self.max_pages = self.config.max_pages
        self.delay = self.config.delay
        self.timeout = self.config.timeout
        self.max_bytes = self.config.max_bytes
        self.session = requests.Session()
        self.session.headers.update({"User-Agent": "WebGuard-Advanced/4.0.1 (authorized security assessment)"})
        self.findings = []
        self.pages = []
        self.forms = 0
        self.js_files = set()
        self.inputs = []
        self._input_keys = set()
        self.tool_status = {}

    def _set_tool_status(self, name, status, detail=""):
        self.tool_status[name] = {
            "status": status,
            "detail": detail,
        }
        callback = getattr(self, "progress_callback", None)
        if callback:
            callback(name, status, detail)

    def _run_tool_stage(self, name, func, available=True, applicable=True):
        if not available:
            self._set_tool_status(name, "Skipped", "Tool not installed")
            return

        if not applicable:
            self._set_tool_status(name, "Skipped", "No applicable inputs or target")
            return

        self._set_tool_status(name, "Running")
        before = len(self.findings)

        try:
            func()
        except Exception as exc:
            self._set_tool_status(name, "Failed", type(exc).__name__)
            return

        errors = [
            f for f in self.findings[before:]
            if f.category == "tool-error"
            and (f.source == name or name in f.title)
        ]

        if any("timed out" in f.title.lower() for f in errors):
            self._set_tool_status(name, "Timed out")
        elif any(
            word in f.title.lower()
            for f in errors for word in ("failed", "execution warning")
        ):
            self._set_tool_status(name, "Failed")
        else:
            self._set_tool_status(name, "Completed")

    def add(self, title, severity, confidence, category, url, description,
            evidence, remediation, source="WebGuard", template_id="", matcher_name="",
            cve="", cwe="", cvss_score=None, parameter="", method="", references=None):
        self.findings.append(Finding(
            title, severity, confidence, category, url, description,
            str(evidence)[:1200], remediation, source,
            template_id=template_id, matcher_name=matcher_name,
            cve=cve, cwe=cwe, cvss_score=cvss_score,
            parameter=parameter, method=method,
            references=list(references or []),
        ))

    def fetch(self, url):
        try:
            r = self.session.get(url, timeout=self.timeout, allow_redirects=True, stream=True)
            data = r.raw.read(self.max_bytes + 1, decode_content=True)
            if len(data) > self.max_bytes:
                data = data[:self.max_bytes]
            enc = r.encoding or "utf-8"
            return r, data.decode(enc, errors="replace")
        except requests.RequestException as e:
            self.add("Page request failed", "info", "low", "availability", url,
                     "The page could not be retrieved by the scanner.", type(e).__name__,
                     "Check reachability, DNS, TLS and access controls.")
            return None, ""

    def baseline(self, active=False):
        queue = [self.target]
        seen = set()
        while queue and len(seen) < self.max_pages:
            url = queue.pop(0)
            if url in seen:
                continue
            seen.add(url)
            r, body = self.fetch(url)
            if not r:
                continue
            final_url = r.url
            if origin(final_url) != self.base_origin:
                continue
            self.pages.append({"url": final_url, "status": r.status_code, "content_type": r.headers.get("Content-Type", "")})

            # Passive input discovery from the response already fetched.
            for item in discover_inputs(final_url, body, self.base_origin):
                key = (
                    item["url"],
                    item["method"],
                    item["name"],
                    item["source"],
                )
                if key not in self._input_keys:
                    self._input_keys.add(key)
                    self.inputs.append(item)

            # Passive reflected-input analysis of the response already fetched.
            for reflection in detect_reflected_parameters(final_url, body):
                self.add(
                    "Potential Reflected XSS",
                    "medium",
                    "low",
                    "reflected-xss",
                    final_url,
                    "A GET parameter value was reflected in the HTML response. "
                    "Reflection alone does not establish executable JavaScript "
                    "or a cross-site scripting vulnerability.",
                    (
                        f"Parameter: {reflection['parameter']}; "
                        f"Context: {reflection['context']}; "
                        f"Occurrences: {reflection['reflection_count']}; "
                        f"Evidence: {reflection['evidence']}"
                    ),
                    "Apply context-aware output encoding and validate untrusted "
                    "input handling. Review the reflected value in its exact "
                    "browser parsing context.",
                )
                self.findings[-1].parameter = reflection["parameter"]
                self.findings[-1].method = "GET"

            self._headers(final_url, r)
            self._cookies(final_url, r)
            self._cors(final_url, r)
            if active:
                self._sensitive_files(final_url, r)
                self._probe_cors_origin(final_url)
            self._secrets(final_url, body)
            self._sql_error_indicators(final_url, body)
            ctype = r.headers.get("Content-Type", "").lower()
            if "html" in ctype or "<html" in body[:500].lower():
                soup = BeautifulSoup(body, "html.parser")
                self.forms += len(soup.find_all("form"))
                for s in soup.find_all("script", src=True):
                    self.js_files.add(urljoin(final_url, s["src"]))
                for a in soup.find_all("a", href=True):
                    nxt = urljoin(final_url, a["href"].split("#")[0])
                    p = urlparse(nxt)
                    if p.scheme in ("http", "https") and origin(nxt) == self.base_origin and nxt not in seen:
                        queue.append(nxt)
            time.sleep(self.delay)
        return self

    def _headers(self, url, r):
        h = {k.lower(): v for k, v in r.headers.items()}
        is_https = urlparse(url).scheme == "https"

        for key, (title, sev, fix) in SECURITY_HEADERS.items():
            # HSTS is meaningful only over HTTPS.
            if key == "strict-transport-security" and not is_https:
                continue

            if key not in h:
                self.add(
                    title,
                    sev,
                    "medium",
                    "http-security-header",
                    url,
                    f"The response did not include {key}.",
                    f"HTTP {r.status_code}; header absent.",
                    fix
                )

        if "server" in h and re.search(r"\b[A-Za-z][A-Za-z0-9._-]*/\d+(?:\.\d+)+", h["server"]):
            self.add(
                "Server header exposes version",
                "low",
                "low",
                "information-disclosure",
                url,
                "The Server response header appears to disclose a software version.",
                f"Server: {h['server'][:160]}",
                "Suppress detailed server version banners."
            )

    def _cookies(self, url, r):
        from http.cookies import SimpleCookie

        raw_headers = getattr(getattr(r, "raw", None), "headers", None)
        getlist = getattr(raw_headers, "getlist", None)

        if callable(getlist):
            cookie_headers = getlist("Set-Cookie") or []
        else:
            cookie_headers = []

        if not cookie_headers:
            value = r.headers.get("Set-Cookie", "")
            cookie_headers = [value] if value else []

        is_https = urlparse(url).scheme.lower() == "https"

        for raw in cookie_headers:
            parsed = SimpleCookie()

            try:
                parsed.load(raw)
            except (TypeError, ValueError):
                continue

            for name, cookie in parsed.items():
                missing = []

                has_secure = bool(cookie["secure"])
                has_httponly = bool(cookie["httponly"])
                same_site = cookie["samesite"].strip().lower()

                if is_https and not has_secure:
                    missing.append("Secure")
                elif same_site == "none" and not has_secure:
                    missing.append("Secure (required with SameSite=None)")

                if not has_httponly:
                    missing.append("HttpOnly")

                if not same_site:
                    missing.append("SameSite")

                if missing:
                    self.add(
                        "Cookie missing security attributes",
                        "low",
                        "medium",
                        "cookie-security",
                        url,
                        f"Cookie {name!r} may be missing recommended attributes.",
                        "Missing: " + ", ".join(missing),
                        "Set Secure where required, HttpOnly where appropriate, "
                        "and an appropriate SameSite attribute.",
                    )

    def _cors(self, url, r):
        acao = r.headers.get("Access-Control-Allow-Origin", "").strip()
        creds = r.headers.get(
            "Access-Control-Allow-Credentials", ""
        ).strip().lower()

        if acao == "*" and creds == "true":
            self.add(
                "Potentially inconsistent CORS configuration",
                "low",
                "low",
                "cors",
                url,
                "Wildcard origin and credential support were declared together. "
                "Browsers reject this combination for credentialed CORS requests; "
                "review the configuration, but this observation alone does not "
                "establish an exploitable vulnerability.",
                "Access-Control-Allow-Origin: *; "
                "Access-Control-Allow-Credentials: true",
                "Use an explicit allowlist of trusted origins when credentials "
                "are required.",
            )

    def _probe_cors_origin(self, url):
        probe_origin = "https://webguard-cors-probe.invalid"
        response = None

        try:
            response = requests.get(
                url,
                headers={
                    "Origin": probe_origin,
                    "User-Agent": "WebGuard-Advanced/4.0.1 (authorized security assessment)",
                },
                timeout=self.timeout,
                allow_redirects=False,
                stream=True,
            )
            self._cors_origin_reflection(url, response, probe_origin)
        except requests.RequestException:
            pass
        finally:
            if response is not None:
                response.close()

    def _cors_origin_reflection(self, url, r, probe_origin):
        if r.status_code != 200:
            return

        acao = r.headers.get("Access-Control-Allow-Origin", "").strip()
        credentials = r.headers.get(
            "Access-Control-Allow-Credentials", ""
        ).strip().lower()

        if acao != probe_origin or credentials != "true":
            return

        self.add(
            "Potential CORS origin reflection with credentials",
            "medium",
            "low",
            "cors",
            url,
            "The server reflected an untrusted Origin and declared credential "
            "support. This may permit cross-origin access to authenticated "
            "responses, but exploitability and sensitive data exposure have "
            "not been verified.",
            "Access-Control-Allow-Origin: reflected probe origin; "
            "Access-Control-Allow-Credentials: true",
            "Use a strict allowlist of trusted origins and avoid reflecting "
            "arbitrary Origin values.",
        )

    def _sensitive_files(self, url, r):
        paths = ["/.env", "/.git/HEAD", "/.DS_Store", "/backup.zip", "/config.php.bak"]
        for path in paths:
            candidate = urljoin(self.base_origin, path)
            try:
                x = self.session.get(candidate, timeout=self.timeout, allow_redirects=False, stream=True)
                content_type = x.headers.get("Content-Type", "").split(";", 1)[0].strip().lower()
                content_length = x.headers.get("Content-Length", "").strip()

                try:
                    has_content_length = int(content_length) > 0
                except (TypeError, ValueError):
                    has_content_length = False

                is_html = content_type in {
                    "text/html",
                    "application/xhtml+xml",
                }

                if (
                    x.status_code == 200
                    and has_content_length
                    and not is_html
                ):
                    self.add(
                        "Potentially exposed sensitive resource",
                        "medium", "low", "exposure", candidate,
                        "A common sensitive-resource path returned HTTP 200 "
                        "with a non-HTML content type and a positive content length. "
                        "The response body was not downloaded or stored.",
                        f"HTTP {x.status_code}; Content-Type: "
                        f"{content_type or 'unknown'}; "
                        f"Content-Length: {content_length}",
                        "Remove public access to the resource and verify "
                        "server-side access controls.",
                    )
            except requests.RequestException:
                pass

    def _secrets(self, url, body):
        for label, pattern in SECRET_PATTERNS:
            if pattern.search(body):
                self.add("Potential secret material detected", "high", "low", "secret-exposure", url,
                         f"Content matched a pattern associated with {label}. The matched value is intentionally not retained.",
                         f"Pattern type: {label}; matched value redacted and discarded.",
                         "Revoke and rotate the exposed credential, remove it from public assets and review access logs.")

    def _sql_error_indicators(self, url, body):
        databases = detect_sql_error_signatures(body)
        if not databases:
            return

        self.add(
            "Database error details disclosed",
            "medium",
            "medium",
            "sqli-error-disclosure",
            url,
            "The response contains database-specific error signatures. "
            "This may indicate verbose error disclosure; it does not prove "
            "SQL injection.",
            "Database fingerprints: " + ", ".join(databases),
            "Disable detailed database errors in production and return "
            "generic client-facing error messages."
        )

    def tls_check(self):
        p = urlparse(self.target)
        if p.scheme != "https":
            return
        host, port = p.hostname, p.port or 443
        try:
            ctx = ssl.create_default_context()
            with socket.create_connection((host, port), timeout=self.timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as ss:
                    cert = ss.getpeercert()
                    self.add("TLS certificate observed", "info", "high", "tls", self.target,
                             "TLS handshake succeeded and a certificate was presented.",
                             f"TLS version: {ss.version()}; subject: {cert.get('subject', [])}",
                             "Keep certificate validity and renewal under monitoring.")
        except Exception as e:
            self.add("TLS connection validation failed", "high", "medium", "tls", self.target,
                     "The scanner could not complete a normally validated TLS handshake.",
                     type(e).__name__, "Review certificate chain, hostname, expiry and TLS configuration.")

    def _build_nuclei_command(self, recon_data=None):
        config = self.config
        tags = list(config.nuclei_tags)

        if isinstance(recon_data, dict):
            for item in recon_data.get("technology_details", []):
                if not isinstance(item, dict):
                    continue
                tag = NUCLEI_TECH_TAGS.get(item.get("name"))
                if tag and tag not in tags:
                    tags.append(tag)

        return [
            "nuclei",
            "-u", self.target,
            "-tags", ",".join(tags),
            "-severity", ",".join(config.nuclei_severities),
            "-rl", str(config.nuclei_rate_limit),
            "-c", str(config.nuclei_concurrency),
            "-timeout", str(config.nuclei_timeout),
            "-retries", str(config.nuclei_retries),
            "-no-interactsh",
            "-disable-clustering",
            "-silent",
            "-omit-raw",
            "-jsonl",
        ]

    def _build_angular_nuclei_command(self, recon_data=None):
        """Build a bounded Angular bundle detection command when Recon found Angular."""
        if not isinstance(recon_data, dict):
            return None

        technologies = recon_data.get("technologies", [])
        details = recon_data.get("technology_details", [])
        angular_found = (
            any(str(name).strip().lower() == "angular" for name in technologies)
            or any(
                isinstance(item, dict)
                and str(item.get("name", "")).strip().lower() == "angular"
                for item in details
            )
        )
        if not angular_found:
            return None

        from pathlib import Path
        from urllib.parse import urlparse

        target = urlparse(self.target)
        candidates = recon_data.get("javascript_files", [])
        if not isinstance(candidates, (list, tuple)):
            return None

        paths = []
        for item in candidates:
            if isinstance(item, dict):
                item = item.get("url") or item.get("src") or item.get("path")
            if not isinstance(item, str) or not item.strip():
                continue

            parsed = urlparse(item.strip())
            if parsed.netloc and parsed.netloc.lower() != target.netloc.lower():
                continue
            path = parsed.path if parsed.scheme or parsed.netloc else parsed.path
            path = path.lstrip("/")
            if path and path not in paths:
                paths.append(path)

        if not paths:
            return None

        # Prefer the main application bundle; otherwise use the first discovered JS file.
        paths.sort(key=lambda value: (
            0 if "main" in Path(value).name.lower() else 1,
            value,
        ))
        template = (
            Path(__file__).parent
            / "templates"
            / "nuclei"
            / "angular-production-bundle-detect.yaml"
        )
        if not template.is_file():
            return None

        config = self.config
        return [
            "nuclei",
            "-u", self.target,
            "-t", str(template),
            "-var", f"jsPath={paths[0]}",
            "-rl", str(config.nuclei_rate_limit),
            "-c", str(config.nuclei_concurrency),
            "-timeout", str(config.nuclei_timeout),
            "-retries", str(config.nuclei_retries),
            "-no-interactsh",
            "-silent",
            "-omit-raw",
            "-jsonl",
        ]

    def run_external(self, active=False, recon_data=None):
        tool_names = [
            "SQLMap", "Dalfox", "Nuclei",
            "Nuclei Angular Detection", "testssl.sh", "Nmap",
        ]

        if not active:
            for name in tool_names:
                self._set_tool_status(name, "Skipped", "Active scanning disabled")
            return

        from urllib.parse import parse_qsl

        has_get_parameters = any(
            item.get("method") == "GET"
            and item.get("url")
            and item.get("name")
            and origin(item["url"]) == self.base_origin
            and item["name"] in {
                key for key, _ in parse_qsl(
                    urlparse(item["url"]).query,
                    keep_blank_values=True,
                )
            }
            for item in self.inputs
        )

        self._run_tool_stage(
            "SQLMap", self._run_sqlmap,
            available=bool(shutil.which("sqlmap")),
            applicable=has_get_parameters,
        )
        self._run_tool_stage(
            "Dalfox", self._run_dalfox,
            available=bool(shutil.which("dalfox")),
            applicable=has_get_parameters,
        )

        host = host_of(self.target)
        nuclei_available = bool(shutil.which("nuclei"))

        if nuclei_available and getattr(self.config, "nuclei_general_enabled", False):
            cmd = self._build_nuclei_command(recon_data=recon_data)
            self._run_tool_stage(
                "Nuclei",
                lambda: self._run_jsonl(
                    cmd, "Nuclei",
                    timeout=self.config.nuclei_process_timeout,
                ),
                applicable=bool(cmd),
            )
        else:
            detail = "General Nuclei disabled" if nuclei_available else "Tool not installed"
            self._set_tool_status("Nuclei", "Skipped", detail)

        angular_cmd = (
            self._build_angular_nuclei_command(recon_data)
            if nuclei_available else None
        )
        self._run_tool_stage(
            "Nuclei Angular Detection",
            lambda: self._run_jsonl(
                angular_cmd,
                "Nuclei Angular Detection",
                timeout=self.config.nuclei_process_timeout,
            ),
            available=nuclei_available,
            applicable=bool(angular_cmd),
        )

        is_https = urlparse(self.target).scheme == "https"
        self._run_tool_stage(
            "testssl.sh",
            lambda: self._run_text(
                ["testssl.sh", "--quiet", "--warnings", "off", host],
                "testssl.sh",
            ),
            available=bool(shutil.which("testssl.sh")),
            applicable=is_https,
        )

        self._run_tool_stage(
            "Nmap",
            lambda: self._run_nmap(host),
            available=bool(shutil.which("nmap")),
        )

    def _run_dalfox(self):
        """Run bounded Dalfox checks against discovered same-origin GET parameters."""
        import tempfile
        from urllib.parse import parse_qsl

        if not shutil.which("dalfox"):
            return

        candidates = []
        seen = set()

        for item in self.inputs:
            url = item.get("url", "")
            name = item.get("name", "")

            if item.get("method") != "GET" or not url or not name:
                continue
            if origin(url) != self.base_origin:
                continue
            if urlparse(url).scheme not in {"http", "https"}:
                continue

            query_names = {
                key for key, _ in parse_qsl(
                    urlparse(url).query, keep_blank_values=True
                )
            }
            if name not in query_names:
                continue

            key = (url, name)
            if key not in seen:
                seen.add(key)
                candidates.append((url, name))

        for url, name in candidates[:3]:
            try:
                with tempfile.TemporaryDirectory(
                    prefix="webguard-dalfox-"
                ) as output_dir:
                    output_file = str(
                        __import__("pathlib").Path(output_dir) / "result.json"
                    )
                    command = [
                        "dalfox", "url", url,
                        "--param", name,
                        "--format", "json",
                        "--output", output_file,
                        "--silence",
                        "--timeout", "5",
                        "--worker", "1",
                        "--delay", "100",
                    ]
                    result = subprocess.run(
                        command,
                        capture_output=True,
                        text=True,
                        timeout=90,
                    )

                    output = (result.stdout or "").strip()
                    result_path = __import__("pathlib").Path(output_file)
                    if result_path.is_file():
                        output += "\\n" + result_path.read_text(
                            errors="replace"
                        )

                records = []
                for line in output.splitlines():
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        parsed = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    if isinstance(parsed, list):
                        records.extend(x for x in parsed if isinstance(x, dict))
                    elif isinstance(parsed, dict):
                        records.append(parsed)

                for record in records:
                    parameter = str(
                        record.get("param") or record.get("parameter") or ""
                    )
                    result_type = str(record.get("type") or "").lower()

                    if parameter != name:
                        continue
                    if result_type not in {
                        "v", "poc", "vulnerability", "vulnerable"
                    }:
                        continue

                    details = []
                    for key in ("type", "message", "evidence", "payload", "poc"):
                        value = record.get(key)
                        if value:
                            details.append(f"{key}: {str(value)[:250]}")

                    self.add(
                        "Potential Cross-Site Scripting (XSS)",
                        "high",
                        "medium",
                        "xss",
                        url,
                        "Dalfox reported a possible XSS injection point. "
                        "The result requires manual verification.",
                        f"Parameter: {name}; Method: GET; "
                        + " | ".join(details),
                        "Apply context-aware output encoding and validate "
                        "the affected input and output handling.",
                        "Dalfox",
                    )
                    self.findings[-1].parameter = name
                    self.findings[-1].method = "GET"

                if result.returncode not in (0, 1):
                    self.add(
                        "Dalfox execution warning", "info", "low", "tool-error",
                        url,
                        "Dalfox returned a non-standard exit status.",
                        f"Exit code: {result.returncode}",
                        "Review Dalfox installation and execution logs.",
                        "Dalfox",
                    )

            except subprocess.TimeoutExpired:
                self.add(
                    "Dalfox execution timed out", "info", "low", "tool-error",
                    url,
                    "The bounded Dalfox check exceeded its 90-second limit.",
                    f"Parameter: {name}",
                    "Review target responsiveness and scan limits.",
                    "Dalfox",
                )
                break
            except OSError as exc:
                self.add(
                    "Dalfox execution failed", "info", "low", "tool-error",
                    url,
                    "Dalfox could not be started.",
                    type(exc).__name__,
                    "Check Dalfox installation and permissions.",
                    "Dalfox",
                )
                break

    def _run_sqlmap(self):
        """Run bounded SQLMap checks against discovered same-origin GET parameters."""
        import tempfile
        from urllib.parse import parse_qsl

        if not shutil.which("sqlmap"):
            return

        candidates = []
        seen = set()

        for item in self.inputs:
            url = item.get("url", "")
            name = item.get("name", "")

            if item.get("method") != "GET" or not url or not name:
                continue
            if origin(url) != self.base_origin:
                continue
            if urlparse(url).scheme not in {"http", "https"}:
                continue

            query_names = {
                key for key, _ in parse_qsl(
                    urlparse(url).query, keep_blank_values=True
                )
            }
            if name not in query_names:
                continue

            key = (url, name)
            if key not in seen:
                seen.add(key)
                candidates.append((url, name))

        for url, name in candidates[:3]:
            try:
                with tempfile.TemporaryDirectory(
                    prefix="webguard-sqlmap-"
                ) as output_dir:
                    command = [
                        "sqlmap", "-u", url, "-p", name,
                        "--batch", "--level=1", "--risk=1",
                        "--technique=BEU", "--timeout=5",
                        "--retries=0", "--threads=1",
                        "--disable-coloring",
                        "--output-dir", output_dir,
                    ]
                    result = subprocess.run(
                        command, capture_output=True, text=True,
                        timeout=90,
                    )

                output = (result.stdout or "") + "\n" + (result.stderr or "")
                blocks = re.split(
                    r"(?=^\s*Parameter:\s*)",
                    output,
                    flags=re.MULTILINE,
                )

                for block in blocks:
                    parameter_match = re.search(
                        r"^\s*Parameter:\s*(.*?)\s*\(GET\)",
                        block, flags=re.MULTILINE,
                    )
                    type_match = re.search(
                        r"^\s*Type:\s*(.+)$",
                        block, flags=re.MULTILINE,
                    )
                    title_match = re.search(
                        r"^\s*Title:\s*(.+)$",
                        block, flags=re.MULTILINE,
                    )

                    if not (parameter_match and type_match and title_match):
                        continue
                    if parameter_match.group(1).strip() != name:
                        continue

                    self.add(
                        "Potential SQL Injection", "high", "high", "sqli",
                        url,
                        "SQLMap identified a possible SQL injection point. "
                        "The result requires independent verification.",
                        (
                            f"Parameter: {name}; Method: GET; "
                            f"Type: {type_match.group(1).strip()[:120]}; "
                            f"Title: {title_match.group(1).strip()[:240]}"
                        ),
                        "Use parameterized queries and review the database "
                        "access path for this parameter.",
                        "SQLMap",
                    )
                    self.findings[-1].parameter = name
                    self.findings[-1].method = "GET"
                    break

                if result.returncode not in (0, 1):
                    self.add(
                        "SQLMap execution warning", "info", "low", "tool-error",
                        url,
                        "SQLMap returned a non-standard exit status.",
                        f"Exit code: {result.returncode}",
                        "Review SQLMap installation and execution logs.",
                        "SQLMap",
                    )

            except subprocess.TimeoutExpired:
                self.add(
                    "SQLMap execution timed out", "info", "low", "tool-error",
                    url,
                    "The bounded SQLMap check exceeded its 90-second limit.",
                    f"Parameter: {name}",
                    "Review target responsiveness and scan limits.",
                    "SQLMap",
                )
                break
            except OSError as exc:
                self.add(
                    "SQLMap execution failed", "info", "low", "tool-error",
                    url,
                    "SQLMap could not be started.",
                    type(exc).__name__,
                    "Check SQLMap installation and permissions.",
                    "SQLMap",
                )
                break

    def _run_jsonl(self, cmd, source, timeout=600):
        try:
            def as_text(value):
                if isinstance(value, bytes):
                    return value.decode("utf-8", errors="replace")
                return value or ""

            timed_out = False
            try:
                p = subprocess.run(
                    cmd, capture_output=True, text=True, timeout=timeout
                )
                stdout = as_text(p.stdout)
                stderr = as_text(p.stderr)
                returncode = p.returncode
            except subprocess.TimeoutExpired as exc:
                timed_out = True
                stdout = as_text(exc.stdout)
                stderr = as_text(exc.stderr)
                returncode = None

            for line in stdout.splitlines():
                try:
                    d = json.loads(line)
                    info = d.get("info", {})

                    template_id = d.get("template-id", "")
                    matcher_name = d.get("matcher-name", "")
                    matched_at = d.get("matched-at", self.target)

                    if template_id in {
                        "fingerprinthub-web-fingerprints",
                        "tech-detect",
                        "angular-production-bundle-detect",
                    }:
                        category = "technology-detection"
                    elif template_id == "http-missing-security-headers":
                        category = "security-headers"
                    else:
                        category = "scanner-alert"

                    extracted = d.get("extracted-results") or []
                    classification = info.get("classification") or {}

                    cve_value = classification.get("cve-id") or ""
                    if isinstance(cve_value, list):
                        cve_value = ", ".join(map(str, cve_value[:10]))

                    cwe_value = classification.get("cwe-id") or ""
                    if isinstance(cwe_value, list):
                        cwe_value = ", ".join(map(str, cwe_value[:10]))

                    cvss_value = classification.get("cvss-score")
                    try:
                        cvss_value = float(cvss_value) if cvss_value is not None else None
                    except (TypeError, ValueError):
                        cvss_value = None

                    references = info.get("reference") or []
                    if isinstance(references, str):
                        references = [references]
                    references = [
                        str(ref)[:500] for ref in references[:10]
                        if isinstance(ref, (str, int, float))
                    ]

                    evidence_parts = [
                        f"Template: {template_id or 'unknown'}",
                        f"Matcher: {matcher_name or 'default'}",
                    ]

                    if extracted:
                        evidence_parts.append(
                            "Extracted: " + ", ".join(map(str, extracted[:10]))
                        )

                    self.add(
                        info.get("name", "External scanner finding"),
                        info.get("severity", "info"),
                        "medium",
                        category,
                        matched_at,
                        info.get("description", "Template matched."),
                        " | ".join(evidence_parts),
                        "Review the scanner result manually before remediation.",
                        source,
                        template_id=template_id,
                        matcher_name=matcher_name,
                        cve=str(cve_value),
                        cwe=str(cwe_value),
                        cvss_score=cvss_value,
                        references=references,
                    )

                except (json.JSONDecodeError, TypeError, AttributeError):
                    continue

            if timed_out:
                self.add(
                    f"{source} execution timed out", "info", "low", "tool-error",
                    self.target,
                    "The external scanner exceeded its process time limit. "
                    "Any partial results were retained.",
                    stderr[-500:] or f"Process timeout after {timeout} seconds.",
                    "Review partial results and adjust the scanner timeout if needed.",
                    source,
                )
            elif returncode not in (0, 1):
                self.add(
                    f"{source} execution warning", "info", "low", "tool-error",
                    self.target,
                    "The external scanner returned a non-standard exit status.",
                    stderr[-500:],
                    "Check the tool installation and run logs.", source
                )

        except Exception as e:
            self.add(
                f"{source} execution failed", "info", "low", "tool-error",
                self.target,
                "The external scanner could not be completed.",
                type(e).__name__,
                "Check the tool installation and timeout settings.", source
            )

    def _run_text(self, cmd, source):
        try:
            p = subprocess.run(cmd, capture_output=True, text=True, timeout=600)
            text = (p.stdout + "\n" + p.stderr)[:12000]
            # Preserve tool output as a review note, not as a claim of confirmed vulnerability.
            if text.strip():
                self.add(f"{source} assessment output", "info", "medium", "external-assessment",
                         self.target, f"{source} completed; review its detailed output.",
                         text[-1100:], "Review individual findings and validate configuration.", source)
        except Exception as e:
            self.add(f"{source} execution failed", "info", "low", "tool-error", self.target,
                     "External assessment could not be completed.", type(e).__name__,
                     "Check installation and permissions.", source)

    def _run_nmap(self, host):
        try:
            p = subprocess.run(["nmap", "-Pn", "-sT", "-sV", "--top-ports", "100",
                                "--version-light", "--host-timeout", "90s", host],
                               capture_output=True, text=True, timeout=120)
            for line in p.stdout.splitlines():
                m = re.match(r"(\d+)/tcp\s+(open|filtered)\s+(.+)", line.strip())
                if m:
                    self.add("Network service discovered", "info", "high", "network-service",
                             self.target, "Nmap identified an exposed TCP service.",
                             f"{m.group(1)}/tcp {m.group(2)} {m.group(3)}",
                             "Confirm the service is required and restrict network access where possible.", "Nmap")
        except Exception as e:
            self.add("Nmap execution failed", "info", "low", "tool-error", self.target,
                     "Nmap could not complete its bounded service scan.", type(e).__name__,
                     "Check Nmap installation and target authorization.", "Nmap")

    def deduplicated(self):
        import copy

        header_titles = {
            "hsts header missing": "strict-transport-security",
            "content security policy missing": "content-security-policy",
            "x-content-type-options missing": "x-content-type-options",
            "referrer-policy missing": "referrer-policy",
            "permissions-policy missing": "permissions-policy",
        }

        out = {}
        for original in self.findings:
            f = copy.copy(original)
            f.sources = list(original.sources or [original.source])
            f.matches = [dict(m) for m in (original.matches or [])]

            header = None

            if f.category == "http-security-header":
                header = header_titles.get(f.title.lower().strip())
            elif f.category in {"security-headers", "web-security"}:
                header = f.matcher_name.lower().strip()

            if header:
                key = (
                    "security-header",
                    f.url.lower().rstrip("/"),
                    header,
                )
            elif f.category == "reflected-xss":
                key = (
                    "reflected-xss",
                    f.url.lower().rstrip("/"),
                    f.parameter.lower(),
                    f.evidence,
                )
            else:
                key = f.key()

            if key not in out:
                out[key] = f
                continue

            existing = out[key]

            for source in f.sources:
                if source not in existing.sources:
                    existing.sources.append(source)

            for match in f.matches:
                if match not in existing.matches:
                    existing.matches.append(match)

            if f.evidence and f.evidence not in existing.evidence:
                existing.evidence += (
                    f"\\n[{f.source}] {f.evidence}"
                )

            if SEVERITY_ORDER.get(f.severity, 0) > SEVERITY_ORDER.get(existing.severity, 0):
                existing.severity = f.severity

            if len(existing.sources) > 1:
                existing.category = "security-header"

        return sorted(
            out.values(),
            key=lambda x: (
                -SEVERITY_ORDER.get(x.severity, 0),
                x.title
            )
        )
