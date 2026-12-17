#!/usr/bin/env python3
"""
Azure Web Application Enumerator
Crawls web applications and extracts sensitive information:
- Emails, usernames, passwords in HTML/JS
- Azure resource links (*.azurewebsites.net, *.blob.core.windows.net, etc.)
- Admin panel discovery
- JavaScript analysis for secrets and endpoints
"""

import argparse
import json
import re
import sys
import time
from collections import defaultdict
from html.parser import HTMLParser
from urllib.parse import urljoin, urlparse

import requests


# --- Pattern Definitions ---

EMAIL_PATTERN = re.compile(
    r"[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}"
)

AZURE_RESOURCE_PATTERNS = re.compile(
    r"[a-zA-Z0-9\-]+\.(?:"
    r"azurewebsites\.net|"
    r"blob\.core\.windows\.net|"
    r"database\.windows\.net|"
    r"vault\.azure\.net|"
    r"azurecr\.io|"
    r"servicebus\.windows\.net|"
    r"table\.core\.windows\.net|"
    r"queue\.core\.windows\.net|"
    r"file\.core\.windows\.net|"
    r"azurefd\.net|"
    r"trafficmanager\.net|"
    r"cloudapp\.azure\.com|"
    r"azure-api\.net|"
    r"azurecontainer\.io|"
    r"cognitiveservices\.azure\.com|"
    r"search\.windows\.net|"
    r"redis\.cache\.windows\.net|"
    r"documents\.azure\.com"
    r")",
    re.IGNORECASE,
)

CREDENTIAL_PATTERNS = [
    re.compile(r"""(?:password|passwd|pwd)\s*[:=]\s*['"]([^'"]+)['"]""", re.IGNORECASE),
    re.compile(r"""(?:api[_\-]?key|apikey)\s*[:=]\s*['"]([^'"]+)['"]""", re.IGNORECASE),
    re.compile(r"""(?:secret|token)\s*[:=]\s*['"]([^'"]+)['"]""", re.IGNORECASE),
    re.compile(r"""(?:access[_\-]?key)\s*[:=]\s*['"]([^'"]+)['"]""", re.IGNORECASE),
    re.compile(r"""(?:connection[_\-]?string)\s*[:=]\s*['"]([^'"]+)['"]""", re.IGNORECASE),
    re.compile(r"""(?:DefaultEndpointsProtocol|AccountKey|SharedAccessSignature)\s*=\s*([^;'"&\s]+)""", re.IGNORECASE),
]

JWT_PATTERN = re.compile(r"eyJ[a-zA-Z0-9_-]+\.eyJ[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+")

API_ENDPOINT_PATTERN = re.compile(
    r"""['"](/api/[a-zA-Z0-9/_\-]+)['"]"""
)

ADMIN_PATHS = [
    "/admin", "/admin/", "/administrator", "/admin/login",
    "/wp-admin", "/wp-login.php", "/login", "/signin",
    "/dashboard", "/cpanel", "/manage", "/management",
    "/portal", "/console", "/admin/dashboard",
    "/administrator/login", "/admin/index",
    "/_admin", "/siteadmin", "/webadmin",
    "/admin.php", "/admin.html", "/admin.asp",
    "/phpmyadmin", "/adminer", "/elmah.axd",
    "/trace.axd", "/swagger", "/swagger-ui",
    "/api-docs", "/graphql", "/graphiql",
    "/.env", "/.git/config", "/web.config",
    "/robots.txt", "/sitemap.xml",
]


class PatternMatcher:
    """Extract sensitive patterns from text content."""

    @staticmethod
    def find_emails(text):
        return list(set(EMAIL_PATTERN.findall(text)))

    @staticmethod
    def find_azure_resources(text):
        return list(set(AZURE_RESOURCE_PATTERNS.findall(text)))

    @staticmethod
    def find_credentials(text):
        findings = []
        for pattern in CREDENTIAL_PATTERNS:
            for match in pattern.finditer(text):
                findings.append({
                    "match": match.group(0),
                    "value": match.group(1) if match.lastindex else match.group(0),
                })
        jwts = JWT_PATTERN.findall(text)
        for jwt in jwts:
            findings.append({"match": f"JWT: {jwt[:50]}...", "value": jwt})
        return findings

    @staticmethod
    def find_api_endpoints(text):
        return list(set(API_ENDPOINT_PATTERN.findall(text)))


class _HTMLExtractor(HTMLParser):
    """Stdlib HTML parser that collects tags, attributes, comments, and script content."""

    def __init__(self):
        super().__init__()
        self.links = []
        self.forms = []
        self.inputs = []
        self.hidden_fields = []
        self.meta_tags = []
        self.comments = []
        self.script_srcs = []
        self.inline_scripts = []
        self.title = ""
        self._in_form = False
        self._current_form = None
        self._in_script = False
        self._script_has_src = False
        self._script_buf = []
        self._in_title = False
        self._title_buf = []

    def handle_starttag(self, tag, attrs):
        attr = dict(attrs)
        tag_lower = tag.lower()

        if tag_lower == "a" and "href" in attr:
            self.links.append(attr["href"])

        elif tag_lower == "form":
            self._in_form = True
            self._current_form = {
                "action": attr.get("action", ""),
                "method": attr.get("method", "GET"),
                "inputs": [],
            }

        elif tag_lower in ("input", "textarea", "select"):
            inp = {
                "name": attr.get("name", ""),
                "type": attr.get("type", "text"),
                "value": attr.get("value", ""),
                "id": attr.get("id", ""),
            }
            if self._in_form and self._current_form is not None:
                self._current_form["inputs"].append(inp)
            self.inputs.append(inp)
            if attr.get("type", "").lower() == "hidden" and attr.get("value"):
                self.hidden_fields.append({
                    "name": attr.get("name", ""),
                    "value": attr.get("value", ""),
                })

        elif tag_lower == "meta":
            name = attr.get("name", attr.get("property", ""))
            content = attr.get("content", "")
            if name and content:
                self.meta_tags.append((name, content))

        elif tag_lower == "script":
            self._in_script = True
            self._script_buf = []
            if "src" in attr:
                self._script_has_src = True
                self.script_srcs.append(attr["src"])
            else:
                self._script_has_src = False

        elif tag_lower == "title":
            self._in_title = True
            self._title_buf = []

    def handle_endtag(self, tag):
        tag_lower = tag.lower()
        if tag_lower == "form" and self._in_form:
            self._in_form = False
            if self._current_form is not None:
                self.forms.append(self._current_form)
                self._current_form = None
        elif tag_lower == "script" and self._in_script:
            self._in_script = False
            if not self._script_has_src and self._script_buf:
                self.inline_scripts.append("".join(self._script_buf))
            self._script_buf = []
        elif tag_lower == "title" and self._in_title:
            self._in_title = False
            self.title = "".join(self._title_buf).strip()

    def handle_data(self, data):
        if self._in_script:
            self._script_buf.append(data)
        if self._in_title:
            self._title_buf.append(data)

    def handle_comment(self, data):
        self.comments.append(data.strip())


class HTMLAnalyzer:
    """Analyze HTML content for sensitive information (stdlib only)."""

    def __init__(self, html, url):
        self.url = url
        self.raw = html
        self._parser = _HTMLExtractor()
        try:
            self._parser.feed(html)
        except Exception:
            pass

    def get_comments(self):
        return self._parser.comments

    def get_forms(self):
        return self._parser.forms

    def get_hidden_fields(self):
        return self._parser.hidden_fields

    def get_meta_info(self):
        meta = {}
        if self._parser.title:
            meta["title"] = self._parser.title
        for name, content in self._parser.meta_tags:
            meta[name] = content
        return meta

    def get_links(self):
        links = set()
        for href in self._parser.links:
            links.add(urljoin(self.url, href))
        return links

    def get_js_sources(self):
        return [urljoin(self.url, src) for src in self._parser.script_srcs]

    def get_inline_scripts(self):
        return self._parser.inline_scripts


class Crawler:
    """BFS crawler that stays within the target domain."""

    def __init__(self, base_url, max_depth=3, max_pages=100, delay=0.5, timeout=10, user_agent=None):
        self.base_url = base_url.rstrip("/")
        parsed = urlparse(self.base_url)
        self.domain = parsed.netloc
        self.scheme = parsed.scheme
        self.max_depth = max_depth
        self.max_pages = max_pages
        self.delay = delay
        self.timeout = timeout
        self.visited = set()
        self.session = requests.Session()
        self.session.headers["User-Agent"] = user_agent or (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
            "AppleWebKit/537.36 (KHTML, like Gecko) "
            "Chrome/120.0.0.0 Safari/537.36"
        )
        self.session.verify = False
        requests.packages.urllib3.disable_warnings()

    def is_same_domain(self, url):
        parsed = urlparse(url)
        return parsed.netloc == self.domain

    def normalize_url(self, url):
        parsed = urlparse(url)
        return f"{parsed.scheme}://{parsed.netloc}{parsed.path}".rstrip("/")

    def fetch(self, url):
        try:
            resp = self.session.get(url, timeout=self.timeout, allow_redirects=True)
            return resp
        except requests.RequestException as e:
            print(f"  [!] Error fetching {url}: {e}")
            return None

    def crawl(self):
        queue = [(self.base_url, 0)]
        results = {}

        while queue and len(self.visited) < self.max_pages:
            url, depth = queue.pop(0)
            normalized = self.normalize_url(url)

            if normalized in self.visited:
                continue
            if depth > self.max_depth:
                continue
            if not self.is_same_domain(url):
                continue

            self.visited.add(normalized)
            print(f"  [{len(self.visited)}/{self.max_pages}] Crawling: {url} (depth={depth})")

            resp = self.fetch(url)
            if resp is None:
                continue

            content_type = resp.headers.get("content-type", "")
            if "text/html" not in content_type and "text/plain" not in content_type:
                continue

            results[url] = {
                "status": resp.status_code,
                "content": resp.text,
                "headers": dict(resp.headers),
            }

            analyzer = HTMLAnalyzer(resp.text, url)
            for link in analyzer.get_links():
                link_normalized = self.normalize_url(link)
                if link_normalized not in self.visited and self.is_same_domain(link):
                    queue.append((link, depth + 1))

            if self.delay > 0:
                time.sleep(self.delay)

        return results


class AdminScanner:
    """Probe common admin panel paths."""

    def __init__(self, base_url, session, timeout=10, delay=0.3):
        self.base_url = base_url.rstrip("/")
        self.session = session
        self.timeout = timeout
        self.delay = delay

    def scan(self, paths=None):
        paths = paths or ADMIN_PATHS
        found = []
        for path in paths:
            url = f"{self.base_url}{path}"
            try:
                resp = self.session.get(
                    url, timeout=self.timeout, allow_redirects=False
                )
                status = resp.status_code
                if status in (200, 301, 302, 303, 307, 308, 401, 403):
                    location = resp.headers.get("Location", "")
                    found.append({
                        "path": path,
                        "url": url,
                        "status": status,
                        "redirect": location,
                        "size": len(resp.content),
                    })
                    marker = "***" if status == 200 else "   "
                    print(f"  {marker} [{status}] {path} (size={len(resp.content)})")
            except requests.RequestException:
                pass
            if self.delay > 0:
                time.sleep(self.delay)
        return found


class JSAnalyzer:
    """Fetch and analyze JavaScript files for secrets."""

    def __init__(self, session, timeout=10):
        self.session = session
        self.timeout = timeout
        self.analyzed = set()

    def analyze_url(self, js_url):
        if js_url in self.analyzed:
            return {}
        self.analyzed.add(js_url)
        try:
            resp = self.session.get(js_url, timeout=self.timeout)
            return self.analyze_content(resp.text, js_url)
        except requests.RequestException:
            return {}

    def analyze_content(self, content, source="inline"):
        matcher = PatternMatcher()
        return {
            "source": source,
            "emails": matcher.find_emails(content),
            "azure_resources": matcher.find_azure_resources(content),
            "credentials": matcher.find_credentials(content),
            "api_endpoints": matcher.find_api_endpoints(content),
        }


class WebEnumerator:
    """Main orchestrator."""

    def __init__(self, target_url, max_depth=3, max_pages=100,
                 delay=0.5, timeout=10, user_agent=None, admin_scan=True):
        self.target_url = target_url
        self.admin_scan = admin_scan
        self.crawler = Crawler(
            target_url, max_depth, max_pages, delay, timeout, user_agent
        )
        self.js_analyzer = JSAnalyzer(self.crawler.session, timeout)
        self.matcher = PatternMatcher()
        self.findings = defaultdict(list)

    def run(self):
        print(f"\n{'='*60}")
        print(f" Azure Web App Enumerator")
        print(f" Target: {self.target_url}")
        print(f"{'='*60}\n")

        # Phase 1: Crawl
        print("[*] Phase 1: Crawling pages...")
        pages = self.crawler.crawl()
        print(f"    Crawled {len(pages)} pages\n")

        # Phase 2: Analyze HTML
        print("[*] Phase 2: Analyzing HTML content...")
        all_js_urls = set()
        for url, page_data in pages.items():
            html = page_data["content"]
            analyzer = HTMLAnalyzer(html, url)

            comments = analyzer.get_comments()
            for comment in comments:
                sensitive = self._scan_text(comment, f"HTML comment on {url}")
                if sensitive or len(comment) > 20:
                    self.findings["html_comments"].append({
                        "url": url, "comment": comment[:500]
                    })

            forms = analyzer.get_forms()
            for form in forms:
                has_password = any(
                    i["type"] == "password" or "pass" in i.get("name", "").lower()
                    for i in form["inputs"]
                )
                if has_password:
                    self.findings["login_forms"].append({"url": url, "form": form})

            hidden = analyzer.get_hidden_fields()
            if hidden:
                self.findings["hidden_fields"].append({"url": url, "fields": hidden})

            self._scan_text(html, url)

            for js_url in analyzer.get_js_sources():
                all_js_urls.add(js_url)

            for inline_script in analyzer.get_inline_scripts():
                result = self.js_analyzer.analyze_content(inline_script, f"inline@{url}")
                self._collect_js_findings(result)

            meta = analyzer.get_meta_info()
            if meta:
                self.findings["page_metadata"].append({"url": url, "meta": meta})

        # Phase 3: Analyze external JS
        print(f"\n[*] Phase 3: Analyzing {len(all_js_urls)} JavaScript files...")
        for js_url in all_js_urls:
            print(f"  Analyzing: {js_url}")
            result = self.js_analyzer.analyze_url(js_url)
            self._collect_js_findings(result)

        # Phase 4: Admin panel scan
        if self.admin_scan:
            print(f"\n[*] Phase 4: Scanning admin paths ({len(ADMIN_PATHS)} paths)...")
            scanner = AdminScanner(
                self.target_url, self.crawler.session, self.crawler.timeout
            )
            admin_results = scanner.scan()
            if admin_results:
                self.findings["admin_panels"] = admin_results

        # Phase 5: Analyze response headers
        print("\n[*] Phase 5: Analyzing response headers...")
        for url, page_data in pages.items():
            interesting_headers = {}
            headers = page_data.get("headers", {})
            for key in ["Server", "X-Powered-By", "X-AspNet-Version",
                        "X-AspNetMvc-Version", "X-Generator", "Via"]:
                if key in headers:
                    interesting_headers[key] = headers[key]
            if interesting_headers:
                self.findings["server_info"].append({
                    "url": url, "headers": interesting_headers
                })

        return self.findings

    def _scan_text(self, text, source):
        found_anything = False

        emails = self.matcher.find_emails(text)
        if emails:
            for email in emails:
                self.findings["emails"].append({"source": source, "email": email})
            found_anything = True

        azure = self.matcher.find_azure_resources(text)
        if azure:
            for resource in azure:
                self.findings["azure_resources"].append({"source": source, "resource": resource})
            found_anything = True

        creds = self.matcher.find_credentials(text)
        if creds:
            for cred in creds:
                self.findings["credentials"].append({"source": source, **cred})
            found_anything = True

        endpoints = self.matcher.find_api_endpoints(text)
        if endpoints:
            for ep in endpoints:
                self.findings["api_endpoints"].append({"source": source, "endpoint": ep})
            found_anything = True

        return found_anything

    def _collect_js_findings(self, result):
        if not result:
            return
        source = result.get("source", "unknown")
        for email in result.get("emails", []):
            self.findings["emails"].append({"source": source, "email": email})
        for resource in result.get("azure_resources", []):
            self.findings["azure_resources"].append({"source": source, "resource": resource})
        for cred in result.get("credentials", []):
            self.findings["credentials"].append({"source": source, **cred})
        for ep in result.get("api_endpoints", []):
            self.findings["api_endpoints"].append({"source": source, "endpoint": ep})


def deduplicate_findings(findings):
    """Remove duplicate entries from findings."""
    deduped = {}
    for category, items in findings.items():
        seen = set()
        unique = []
        for item in items:
            key = json.dumps(item, sort_keys=True)
            if key not in seen:
                seen.add(key)
                unique.append(item)
        deduped[category] = unique
    return deduped


def print_report(findings):
    """Print formatted report to console."""
    print(f"\n{'='*60}")
    print(f" ENUMERATION RESULTS")
    print(f"{'='*60}\n")

    if findings.get("emails"):
        print(f"[+] EMAILS FOUND ({len(findings['emails'])})")
        for item in findings["emails"]:
            print(f"    {item['email']}  (from: {item['source'][:80]})")
        print()

    if findings.get("azure_resources"):
        print(f"[+] AZURE RESOURCES ({len(findings['azure_resources'])})")
        for item in findings["azure_resources"]:
            print(f"    {item['resource']}  (from: {item['source'][:80]})")
        print()

    if findings.get("credentials"):
        print(f"[!!] POTENTIAL CREDENTIALS ({len(findings['credentials'])})")
        for item in findings["credentials"]:
            print(f"    {item['match'][:100]}  (from: {item['source'][:80]})")
        print()

    if findings.get("api_endpoints"):
        print(f"[+] API ENDPOINTS ({len(findings['api_endpoints'])})")
        for item in findings["api_endpoints"]:
            print(f"    {item['endpoint']}  (from: {item['source'][:80]})")
        print()

    if findings.get("admin_panels"):
        print(f"[+] ADMIN/SENSITIVE PATHS ({len(findings['admin_panels'])})")
        for item in findings["admin_panels"]:
            status = item["status"]
            marker = "!!!" if status == 200 else "   "
            print(f"    {marker} [{status}] {item['path']}  (size={item['size']})")
        print()

    if findings.get("login_forms"):
        print(f"[+] LOGIN FORMS ({len(findings['login_forms'])})")
        for item in findings["login_forms"]:
            print(f"    {item['url']}")
            for inp in item["form"]["inputs"]:
                print(f"      - {inp['name']} (type={inp['type']})")
        print()

    if findings.get("html_comments"):
        print(f"[+] HTML COMMENTS ({len(findings['html_comments'])})")
        for item in findings["html_comments"]:
            print(f"    [{item['url']}]")
            print(f"    {item['comment'][:200]}")
        print()

    if findings.get("hidden_fields"):
        print(f"[+] HIDDEN FORM FIELDS ({len(findings['hidden_fields'])})")
        for item in findings["hidden_fields"]:
            print(f"    [{item['url']}]")
            for field in item["fields"]:
                print(f"      {field['name']} = {field['value'][:100]}")
        print()

    if findings.get("server_info"):
        print(f"[+] SERVER INFO")
        seen = set()
        for item in findings["server_info"]:
            for k, v in item["headers"].items():
                pair = f"{k}: {v}"
                if pair not in seen:
                    seen.add(pair)
                    print(f"    {pair}")
        print()

    if findings.get("page_metadata"):
        print(f"[+] PAGE TITLES")
        for item in findings["page_metadata"]:
            title = item["meta"].get("title", "")
            if title:
                print(f"    {item['url']}: {title}")
        print()

    total = sum(len(v) for v in findings.values())
    print(f"{'='*60}")
    print(f" Total findings: {total}")
    print(f"{'='*60}")


def main():
    parser = argparse.ArgumentParser(
        description="Azure Web Application Enumerator - Crawl and extract sensitive info"
    )
    parser.add_argument("url", help="Target URL (e.g., https://target.azurewebsites.net)")
    parser.add_argument("--depth", type=int, default=3, help="Max crawl depth (default: 3)")
    parser.add_argument("--max-pages", type=int, default=100, help="Max pages to crawl (default: 100)")
    parser.add_argument("--delay", type=float, default=0.5, help="Delay between requests in seconds (default: 0.5)")
    parser.add_argument("--timeout", type=int, default=10, help="Request timeout in seconds (default: 10)")
    parser.add_argument("--no-admin", action="store_true", help="Skip admin panel scanning")
    parser.add_argument("--output", "-o", help="Save results to JSON file")
    parser.add_argument("--user-agent", help="Custom User-Agent string")

    args = parser.parse_args()

    if not args.url.startswith(("http://", "https://")):
        args.url = f"https://{args.url}"

    enumerator = WebEnumerator(
        target_url=args.url,
        max_depth=args.depth,
        max_pages=args.max_pages,
        delay=args.delay,
        timeout=args.timeout,
        user_agent=args.user_agent,
        admin_scan=not args.no_admin,
    )

    findings = enumerator.run()
    findings = deduplicate_findings(findings)
    print_report(findings)

    if args.output:
        with open(args.output, "w") as f:
            json.dump(findings, f, indent=2)
        print(f"\n[*] Results saved to {args.output}")


if __name__ == "__main__":
    main()
