import requests
import sys
import re
from urllib.parse import urljoin, urlparse, urlencode, parse_qs, urlunparse
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# web vulnerability scanner - built for learning and basic assessments
# tests for: XSS reflection, open redirect, SQLi errors, directory traversal
# use only on targets you have permission to test

session = requests.Session()
session.headers.update({
    "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36"
})

FINDINGS = []

def log_finding(vuln_type, url, param, payload, evidence):
    finding = {
        "type": vuln_type,
        "url": url,
        "param": param,
        "payload": payload,
        "evidence": evidence[:200]
    }
    FINDINGS.append(finding)
    print(f"\n  [VULN] {vuln_type}")
    print(f"         URL   : {url}")
    print(f"         Param : {param}")
    print(f"         Payload: {payload}")
    print(f"         Evidence: {evidence[:100]}")


def get_params(url):
    parsed = urlparse(url)
    params = parse_qs(parsed.query)
    # flatten - parse_qs gives lists
    return {k: v[0] for k, v in params.items()}


def inject_param(url, param, value):
    parsed = urlparse(url)
    params = parse_qs(parsed.query)
    params[param] = [value]
    flat = {k: v[0] for k, v in params.items()}
    new_query = urlencode(flat)
    new_url = urlunparse((
        parsed.scheme, parsed.netloc, parsed.path,
        parsed.params, new_query, parsed.fragment
    ))
    return new_url


def test_xss(url, params):
    # reflected XSS payloads - basic ones
    payloads = [
        "<script>alert(1)</script>",
        '"><script>alert(1)</script>',
        "'><img src=x onerror=alert(1)>",
        "<svg/onload=alert(1)>",
        "javascript:alert(1)",
    ]
    print(f"\n[*] Testing XSS on {url} ({len(params)} params)")
    for param in params:
        for payload in payloads:
            test_url = inject_param(url, param, payload)
            try:
                resp = session.get(test_url, timeout=8, verify=False)
                if payload in resp.text:
                    log_finding("Reflected XSS", test_url, param, payload,
                                f"Payload reflected in response body")
                    break  # found one, move to next param
            except Exception as e:
                pass


def test_sqli(url, params):
    # sqli error-based detection - looking for db errors in response
    payloads = ["'", '"', "1'", "1 OR 1=1", "' OR '1'='1", "';--"]
    error_signatures = [
        "sql syntax", "mysql_fetch", "ORA-", "PG::SyntaxError",
        "sqlite3", "unclosed quotation", "syntax error",
        "mysql error", "you have an error in your sql"
    ]
    print(f"\n[*] Testing SQLi on {url}")
    for param in params:
        for payload in payloads:
            test_url = inject_param(url, param, payload)
            try:
                resp = session.get(test_url, timeout=8, verify=False)
                body_lower = resp.text.lower()
                for sig in error_signatures:
                    if sig.lower() in body_lower:
                        log_finding("SQL Injection (Error-Based)", test_url, param,
                                    payload, f"DB error signature found: '{sig}'")
                        break
            except:
                pass


def test_open_redirect(url, params):
    redirect_targets = [
        "https://evil.com",
        "//evil.com",
        "https://evil.com%2F@legitimate.com",
    ]
    redirect_params = ["url", "redirect", "next", "return", "returnUrl",
                       "redirect_uri", "continue", "dest", "destination", "to"]

    print(f"\n[*] Testing Open Redirect on {url}")
    for param in params:
        if param.lower() in [p.lower() for p in redirect_params] or param in params:
            for target in redirect_targets:
                test_url = inject_param(url, param, target)
                try:
                    resp = session.get(test_url, timeout=8, verify=False,
                                       allow_redirects=False)
                    loc = resp.headers.get("Location", "")
                    if "evil.com" in loc or loc.startswith("//evil"):
                        log_finding("Open Redirect", test_url, param, target,
                                    f"Redirects to: {loc}")
                except:
                    pass


def test_path_traversal(url):
    payloads = [
        "../../../etc/passwd",
        "..%2F..%2F..%2Fetc%2Fpasswd",
        "....//....//....//etc/passwd",
    ]
    print(f"\n[*] Testing Path Traversal on {url}")
    parsed = urlparse(url)
    base = f"{parsed.scheme}://{parsed.netloc}"

    for payload in payloads:
        test_url = urljoin(base, payload)
        try:
            resp = session.get(test_url, timeout=8, verify=False)
            if "root:x:" in resp.text or "daemon:" in resp.text:
                log_finding("Path Traversal", test_url, "path", payload,
                            "Found /etc/passwd content in response")
        except:
            pass


def print_summary():
    print("\n" + "=" * 60)
    print(f"  SCAN SUMMARY  —  {len(FINDINGS)} finding(s)")
    print("=" * 60)
    if not FINDINGS:
        print("  No vulnerabilities detected with these tests.")
        print("  Note: this scanner is basic — always do manual testing too.")
    else:
        for i, f in enumerate(FINDINGS, 1):
            print(f"\n  [{i}] {f['type']}")
            print(f"      URL   : {f['url'][:70]}")
            print(f"      Param : {f['param']}")
    print("=" * 60 + "\n")


def scan(url):
    print(f"\n{'='*60}")
    print(f"  Target: {url}")
    print(f"{'='*60}")

    params = get_params(url)
    if not params:
        print("[!] No query parameters found in URL.")
        print("    Add params like: ?id=1&name=test to test injection points")
    else:
        print(f"[*] Found params: {list(params.keys())}")
        test_xss(url, params)
        test_sqli(url, params)
        test_open_redirect(url, params)

    test_path_traversal(url)
    print_summary()


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python scanner.py <url>")
        print("Example: python scanner.py 'http://testphp.vulnweb.com/search.php?test=1'")
        sys.exit(0)

    target = sys.argv[1]
    scan(target)
