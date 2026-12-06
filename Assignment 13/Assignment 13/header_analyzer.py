import csv
from pathlib import Path
from urllib.parse import urlparse
import requests

BASE = Path(__file__).resolve().parent
OUT = BASE / "header_reports"
OUT.mkdir(exist_ok=True)

ALLOWED_TARGET = "http://127.0.0.1:3000/"


def validate_scope(url: str) -> str:
    """Ensure target is strictly restricted to the authorized local Juice Shop URL."""
    normalized = url.strip()
    if normalized in ("http://localhost:3000", "http://localhost:3000/"):
        normalized = ALLOWED_TARGET
    elif not normalized.endswith("/"):
        normalized += "/"

    if normalized != ALLOWED_TARGET:
        raise ValueError(
            f"Scope violation: Only '{ALLOWED_TARGET}' is authorized for this lab."
        )
    return normalized


def fetch_single_response(url: str) -> requests.Response:
    """Perform a single read-only GET request without following redirects."""
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        raise ValueError("Invalid URL scheme. Must be http or https.")

    return requests.get(url, timeout=5, allow_redirects=False)


def analyze_headers(response: requests.Response) -> list:
    """Evaluate HTTP response headers against Rules H01-H07."""
    headers = response.headers
    is_https = urlparse(response.url).scheme == "https"
    csp_val = headers.get("Content-Security-Policy", "")
    findings = []

    # H01: Content-Security-Policy
    findings.append({
        "Rule": "H01",
        "Item": "Content-Security-Policy",
        "Status": "REVIEW" if csp_val else "NOT OBSERVED",
        "Severity": "Medium",
        "Recommendation": "Define and validate a restrictive CSP."
    })

    # H02: X-Frame-Options or CSP frame-ancestors
    xfo_val = headers.get("X-Frame-Options", "")
    has_frame_ancestors = "frame-ancestors" in csp_val.lower()
    findings.append({
        "Rule": "H02",
        "Item": "X-Frame-Options",
        "Status": "PRESENT" if (xfo_val or has_frame_ancestors) else "NOT OBSERVED",
        "Severity": "-" if (xfo_val or has_frame_ancestors) else "Medium",
        "Recommendation": "Use DENY, SAMEORIGIN, or appropriate CSP frame-ancestors."
    })

    # H03: X-Content-Type-Options (expect nosniff)
    xcto_val = headers.get("X-Content-Type-Options", "").lower()
    findings.append({
        "Rule": "H03",
        "Item": "X-Content-Type-Options",
        "Status": "PRESENT" if xcto_val == "nosniff" else "NOT OBSERVED",
        "Severity": "-" if xcto_val == "nosniff" else "Low",
        "Recommendation": "Set nosniff."
    })

    # H04: Strict-Transport-Security (mark N/A for local HTTP)
    if not is_https:
        findings.append({
            "Rule": "H04",
            "Item": "Strict-Transport-Security",
            "Status": "N/A",
            "Severity": "-",
            "Recommendation": "Configure HSTS on production HTTPS responses."
        })
    else:
        hsts_present = "Strict-Transport-Security" in headers
        findings.append({
            "Rule": "H04",
            "Item": "Strict-Transport-Security",
            "Status": "PRESENT" if hsts_present else "NOT OBSERVED",
            "Severity": "-" if hsts_present else "Medium",
            "Recommendation": "Configure HSTS on production HTTPS responses."
        })

    # H05: Referrer-Policy
    ref_val = headers.get("Referrer-Policy", "")
    findings.append({
        "Rule": "H05",
        "Item": "Referrer-Policy",
        "Status": "REVIEW" if ref_val else "NOT OBSERVED",
        "Severity": "Low",
        "Recommendation": "Select a suitable restrictive referrer policy."
    })

    # H06: Permissions-Policy
    perm_val = headers.get("Permissions-Policy", "")
    findings.append({
        "Rule": "H06",
        "Item": "Permissions-Policy",
        "Status": "PRESENT" if perm_val else "NOT OBSERVED",
        "Severity": "-" if perm_val else "Low",
        "Recommendation": "Restrict unnecessary browser features."
    })

    # H07: Server disclosure check
    server_val = headers.get("Server", "")
    findings.append({
        "Rule": "H07",
        "Item": "Server",
        "Status": "PRESENT" if server_val else "NOT OBSERVED",
        "Severity": "Info" if server_val else "-",
        "Recommendation": "Review whether server identification is necessary."
    })

    return findings


def analyze_cookies(response: requests.Response) -> list:
    """Inspect Set-Cookie attributes without recording cookie values."""
    findings = []

    if not response.cookies:
        findings.append({
            "Rule": "C00",
            "Item": "No Set-Cookie headers",
            "Status": "NOT OBSERVED",
            "Severity": "-",
            "Recommendation": "Review other authorized application responses if needed."
        })
        return findings

    for cookie in response.cookies:
        name = cookie.name
        rest = {k.lower(): v for k, v in cookie._rest.items()}

        has_secure = bool(cookie.secure)
        has_httponly = "httponly" in rest
        samesite_raw = rest.get("samesite")
        samesite_val = str(samesite_raw).capitalize() if samesite_raw else "MISSING"

        # C01: Secure attribute
        findings.append({
            "Rule": "C01",
            "Item": f"{name} (Secure)",
            "Status": "PRESENT" if has_secure else "NOT OBSERVED",
            "Severity": "-" if has_secure else "Medium",
            "Recommendation": "Set Secure flag so cookie is only sent over HTTPS."
        })

        # C02: HttpOnly attribute
        findings.append({
            "Rule": "C02",
            "Item": f"{name} (HttpOnly)",
            "Status": "PRESENT" if has_httponly else "NOT OBSERVED",
            "Severity": "-" if has_httponly else "Medium",
            "Recommendation": "Set HttpOnly flag to restrict client-side script access."
        })

        # C03: SameSite attribute
        if samesite_val == "MISSING":
            status, sev = "NOT OBSERVED", "Low"
            rec = "Set SameSite=Lax or Strict to control cross-site behavior."
        elif samesite_val.lower() == "none" and not has_secure:
            status, sev = "REVIEW", "High"
            rec = "SameSite=None requires the Secure attribute in modern browsers."
        else:
            status, sev = "PRESENT", "-"
            rec = f"SameSite={samesite_val} observed; verify alignment with cookie purpose."

        findings.append({
            "Rule": "C03",
            "Item": f"{name} (SameSite)",
            "Status": status,
            "Severity": sev,
            "Recommendation": rec
        })

    return findings


def write_csv(filepath: Path, rows: list) -> None:
    """Export findings to CSV format."""
    fieldnames = ["Rule", "Item", "Status", "Severity", "Recommendation"]
    with filepath.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)


def print_report(status_code: int, header_rows: list, cookie_rows: list) -> None:
    """Display formatted console output matching the lab specification."""
    print(f"HTTP status: {status_code}")
    print(f"{'Rule':<6} {'Item':<26} {'Status':<14} {'Severity':<10} {'Recommendation'}")

    status_counts = {}
    for row in header_rows + cookie_rows:
        print(
            f"{row['Rule']:<6} {row['Item']:<26} {row['Status']:<14} "
            f"{row['Severity']:<10} {row['Recommendation']}"
        )
        status_counts[row["Status"]] = status_counts.get(row["Status"], 0) + 1

    print(f"\n{'Status':<15} {'Count'}")
    for status, count in status_counts.items():
        print(f"{status:<15} {count}")


def main() -> None:
    print("1. Local Juice Shop")
    choice = input("Select mode (press Enter for 1): ").strip() or "1"

    if choice != "1":
        print("Only mode 1 (Local Juice Shop at http://127.0.0.1:3000/) is configured.")
        return

    try:
        target_url = validate_scope(ALLOWED_TARGET)
        response = fetch_single_response(target_url)
    except ValueError as ve:
        print(f"Configuration error: {ve}")
        return
    except requests.exceptions.RequestException as re:
        print(f"Network error (ensure Juice Shop is running on port 3000): {re}")
        return

    header_findings = analyze_headers(response)
    cookie_findings = analyze_cookies(response)

    header_csv = OUT / "header_findings.csv"
    cookie_csv = OUT / "cookie_findings.csv"

    write_csv(header_csv, header_findings)
    write_csv(cookie_csv, cookie_findings)

    print_report(response.status_code, header_findings, cookie_findings)
    print(f"Reports: {OUT}")


if __name__ == "__main__":
    main()