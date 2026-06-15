"""
Simple Cybersecurity Toolkit
A beginner-friendly security assessment tool
"""

import socket
import hashlib
import ssl
import urllib.request
import urllib.error
import re
import os
import json
import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed

# ─────────────────────────────────────────────
# 1. PORT SCANNER
# ─────────────────────────────────────────────

COMMON_SERVICES = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP",
    53: "DNS", 80: "HTTP", 110: "POP3", 143: "IMAP",
    443: "HTTPS", 445: "SMB", 3306: "MySQL",
    3389: "RDP", 5432: "PostgreSQL", 8080: "HTTP-Alt",
    8443: "HTTPS-Alt", 27017: "MongoDB"
}

def scan_port(host: str, port: int, timeout: float = 1.0) -> bool:
    """Return True if the port is open."""
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except (socket.timeout, ConnectionRefusedError, OSError):
        return False

def port_scanner(host: str, port_range: tuple = (1, 1024)) -> dict:
    """Scan a host for open ports in the given range."""
    print(f"\n[*] Scanning {host} (ports {port_range[0]}-{port_range[1]}) ...")
    open_ports = []

    try:
        resolved_ip = socket.gethostbyname(host)
    except socket.gaierror:
        return {"error": f"Cannot resolve hostname: {host}"}

    ports = list(range(port_range[0], port_range[1] + 1))

    with ThreadPoolExecutor(max_workers=100) as executor:
        future_to_port = {executor.submit(scan_port, resolved_ip, p): p for p in ports}
        for future in as_completed(future_to_port):
            port = future_to_port[future]
            if future.result():
                service = COMMON_SERVICES.get(port, "Unknown")
                open_ports.append({"port": port, "service": service})

    open_ports.sort(key=lambda x: x["port"])

    return {
        "host": host,
        "ip": resolved_ip,
        "open_ports": open_ports,
        "total_open": len(open_ports)
    }

# ─────────────────────────────────────────────
# 2. PASSWORD STRENGTH CHECKER
# ─────────────────────────────────────────────

def check_password_strength(password: str) -> dict:
    """Evaluate password strength and return score + suggestions."""
    score = 0
    suggestions = []
    checks = {}

    checks["length_8"]  = len(password) >= 8
    checks["length_12"] = len(password) >= 12
    checks["uppercase"] = bool(re.search(r"[A-Z]", password))
    checks["lowercase"] = bool(re.search(r"[a-z]", password))
    checks["digits"]    = bool(re.search(r"\d", password))
    checks["special"]   = bool(re.search(r"[!@#$%^&*(),.?\":{}|<>_\-\[\]\\\/~`+=;']", password))
    checks["no_spaces"] = " " not in password

    if checks["length_8"]:  score += 1
    if checks["length_12"]: score += 1
    if checks["uppercase"]: score += 1
    if checks["lowercase"]: score += 1
    if checks["digits"]:    score += 1
    if checks["special"]:   score += 2
    if checks["no_spaces"]: score += 1

    if not checks["length_8"]:  suggestions.append("Use at least 8 characters.")
    if not checks["length_12"]: suggestions.append("Use 12+ characters for better security.")
    if not checks["uppercase"]: suggestions.append("Add uppercase letters (A-Z).")
    if not checks["lowercase"]: suggestions.append("Add lowercase letters (a-z).")
    if not checks["digits"]:    suggestions.append("Add numbers (0-9).")
    if not checks["special"]:   suggestions.append("Add special characters (!@#$%^&*).")

    if score <= 2:   strength = "Weak"
    elif score <= 4: strength = "Fair"
    elif score <= 6: strength = "Good"
    else:            strength = "Strong"

    return {
        "password_length": len(password),
        "score": score,
        "max_score": 8,
        "strength": strength,
        "checks": checks,
        "suggestions": suggestions
    }

# ─────────────────────────────────────────────
# 3. WEBSITE SECURITY CHECKER
# ─────────────────────────────────────────────

SECURITY_HEADERS = [
    "Strict-Transport-Security",
    "Content-Security-Policy",
    "X-Frame-Options",
    "X-Content-Type-Options",
    "Referrer-Policy",
    "Permissions-Policy",
]

def check_ssl_certificate(hostname: str) -> dict:
    """Check SSL certificate validity and expiry."""
    try:
        context = ssl.create_default_context()
        with socket.create_connection((hostname, 443), timeout=5) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                expiry_str = cert.get("notAfter", "")
                expiry_date = datetime.datetime.strptime(expiry_str, "%b %d %H:%M:%S %Y %Z")
                days_left = (expiry_date - datetime.datetime.utcnow()).days
                return {
                    "valid": True,
                    "expires": expiry_str,
                    "days_remaining": days_left,
                    "issuer": dict(x[0] for x in cert.get("issuer", []))
                }
    except ssl.SSLCertVerificationError as e:
        return {"valid": False, "error": str(e)}
    except Exception as e:
        return {"valid": False, "error": str(e)}

def check_website_security(url: str) -> dict:
    """Check HTTPS, SSL cert, and security headers for a website."""
    if not url.startswith("http"):
        url = "https://" + url

    result = {"url": url, "https": False, "ssl": {}, "headers": {}, "missing_headers": []}

    # Check HTTPS
    result["https"] = url.startswith("https://")

    # Extract hostname
    hostname = url.replace("https://", "").replace("http://", "").split("/")[0]

    # SSL check
    if result["https"]:
        result["ssl"] = check_ssl_certificate(hostname)

    # Fetch headers
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "SecurityToolkit/1.0"})
        with urllib.request.urlopen(req, timeout=8) as response:
            headers = dict(response.headers)
            for h in SECURITY_HEADERS:
                present = any(k.lower() == h.lower() for k in headers)
                result["headers"][h] = present
                if not present:
                    result["missing_headers"].append(h)
    except urllib.error.URLError as e:
        result["fetch_error"] = str(e.reason)
    except Exception as e:
        result["fetch_error"] = str(e)

    return result

# ─────────────────────────────────────────────
# 4. FILE HASH GENERATOR
# ─────────────────────────────────────────────

def generate_file_hashes(filepath: str) -> dict:
    """Generate MD5, SHA-1, and SHA-256 hashes for a file."""
    if not os.path.isfile(filepath):
        return {"error": f"File not found: {filepath}"}

    md5    = hashlib.md5()
    sha1   = hashlib.sha1()
    sha256 = hashlib.sha256()

    file_size = os.path.getsize(filepath)

    with open(filepath, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            md5.update(chunk)
            sha1.update(chunk)
            sha256.update(chunk)

    return {
        "file": os.path.basename(filepath),
        "size_bytes": file_size,
        "md5":    md5.hexdigest(),
        "sha1":   sha1.hexdigest(),
        "sha256": sha256.hexdigest()
    }

# ─────────────────────────────────────────────
# 5. SECURITY REPORT GENERATOR (Text + JSON)
# ─────────────────────────────────────────────

def generate_report(results: dict, output_file: str = "security_report.txt") -> str:
    """Generate a human-readable security report and save it."""
    lines = []
    sep = "=" * 60

    lines.append(sep)
    lines.append("       SIMPLE CYBERSECURITY TOOLKIT - SECURITY REPORT")
    lines.append(sep)
    lines.append(f"Generated : {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    lines.append("")

    # Port Scanner
    if "port_scan" in results:
        ps = results["port_scan"]
        lines.append("─" * 60)
        lines.append("  PORT SCAN RESULTS")
        lines.append("─" * 60)
        if "error" in ps:
            lines.append(f"  Error: {ps['error']}")
        else:
            lines.append(f"  Host : {ps['host']} ({ps['ip']})")
            lines.append(f"  Open Ports Found: {ps['total_open']}")
            if ps["open_ports"]:
                lines.append(f"  {'PORT':<8} {'SERVICE'}")
                lines.append(f"  {'----':<8} {'-------'}")
                for p in ps["open_ports"]:
                    lines.append(f"  {p['port']:<8} {p['service']}")
            else:
                lines.append("  No open ports found in scanned range.")
        lines.append("")

    # Password Checker
    if "password" in results:
        pw = results["password"]
        lines.append("─" * 60)
        lines.append("  PASSWORD STRENGTH RESULTS")
        lines.append("─" * 60)
        lines.append(f"  Strength : {pw['strength']}")
        lines.append(f"  Score    : {pw['score']} / {pw['max_score']}")
        lines.append(f"  Length   : {pw['password_length']} characters")
        if pw["suggestions"]:
            lines.append("  Suggestions:")
            for s in pw["suggestions"]:
                lines.append(f"    • {s}")
        else:
            lines.append("  ✓ Password meets all criteria!")
        lines.append("")

    # Website Security
    if "website" in results:
        ws = results["website"]
        lines.append("─" * 60)
        lines.append("  WEBSITE SECURITY RESULTS")
        lines.append("─" * 60)
        lines.append(f"  URL   : {ws['url']}")
        lines.append(f"  HTTPS : {'✓ Yes' if ws['https'] else '✗ No'}")
        if ws.get("ssl"):
            ssl_info = ws["ssl"]
            if ssl_info.get("valid"):
                lines.append(f"  SSL   : ✓ Valid (expires in {ssl_info['days_remaining']} days)")
            else:
                lines.append(f"  SSL   : ✗ Invalid — {ssl_info.get('error', 'Unknown')}")
        if ws.get("headers"):
            lines.append("  Security Headers:")
            for header, present in ws["headers"].items():
                status = "✓" if present else "✗"
                lines.append(f"    {status} {header}")
        if ws.get("fetch_error"):
            lines.append(f"  Warning: {ws['fetch_error']}")
        lines.append("")

    # File Hashes
    if "file_hash" in results:
        fh = results["file_hash"]
        lines.append("─" * 60)
        lines.append("  FILE HASH RESULTS")
        lines.append("─" * 60)
        if "error" in fh:
            lines.append(f"  Error: {fh['error']}")
        else:
            lines.append(f"  File   : {fh['file']}")
            lines.append(f"  Size   : {fh['size_bytes']:,} bytes")
            lines.append(f"  MD5    : {fh['md5']}")
            lines.append(f"  SHA-1  : {fh['sha1']}")
            lines.append(f"  SHA-256: {fh['sha256']}")
        lines.append("")

    lines.append(sep)
    lines.append("  END OF REPORT")
    lines.append(sep)

    report_text = "\n".join(lines)

    with open(output_file, "w", encoding="utf-8") as f:
        f.write(report_text)

    # Also save raw JSON
    json_file = output_file.replace(".txt", ".json")
    with open(json_file, "w", encoding="utf-8") as f:
        json.dump(results, f, indent=2, default=str)

    return report_text

# ─────────────────────────────────────────────
# INTERACTIVE MENU
# ─────────────────────────────────────────────

def print_banner():
    print("""
╔══════════════════════════════════════════════╗
║     SIMPLE CYBERSECURITY TOOLKIT  v1.0       ║
║     For educational use only                 ║
╚══════════════════════════════════════════════╝
""")

def print_menu():
    print("""
Select a tool:
  [1] Port Scanner
  [2] Password Strength Checker
  [3] Website Security Checker
  [4] File Hash Generator
  [5] Generate Security Report (from this session)
  [6] Run Full Demo
  [0] Exit
""")

def run_port_scanner_ui(session_results: dict):
    host = input("  Enter IP address or hostname: ").strip()
    start = input("  Start port (default 1): ").strip() or "1"
    end   = input("  End port (default 1024): ").strip() or "1024"
    result = port_scanner(host, (int(start), int(end)))
    session_results["port_scan"] = result

    if "error" in result:
        print(f"\n  [!] Error: {result['error']}")
    else:
        print(f"\n  Host : {result['host']} ({result['ip']})")
        print(f"  Open ports found: {result['total_open']}")
        if result["open_ports"]:
            print(f"\n  {'PORT':<8} SERVICE")
            print(f"  {'----':<8} -------")
            for p in result["open_ports"]:
                print(f"  {p['port']:<8} {p['service']}")
        else:
            print("  No open ports found.")

def run_password_checker_ui(session_results: dict):
    password = input("  Enter password to check: ")
    result = check_password_strength(password)
    session_results["password"] = result

    bar_filled = "█" * result["score"]
    bar_empty  = "░" * (result["max_score"] - result["score"])
    print(f"\n  Strength : {result['strength']}")
    print(f"  Score    : [{bar_filled}{bar_empty}] {result['score']}/{result['max_score']}")
    print(f"  Length   : {result['password_length']} characters")
    if result["suggestions"]:
        print("\n  Suggestions:")
        for s in result["suggestions"]:
            print(f"    • {s}")
    else:
        print("\n  ✓ Excellent password!")

def run_website_checker_ui(session_results: dict):
    url = input("  Enter website URL (e.g. https://example.com): ").strip()
    print("  Checking website security ...")
    result = check_website_security(url)
    session_results["website"] = result

    print(f"\n  URL   : {result['url']}")
    print(f"  HTTPS : {'✓ Yes' if result['https'] else '✗ No — Not using HTTPS!'}")

    if result.get("ssl"):
        ssl_info = result["ssl"]
        if ssl_info.get("valid"):
            days = ssl_info["days_remaining"]
            warn = " ⚠ Expiring soon!" if days < 30 else ""
            print(f"  SSL   : ✓ Valid ({days} days remaining){warn}")
        else:
            print(f"  SSL   : ✗ Invalid — {ssl_info.get('error', 'Unknown error')}")

    if result.get("headers"):
        print("\n  Security Headers:")
        for header, present in result["headers"].items():
            status = "✓" if present else "✗"
            print(f"    {status} {header}")

    if result.get("missing_headers"):
        print(f"\n  Missing {len(result['missing_headers'])} security header(s).")

    if result.get("fetch_error"):
        print(f"\n  Warning: {result['fetch_error']}")

def run_file_hash_ui(session_results: dict):
    filepath = input("  Enter full path to file: ").strip().strip('"')
    result = generate_file_hashes(filepath)
    session_results["file_hash"] = result

    if "error" in result:
        print(f"\n  [!] {result['error']}")
    else:
        print(f"\n  File   : {result['file']}")
        print(f"  Size   : {result['size_bytes']:,} bytes")
        print(f"  MD5    : {result['md5']}")
        print(f"  SHA-1  : {result['sha1']}")
        print(f"  SHA-256: {result['sha256']}")

def run_report_ui(session_results: dict):
    if not session_results:
        print("\n  [!] No results yet. Run some tools first.")
        return
    filename = input("  Report filename (default: security_report.txt): ").strip() or "security_report.txt"
    report = generate_report(session_results, filename)
    print("\n" + report)
    print(f"\n  ✓ Report saved to: {filename}")
    print(f"  ✓ JSON saved to  : {filename.replace('.txt', '.json')}")

def run_full_demo(session_results: dict):
    """Run a demo with safe, publicly accessible targets."""
    print("\n[DEMO] Running full toolkit demo with safe targets...\n")

    # Password check
    print("─" * 50)
    print("[Demo] Password Strength Check")
    for pwd in ["password", "Hello1!", "Tr0ub4dor&3_secure!"]:
        r = check_password_strength(pwd)
        print(f"  '{pwd}' → {r['strength']} ({r['score']}/{r['max_score']})")
    session_results["password"] = check_password_strength("Tr0ub4dor&3_secure!")

    # Website check
    print("\n─" * 50)
    print("[Demo] Website Security Check: https://example.com")
    ws = check_website_security("https://example.com")
    session_results["website"] = ws
    print(f"  HTTPS : {'Yes' if ws['https'] else 'No'}")
    if ws.get("ssl", {}).get("valid"):
        print(f"  SSL   : Valid ({ws['ssl']['days_remaining']} days remaining)")
    present = sum(1 for v in ws.get("headers", {}).values() if v)
    print(f"  Headers present: {present}/{len(SECURITY_HEADERS)}")

    # Port scan (localhost only for safety)
    print("\n─" * 50)
    print("[Demo] Port Scan: localhost (ports 1-1024)")
    ps = port_scanner("127.0.0.1", (1, 1024))
    session_results["port_scan"] = ps
    print(f"  Open ports on localhost: {ps.get('total_open', 0)}")

    # File hash (hash this script itself)
    print("\n─" * 50)
    script_path = os.path.abspath(__file__)
    print(f"[Demo] File Hash: {os.path.basename(script_path)}")
    fh = generate_file_hashes(script_path)
    session_results["file_hash"] = fh
    print(f"  SHA-256: {fh['sha256']}")

    # Generate report
    print("\n─" * 50)
    print("[Demo] Generating security report...")
    generate_report(session_results, "demo_security_report.txt")
    print("  ✓ Report saved: demo_security_report.txt")
    print("  ✓ JSON  saved : demo_security_report.json")

def main():
    print_banner()
    print("  NOTE: Use this tool only on systems you own or have permission to test.\n")
    session_results = {}

    while True:
        print_menu()
        choice = input("  Your choice: ").strip()

        if choice == "1":
            run_port_scanner_ui(session_results)
        elif choice == "2":
            run_password_checker_ui(session_results)
        elif choice == "3":
            run_website_checker_ui(session_results)
        elif choice == "4":
            run_file_hash_ui(session_results)
        elif choice == "5":
            run_report_ui(session_results)
        elif choice == "6":
            run_full_demo(session_results)
        elif choice == "0":
            print("\n  Goodbye! Stay secure.\n")
            break
        else:
            print("\n  [!] Invalid choice. Please try again.")

        input("\n  Press Enter to continue...")

if __name__ == "__main__":
    main()
