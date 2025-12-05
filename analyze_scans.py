import json
import os

# 1. Parse DAST (ZAP) results
def parse_dast_results(zap_json_path):
    with open(zap_json_path, 'r') as file:
        zap_data = json.load(file)

    total_urls = len(zap_data.get("urls", []))
    pass_count = sum(1 for item in zap_data["alerts"] if item["risk"] == "PASS")
    warn_new_count = sum(1 for item in zap_data["alerts"] if item["risk"] == "WARN-NEW")
    fail_new_count = sum(1 for item in zap_data["alerts"] if item["risk"] == "FAIL-NEW")

    warnings = [
        f"**{alert['alert']}** - Risk: {alert['risk']} - Affected URL: {alert['url']}"
        for alert in zap_data["alerts"]
    ]
    
    return total_urls, pass_count, warn_new_count, fail_new_count, warnings

# 2. Parse SCA (Dependency Check) results
def parse_sca_results(sca_json_path):
    with open(sca_json_path, 'r') as file:
        sca_data = json.load(file)

    high_severity = sum(1 for vuln in sca_data["vulnerabilities"] if vuln["severity"] == "High")
    medium_severity = sum(1 for vuln in sca_data["vulnerabilities"] if vuln["severity"] == "Medium")
    low_severity = sum(1 for vuln in sca_data["vulnerabilities"] if vuln["severity"] == "Low")

    vulnerable_packages = [
        f"**{vuln['packageName']}** - CVE: {vuln['cve']} - Severity: {vuln['severity']}"
        for vuln in sca_data["vulnerabilities"]
    ]

    return high_severity, medium_severity, low_severity, vulnerable_packages

# 3. Parse SAST (CodeQL) results
def parse_sast_results(codeql_json_path):
    with open(codeql_json_path, 'r') as file:
        codeql_data = json.load(file)

    total_issues = len(codeql_data["issues"])
    issues_by_type = {
        "Buffer Overflow": sum(1 for issue in codeql_data["issues"] if issue["type"] == "Buffer Overflow"),
        "SQL Injection": sum(1 for issue in codeql_data["issues"] if issue["type"] == "SQL Injection"),
        "XSS": sum(1 for issue in codeql_data["issues"] if issue["type"] == "XSS")
    }

    return total_issues, issues_by_type

# 4. Generate the SCAN_ANALYSIS.md report
def generate_report(dast_results, sca_results, sast_results, output_path="SCAN_ANALYSIS.md"):
    total_urls, pass_count, warn_new_count, fail_new_count, zap_warnings = dast_results
    high_severity, medium_severity, low_severity, vulnerable_packages = sca_results
    total_issues, issues_by_type = sast_results

    # Write the results to a markdown file
    with open(output_path, 'w') as file:
        file.write(f"# Security Scan Analysis - {os.popen('date').read().strip()}\n\n")
        
        # DAST Results
        file.write("## DAST Results (ZAP Baseline)\n")
        file.write(f"- Total URLs scanned: {total_urls}\n")
        file.write(f"- PASS: {pass_count} checks\n")
        file.write(f"- WARN-NEW: {warn_new_count} warnings\n")
        file.write(f"- FAIL-NEW: {fail_new_count} failures\n")
        file.write("\n### Warning Summary\n")
        for warning in zap_warnings:
            file.write(f"- {warning}\n")
        
        # SCA Results
        file.write("\n## SCA Results (Dependency Check)\n")
        file.write(f"- High severity: {high_severity}\n")
        file.write(f"- Medium severity: {medium_severity}\n")
        file.write(f"- Low severity: {low_severity}\n")
        file.write("\n### Vulnerable Packages\n")
        for package in vulnerable_packages:
            file.write(f"- {package}\n")
        
        # SAST Results
        file.write("\n## SAST Results (CodeQL)\n")
        file.write(f"- Total issues: {total_issues}\n")
        file.write("\n### Issues by Type\n")
        for issue_type, count in issues_by_type.items():
            file.write(f"- {issue_type}: {count}\n")
        
        # Recommendations
        file.write("\n## Recommendations\n")
        file.write("- **Critical**: Address issues found by ZAP in runtime configuration (e.g., missing security headers).\n")
        file.write("- **Important**: Resolve buffer overflow issues in CodeQL.\n")
        file.write("- **Low priority**: Update vulnerable packages from Dependency Check.\n")

    print(f"SCAN_ANALYSIS.md has been generated at {output_path}")

# 5. Run everything
def main():
    # Example paths (adjust based on your setup)
    zap_json_path = "scans/dast/zap-baseline-reports.json"
    sca_json_path = "scans/sca/dependency-check-report.json"
    codeql_json_path = "scans/sast/codeql-report.json"
    
    # Parse the results from each scan
    dast_results = parse_dast_results(zap_json_path)
    sca_results = parse_sca_results(sca_json_path)
    sast_results = parse_sast_results(codeql_json_path)
    
    # Generate the report
    generate_report(dast_results, sca_results, sast_results)

if __name__ == "__main__":
    main()
