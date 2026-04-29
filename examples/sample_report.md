# Vulnerability Assessment Report

## Executive Summary

This shortened sample demonstrates the structure of a ScanGuard Markdown report generated from the bundled example evidence files. The sample evidence produced a mix of exposed services, missing browser security headers, and technology disclosure findings. No active scanning or exploitation was performed by ScanGuard itself.

## Scope

This example covers imported evidence only:

- `examples/scans/sample_nmap.xml`
- `examples/scans/sample_nuclei.jsonl`
- `examples/scans/sample_nikto.txt`
- `examples/scans/sample_headers.txt`

## Methodology

Findings were imported from authorized scanner output, normalized into a common schema, deduplicated across tools, assigned rule-based severity and confidence values, and rendered into a professional defensive report format.

## Tools and Imported Evidence

- `nmap`: `examples/scans/sample_nmap.xml`
- `nuclei`: `examples/scans/sample_nuclei.jsonl`
- `nikto`: `examples/scans/sample_nikto.txt`
- `headers`: `examples/scans/sample_headers.txt`

## Risk Rating Methodology

Severity reflects likely exploitability and impact using deterministic ScanGuard rules. Confidence reflects how directly the imported evidence supports the reported condition and increases when multiple tools corroborate the same issue.

## Findings Summary Table

| ID | Severity | Title | Asset | Confidence |
| --- | --- | --- | --- | --- |
| `7050e63262ef4458` | high | Nmap Script Result: ftp-anon | `college-site.example` | confirmed |
| `e1baad15f5fda126` | medium | FTP Service Exposed | `college-site.example` | confirmed |
| `107d50f079565f29` | medium | Missing Strict-Transport-Security Header | `https://college-site.example` | confirmed |
| `f6278d92a05b1ac1` | low | Missing X-Frame-Options Header | `college-site.example` | confirmed |
| `4a7bb4fb174f95a1` | low | Server Banner Disclosure | `college-site.example` | confirmed |

## Detailed Findings

### Nmap Script Result: ftp-anon

- Severity: `high`
- Confidence: `confirmed`
- Affected Asset: `college-site.example`

**Evidence**

- `NSE ftp-anon: Anonymous FTP login allowed (FTP code 230)`

**Technical Impact**

The imported script output indicates that anonymous FTP access may be enabled, which can expose file storage to unauthorized browsing or download.

**Business Impact**

If the FTP service stores business content, backups, or customer data, anonymous access could expose information to unauthorized parties and weaken perimeter trust.

**Safe Reproduction Summary**

Confirm whether anonymous access is expected by reviewing the FTP configuration or re-running the same approved NSE script during authorized testing.

**Remediation**

Disable anonymous FTP access unless there is a documented business requirement, restrict access to trusted networks, and review file permissions on exposed content.

**References**

- None provided in the sample input.

**False Positive Notes**

Manual verification is still recommended if the service is fronted by an intermediary or uses conditional access controls.

### FTP Service Exposed

- Severity: `medium`
- Confidence: `confirmed`
- Affected Asset: `college-site.example`
- Affected Port: `21/tcp`

**Evidence**

- `Service name: ftp.`
- `Port: 21/tcp.`
- `Detected service banner: ftp vsftpd 3.0.5.`

**Technical Impact**

An exposed FTP service expands the reachable attack surface and may increase the risk of weak authentication, cleartext access, or unnecessary file transfer exposure.

**Business Impact**

Unneeded file-transfer services increase operational and security overhead and can become a path for data leakage or unauthorized access if not tightly controlled.

**Safe Reproduction Summary**

Review whether FTP is required for the application and whether access is limited to trusted administrative users and networks.

**Remediation**

Retire FTP where possible, replace it with a more secure transfer workflow, or restrict it behind VPN, ACLs, and strong authentication controls.

**References**

- None provided in the sample input.

**False Positive Notes**

The service exposure itself is confirmed by scan evidence, but business risk depends on whether the service is intentionally published and what data it handles.

### Missing Strict-Transport-Security Header

- Severity: `medium`
- Confidence: `confirmed`
- Affected Asset: `https://college-site.example`

**Evidence**

- `Header not present: strict-transport-security`

**Technical Impact**

Without HSTS, browsers may remain vulnerable to insecure first-visit behavior or protocol downgrade scenarios in front of the protected site.

**Business Impact**

Missing transport hardening weakens confidence in secure session handling and may increase exposure during client access to sensitive workflows.

**Safe Reproduction Summary**

Review the HTTPS response headers returned by the application and confirm whether HSTS is intentionally omitted.

**Remediation**

Add a suitable `Strict-Transport-Security` header for HTTPS responses after confirming the site is ready for strict HTTPS enforcement.

**References**

- None provided in the sample input.

**False Positive Notes**

If HTTPS is terminated elsewhere, verify headers at the user-facing edge rather than only at the application tier.

### Missing X-Frame-Options Header

- Severity: `low`
- Confidence: `confirmed`
- Affected Asset: `college-site.example`
- Affected Endpoint: `/login`

**Evidence**

- `/login: X-Frame-Options header is not present.`
- `Template ID: missing-x-frame-options`
- `Matched at: https://college-site.example/login`
- `Corroborating scanner sources: nikto, nuclei`

**Technical Impact**

Missing clickjacking protection allows the login page to be framed by another site unless equivalent protections are enforced elsewhere.

**Business Impact**

Clickjacking exposure can reduce trust in authentication workflows and may increase risk around user interaction with sensitive pages.

**Safe Reproduction Summary**

Review the response for the affected login page and confirm whether `X-Frame-Options` or an equivalent framing control is set intentionally through another layer.

**Remediation**

Set `X-Frame-Options` to `DENY` or `SAMEORIGIN`, or enforce an equivalent frame policy through Content Security Policy.

**References**

- `https://owasp.org/www-community/attacks/Clickjacking`

**False Positive Notes**

If framing is intentionally allowed for a business workflow, document the exception and ensure compensating controls exist.

### Server Banner Disclosure

- Severity: `low`
- Confidence: `confirmed`
- Affected Asset: `college-site.example`

**Evidence**

- `Server header leaks version: nginx/1.24.0`
- `Server: nginx/1.24.0`
- `Corroborating scanner sources: nikto, headers`

**Technical Impact**

Verbose server banners help external parties identify the server stack and may simplify correlation against known weaknesses or unsupported versions.

**Business Impact**

Technology disclosure usually has lower standalone impact, but it reduces friction for reconnaissance against internet-facing applications.

**Safe Reproduction Summary**

Review the response headers returned by the web tier and confirm whether version disclosure is required for operations or support tooling.

**Remediation**

Reduce banner verbosity where practical and pair any unavoidable disclosure with timely patching and hardening of the disclosed component.

**References**

- None provided in the sample input.

**False Positive Notes**

The disclosure itself is confirmed, but exploitability depends on the actual patch level and exposure context of the server.

## Prioritized Fix Roadmap

Immediate:

- Disable or tightly restrict anonymous FTP access.

Short-term:

- Add HSTS to HTTPS responses after validation.
- Review whether FTP is required and restrict or retire it if unnecessary.

Long-term:

- Add consistent anti-clickjacking protections to web responses.
- Reduce server and framework banner disclosure.
- Continue hardening informational exposures and unnecessary open services.

## Appendix

- Imported files:
- `examples/scans/sample_nmap.xml`
- `examples/scans/sample_nuclei.jsonl`
- `examples/scans/sample_nikto.txt`
- `examples/scans/sample_headers.txt`
- Generated timestamp: sample repository artifact
- Tool notes: ScanGuard v1 imports existing evidence only and does not perform active scanning.
