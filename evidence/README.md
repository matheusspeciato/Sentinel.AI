# Evidence Module

This module provides comprehensive evidence collection and management capabilities for Sentinel.AI security assessments.

## Components

### Core Evidence Management
- **evidence_manager.py** - Central evidence vault with encryption, access control, and metadata management
- **requirements.txt** - Module dependencies

### Evidence Collectors
- **web_screenshots.py** - Automated web screenshot collection using Selenium WebDriver
- **network_capture.py** - Network traffic capture and analysis using Scapy
- **log_collector.py** - Log file collection and security analysis

## Features

### Secure Evidence Storage
- **Encryption at rest** using Fernet symmetric encryption
- **Access control levels** (PUBLIC, INTERNAL, RESTRICTED, CONFIDENTIAL)
- **Metadata tracking** with timestamps, tags, and descriptions
- **Evidence integrity** verification with checksums
- **Retention policies** with automated cleanup

### Evidence Types Supported
- HTTP responses and API data
- Screenshots (full page, element-specific, error pages)
- Network packet captures (PCAP format)
- SSL/TLS certificates
- Log files and security events
- Code snippets and configuration files
- JSON data and reports

### Automated Collection
- **Web screenshots** of vulnerabilities, forms, and error conditions
- **Network traffic** capture for HTTP, DNS, and SSL/TLS analysis
- **Log file analysis** with security pattern detection
- **Evidence correlation** across multiple sources

## Quick Start

### Basic Usage

```python
from evidence.evidence_manager import EvidenceVault, EvidenceCollector
from evidence.web_screenshots import create_web_screenshot_collector
from evidence.network_capture import create_network_traffic_collector
from evidence.log_collector import create_log_file_collector

# Initialize evidence system
vault = EvidenceVault()
collector = EvidenceCollector(vault)

# Create specialized collectors
screenshot_collector = create_web_screenshot_collector(collector)
network_collector = create_network_traffic_collector(collector)
log_collector = create_log_file_collector(collector)

# Capture evidence
evidence_id = collector.capture_http_response(
    scan_id="scan_001",
    finding_id="vuln_001",
    url="https://example.com/api",
    response_data={"status": "vulnerable"},
    description="API vulnerability response"
)

# Take screenshot
screenshot_id = screenshot_collector.capture_vulnerability_screenshot(
    scan_id="scan_001",
    finding_id="vuln_001",
    url="https://example.com/vulnerable-page",
    description="XSS vulnerability demonstration"
)

# Search evidence
results = vault.search_evidence(
    tags=["xss", "vulnerability"],
    evidence_types=[vault.EvidenceType.SCREENSHOT]
)
```

### Web Screenshot Collection

```python
# Initialize screenshot collector
screenshot_collector = create_web_screenshot_collector(collector)

# Capture vulnerability screenshot
screenshot_id = screenshot_collector.capture_vulnerability_screenshot(
    scan_id="scan_001",
    finding_id="sqli_001",
    url="https://vulnerable-app.com/search?q=test",
    description="SQL injection vulnerability"
)

# Capture form interaction
form_id = screenshot_collector.capture_form_screenshot(
    scan_id="scan_001",
    finding_id="form_001",
    url="https://app.com/login",
    form_data={"username": "admin", "password": "password"},
    description="Login form vulnerability"
)

# Capture error page
error_id = screenshot_collector.capture_error_page(
    scan_id="scan_001",
    finding_id="error_001",
    url="https://app.com/admin",
    description="Unauthorized access error"
)
```

### Network Traffic Capture

```python
# Initialize network collector
network_collector = create_network_traffic_collector(collector)

# Capture HTTP traffic
http_capture = network_collector.capture_http_traffic(
    scan_id="scan_001",
    finding_id="traffic_001",
    target_host="vulnerable-app.com",
    duration=30  # seconds
)

# Capture SSL handshake
ssl_capture = network_collector.capture_ssl_handshake(
    scan_id="scan_001",
    finding_id="ssl_001",
    target_host="secure-app.com",
    port=443
)

# Analyze existing PCAP
pcap_analysis = network_collector.analyze_pcap_file(
    scan_id="scan_001",
    finding_id="pcap_001",
    pcap_file_path="/path/to/traffic.pcap",
    description="Network traffic analysis"
)
```

### Log File Analysis

```python
# Initialize log collector
log_collector = create_log_file_collector(collector)

# Analyze Apache access logs
access_analysis = log_collector.collect_apache_access_logs(
    scan_id="scan_001",
    finding_id="logs_001",
    log_path="/var/log/apache2/access.log",
    hours_back=24,
    filter_ip="192.168.1.100"
)

# Collect error logs
error_analysis = log_collector.collect_error_logs(
    scan_id="scan_001",
    finding_id="errors_001",
    log_path="/var/log/apache2/error.log",
    hours_back=24
)

# Multi-file security analysis
security_analysis = log_collector.collect_security_logs(
    scan_id="scan_001",
    finding_id="security_001",
    log_paths=[
        "/var/log/apache2/access.log",
        "/var/log/auth.log",
        "/var/log/syslog"
    ],
    target_ips=["10.0.0.100", "192.168.1.50"]
)
```

## Configuration

### Encryption Settings

```python
# Custom encryption key
vault = EvidenceVault(encryption_key=b'your-32-byte-key-here...')

# Disable encryption (not recommended)
vault = EvidenceVault(enable_encryption=False)
```

### Storage Configuration

```python
# Custom storage directory
vault = EvidenceVault(base_path="/custom/evidence/path")

# Access control
vault.set_access_level("evidence_id", AccessLevel.CONFIDENTIAL)
```

### Screenshot Settings

```python
# Custom browser configuration
screenshot_collector = create_web_screenshot_collector(
    collector,
    headless=False,  # Show browser
    window_size=(1920, 1080),
    wait_time=5  # seconds
)
```

## Security Considerations

### Encryption
- All evidence is encrypted at rest using Fernet symmetric encryption
- Encryption keys should be managed securely and rotated regularly
- Decryption requires the original encryption key

### Access Control
- Evidence is classified by access levels (PUBLIC, INTERNAL, RESTRICTED, CONFIDENTIAL)
- Access controls should be enforced at the application level
- Audit trails track all evidence access and modifications

### Data Retention
- Evidence includes retention policies and expiration dates
- Automated cleanup removes expired evidence
- Critical evidence should have extended retention periods

### Network Capture
- Network capture requires appropriate permissions (usually root/admin)
- Captured traffic may contain sensitive information
- Ensure compliance with privacy regulations and organizational policies

## Dependencies

- **cryptography** - Evidence encryption and key management
- **Pillow** - Image processing and annotation
- **selenium** - Web browser automation for screenshots
- **scapy** - Network packet capture and analysis (optional)

## Installation

```bash
# Install dependencies
pip install -r evidence/requirements.txt

# For network capture (requires admin privileges)
pip install scapy

# Chrome WebDriver for screenshots
# Download from: https://chromedriver.chromium.org/
```

## Troubleshooting

### Screenshot Issues
- Ensure Chrome/Chromium is installed
- Download and configure ChromeDriver
- Check that target URLs are accessible
- Verify sufficient disk space for screenshots

### Network Capture Issues
- Run with administrator/root privileges
- Install required network libraries
- Check firewall and security software settings
- Verify network interface access

### Log Analysis Issues
- Check log file permissions and accessibility
- Verify log file formats match expected patterns
- Ensure sufficient memory for large log files
- Check timestamp parsing for different log formats

## API Reference

### EvidenceVault
- `store_evidence()` - Store new evidence with metadata
- `retrieve_evidence()` - Retrieve evidence by ID
- `search_evidence()` - Search evidence by criteria
- `delete_evidence()` - Remove evidence (with retention check)
- `list_evidence()` - List all evidence with filtering

### EvidenceCollector
- `capture_http_response()` - Store HTTP response data
- `capture_screenshot()` - Store screenshot evidence
- `capture_network_dump()` - Store network packet capture
- `capture_certificate()` - Store SSL/TLS certificates
- `capture_log_entry()` - Store log file evidence
- `capture_code_snippet()` - Store code/configuration evidence

### WebScreenshotCollector
- `capture_vulnerability_screenshot()` - Automated vulnerability screenshots
- `capture_form_screenshot()` - Form interaction screenshots
- `capture_error_page()` - Error page screenshots
- `capture_full_page()` - Full page screenshots

### NetworkTrafficCollector
- `start_capture()` / `stop_capture()` - Control packet capture
- `capture_http_traffic()` - HTTP-specific traffic capture
- `capture_dns_traffic()` - DNS query capture
- `capture_ssl_handshake()` - SSL/TLS handshake capture
- `analyze_pcap_file()` - Analyze existing PCAP files

### LogFileCollector
- `collect_apache_access_logs()` - Apache/Nginx access log analysis
- `collect_error_logs()` - Error log collection and analysis
- `collect_security_logs()` - Multi-file security log analysis