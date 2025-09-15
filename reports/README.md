# Reports Module

Comprehensive reporting engine for Sentinel.AI security findings with support for multiple formats and compliance frameworks.

## 🎯 Overview

The Reports module provides automated generation of security reports in various formats (PDF, HTML, SARIF, CSV) with professional templates and compliance mapping capabilities.

## 📋 Supported Formats

### 📄 Executive Reports (PDF/HTML)
- **Executive Summary** - High-level overview for management
- **Risk distribution charts** and statistics
- **Critical findings** with recommendations
- **Compliance status** overview
- **Professional templates** with branding

### 🔍 Technical Reports (HTML)
- **Detailed findings** with evidence and remediation
- **Interactive collapsible sections**
- **Categorized vulnerability listings**
- **Technical metadata** and scan information
- **Code-friendly formatting** for developers

### 📊 Compliance Reports (HTML)
- **Framework-specific mapping** (OWASP, NIST, CIS, ISO 27001)
- **Compliance scores** and matrices
- **Control-by-control analysis**
- **Gap assessment** and recommendations
- **Regulatory alignment** indicators

### 🔄 SARIF Export
- **Industry standard** Static Analysis Results Interchange Format
- **Tool interoperability** for CI/CD integration
- **Standardized finding structure**
- **Machine-readable format**

### 📈 Data Exports (CSV/JSON)
- **Structured data** for analysis
- **Excel-compatible** CSV format
- **API-friendly** JSON structure
- **Custom field mapping**

## 🚀 Quick Start

### Installation
```bash
cd reports/
pip install -r requirements.txt
```

### Basic Usage
```python
from reports.report_generator import create_report_generator

# Initialize generator
generator = create_report_generator()

# Sample scan data structure
scan_data = {
    "target": "https://example.com",
    "asset_type": "web",
    "scan_date": "2025-01-01T12:00:00Z",
    "findings": [
        {
            "title": "SQL Injection Vulnerability",
            "description": "Unvalidated user input in login form",
            "risk_level": "critical",
            "category": "Web Application",
            "cvss_score": 9.8,
            "cwe_id": "CWE-89",
            "location": "/login.php",
            "evidence": "' OR 1=1 --",
            "recommendation": "Use parameterized queries"
        }
    ]
}

# Generate reports
executive_pdf = generator.generate_executive_report(scan_data, "pdf")
technical_html = generator.generate_technical_report(scan_data, "html")
sarif_report = generator.generate_sarif_report(scan_data)
csv_export = generator.generate_csv_export(scan_data)
compliance_report = generator.generate_compliance_report(scan_data, "owasp_top10")
```

## 📁 Templates

### Executive Summary Template
- **Professional layout** with company branding
- **Risk visualization** with color-coded charts
- **Executive-friendly language**
- **Action-oriented recommendations**

### Technical Report Template
- **Developer-focused** detailed findings
- **Collapsible sections** for easy navigation
- **Code examples** and evidence display
- **Technical remediation guidance**

### Compliance Template
- **Framework-specific** control mapping
- **Compliance score calculation**
- **Gap analysis** and priority matrix
- **Regulatory reference links**

## 🔧 Configuration

### Output Directory
```python
# Custom output location
generator = ReportGenerator(output_dir="custom/reports/path")
```

### Template Customization
Templates are located in `reports/templates/` and use Jinja2 syntax:
- `executive_summary.html` - Executive report template
- `technical_report.html` - Technical report template  
- `compliance_report.html` - Compliance report template

### Styling
CSS styles are embedded in templates for self-contained reports. Customize:
- **Color schemes** for branding
- **Layout configurations**
- **Chart appearances**
- **Print optimizations**

## 🎨 Report Features

### Executive Reports
- 📊 **Risk Distribution Charts** - Visual risk breakdown
- 🎯 **Top Critical Findings** - Priority vulnerability list
- 💡 **Strategic Recommendations** - Business-focused actions
- 📈 **Compliance Scores** - Framework alignment status
- 📋 **Executive Summary** - Non-technical overview

### Technical Reports
- 🔍 **Detailed Findings** - Complete vulnerability information
- 🗂️ **Category Grouping** - Organized by finding type
- 📝 **Evidence Display** - Proof of vulnerability
- 🛠️ **Remediation Steps** - Technical fix instructions
- 🏷️ **Metadata Tags** - CWE, CVSS, location data

### Compliance Reports
- 🎖️ **Framework Mapping** - Control alignment
- 📊 **Compliance Matrix** - Status visualization
- 🎯 **Gap Analysis** - Missing controls identification
- 📈 **Score Calculation** - Automated compliance scoring
- 📋 **Action Planning** - Prioritized remediation

## 🌐 Supported Compliance Frameworks

### OWASP Top 10 (2021)
- **A01**: Broken Access Control
- **A02**: Cryptographic Failures
- **A03**: Injection
- **A04**: Insecure Design
- **A05**: Security Misconfiguration
- **A06**: Vulnerable and Outdated Components
- **A07**: Identification and Authentication Failures
- **A08**: Software and Data Integrity Failures
- **A09**: Security Logging and Monitoring Failures
- **A10**: Server-Side Request Forgery

### NIST Cybersecurity Framework
- **Identify**: Asset management, governance
- **Protect**: Access control, data security
- **Detect**: Monitoring, detection processes
- **Respond**: Response planning, communications
- **Recover**: Recovery planning, improvements

### CIS Controls v8
- **Basic**: Fundamental security controls
- **Foundational**: Essential security practices
- **Organizational**: Advanced security measures

### ISO/IEC 27001
- **Information Security Management System** requirements
- **Security control** categories and objectives
- **Risk management** alignment

## 📊 SARIF Integration

### SARIF Format Benefits
- **Tool Interoperability** - Works with IDEs and CI/CD
- **Standardized Structure** - Consistent finding format
- **Rich Metadata** - Detailed vulnerability information
- **Industry Adoption** - Supported by major platforms

### SARIF Usage
```python
# Generate SARIF report
sarif_file = generator.generate_sarif_report(scan_data)

# Use in CI/CD pipeline
# - GitHub Security tab
# - Azure DevOps security dashboard
# - VS Code extensions
# - SonarQube integration
```

## 🔄 Integration Examples

### REST API Integration
```python
from reports.report_generator import create_report_generator

def generate_scan_report(scan_id: str, format: str):
    # Fetch scan data from database
    scan_data = get_scan_data(scan_id)
    
    # Generate report
    generator = create_report_generator()
    
    if format == "executive":
        return generator.generate_executive_report(scan_data, "pdf")
    elif format == "technical":
        return generator.generate_technical_report(scan_data, "html")
    elif format == "sarif":
        return generator.generate_sarif_report(scan_data)
```

### CLI Usage
```bash
# Generate all report types
python -m reports.cli --scan-id 123 --all

# Specific report type
python -m reports.cli --scan-id 123 --format executive --output pdf

# Compliance report
python -m reports.cli --scan-id 123 --compliance owasp_top10
```

## 🎛️ Customization

### Adding New Templates
1. Create HTML template in `reports/templates/`
2. Use Jinja2 syntax for dynamic content
3. Include CSS styles for self-contained reports
4. Add generation method to `ReportGenerator` class

### Custom Compliance Frameworks
1. Define framework controls in `_map_findings_to_compliance()`
2. Create mapping logic for findings
3. Add framework-specific template sections
4. Update compliance score calculations

### Styling Customization
- Modify CSS in template files
- Update color schemes for branding
- Customize chart appearances
- Adjust layout for specific needs

## 🚨 Best Practices

### Report Generation
- **Validate scan data** before generation
- **Handle large datasets** with pagination
- **Optimize images** for file size
- **Test templates** with various data scenarios

### Template Design
- **Mobile-responsive** layouts
- **Print-friendly** CSS styles
- **Accessible** color schemes
- **Professional** appearance

### Performance
- **Async generation** for large reports
- **Template caching** for repeated use
- **Image optimization** for file size
- **Error handling** for missing data

## 📝 Dependencies

- **reportlab** - PDF generation
- **jinja2** - HTML templating
- **weasyprint** - HTML to PDF conversion
- **matplotlib** - Chart generation
- **pandas** - Data manipulation
- **pillow** - Image processing

## 🔍 Troubleshooting

### Common Issues
- **Missing dependencies**: Run `pip install -r requirements.txt`
- **Template not found**: Check `templates/` directory
- **PDF generation fails**: Verify weasyprint installation
- **Large file sizes**: Optimize images and CSS

### Debug Mode
```python
import logging
logging.basicConfig(level=logging.DEBUG)

generator = create_report_generator()
# Detailed logs will show generation steps
```