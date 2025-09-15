# Sentinel.AI Compliance Module

The Compliance Module provides comprehensive compliance mapping and assessment capabilities for security findings against major industry frameworks.

## 🎯 Features

### Core Capabilities
- **Multi-Framework Support**: OWASP ASVS/Top 10, NIST CSF, CIS Benchmarks, ISO 27001, PCI DSS, SOC 2
- **Automated Mapping**: Intelligent mapping of security findings to compliance controls
- **Gap Analysis**: Detailed analysis of compliance gaps with remediation guidance
- **Compliance Scoring**: Quantitative scoring with status determination
- **Custom Frameworks**: Support for custom compliance framework definitions
- **Batch Assessment**: Automated assessment across multiple assets and frameworks

### Assessment Features
- **Real-time Assessment**: Immediate compliance evaluation for new findings
- **Historical Tracking**: Compliance trend analysis and improvement tracking
- **Risk-based Prioritization**: Control prioritization based on risk levels
- **Evidence Mapping**: Direct linkage between findings and compliance evidence
- **Automated Reporting**: Multi-format report generation (JSON, HTML, CSV)

### Dashboard & Visualization
- **Interactive Dashboard**: Real-time compliance metrics and visualizations
- **Framework Comparison**: Side-by-side framework compliance analysis
- **Trend Analysis**: Historical compliance score tracking
- **Gap Visualization**: Visual representation of compliance gaps

## 🚀 Usage

### Basic Compliance Assessment

```bash
# Single framework assessment
python compliance_assessment.py assess \
  --framework owasp_top10 \
  --findings findings.json \
  --asset-id web-app-prod \
  --format html \
  --output compliance_report.html

# Multi-framework assessment
python compliance_assessment.py multi-assess \
  --findings findings.json \
  --asset-id api-gateway \
  --frameworks owasp_top10 nist_csf iso_27001 \
  --output multi_framework_report.json

# Batch assessment
python compliance_assessment.py batch \
  --config config/batch_assessment_config.json \
  --output batch_results.json
```

### Dashboard Generation

```bash
# Generate compliance dashboard
python dashboard_generator.py \
  --data dashboard_data.json \
  --output compliance_dashboard.html

# Generate demo dashboard
python dashboard_generator.py \
  --demo \
  --output demo_dashboard.html
```

## 📊 Compliance Frameworks

### Built-in Frameworks

#### OWASP Application Security Verification Standard (ASVS) 4.0.3
- **287 controls** across 14 verification levels
- Categories: Architecture, Authentication, Session Management, Access Control

#### OWASP Top 10 2021
- **10 critical security risks** for web applications
- Categories: Broken Access Control, Cryptographic Failures, Injection, Insecure Design

#### NIST Cybersecurity Framework 1.1
- **108 controls** across 5 core functions
- Functions: Identify, Protect, Detect, Respond, Recover

#### CIS Controls v8
- **18 critical security controls** with implementation groups
- Focus areas: Inventory Management, Configuration Management, Vulnerability Management

#### ISO 27001:2022
- **93 controls** across 4 themes and 14 control categories
- Themes: Organizational, People, Physical, Technological

#### PCI DSS v4.0
- **12 principal requirements** for payment card data protection
- Requirements: Network Security, System Configuration, Data Protection

#### SOC 2 Trust Services Criteria
- **5 trust principles** with detailed criteria
- Principles: Security, Availability, Processing Integrity, Confidentiality, Privacy

---

**Note**: This compliance module provides automated assistance for compliance assessment but should not replace professional compliance consulting or legal advice.