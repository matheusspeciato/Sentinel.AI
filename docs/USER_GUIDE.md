# User Guide - Sentinel.AI

Welcome to Sentinel.AI, a comprehensive security assessment platform. This guide will help you get started and make the most of the platform's capabilities.

## Table of Contents

1. [Getting Started](#getting-started)
2. [Dashboard Overview](#dashboard-overview)
3. [Managing Assets](#managing-assets)
4. [Running Security Scans](#running-security-scans)
5. [Analyzing Findings](#analyzing-findings)
6. [Risk Management](#risk-management)
7. [Reports and Compliance](#reports-and-compliance)
8. [Evidence Management](#evidence-management)
9. [User Management](#user-management)
10. [Troubleshooting](#troubleshooting)

## Getting Started

### First Login

1. Open your web browser and navigate to your Sentinel.AI instance
2. Log in with your credentials provided by your administrator
3. You'll be presented with the main dashboard

### Initial Setup

After your first login, complete these steps:

1. **Review your profile** - Click on your avatar in the top right corner
2. **Set up notifications** - Configure email and Slack notifications
3. **Review permissions** - Understand your role and access levels

## Dashboard Overview

The main dashboard provides a real-time overview of your security posture:

### Key Metrics

- **Total Assets** - Number of systems under assessment
- **Active Scans** - Currently running security scans
- **Findings** - Security issues discovered
- **Risk Score** - Overall security risk level

### Widgets

#### Risk Overview
- Visual representation of risk distribution
- Color-coded severity levels (Critical, High, Medium, Low)
- Trend analysis over time

#### Recent Activity
- Latest scans completed
- New findings discovered
- System alerts and notifications

#### Compliance Status
- Framework compliance percentages
- Recent compliance changes
- Upcoming compliance deadlines

#### Asset Health
- Asset status distribution
- Performance metrics
- Scan coverage

## Managing Assets

Assets represent the systems, applications, and infrastructure components you want to assess.

### Adding Assets

1. Click **"Assets"** in the main navigation
2. Click **"Add Asset"** button
3. Fill in the asset details:
   - **Name**: Descriptive name for the asset
   - **Type**: Web application, API, Network, Mobile app, etc.
   - **URL/IP**: Primary endpoint or address
   - **Description**: Optional details about the asset
   - **Tags**: Labels for organization and filtering
   - **Priority**: Business criticality (Critical, High, Medium, Low)

4. Click **"Save Asset"**

### Asset Types

#### Web Applications
- **URL**: Application root URL
- **Authentication**: Login credentials if required
- **Technology Stack**: Framework, language, database
- **Environment**: Production, staging, development

#### APIs
- **Base URL**: API endpoint
- **Authentication**: API keys, tokens, OAuth
- **Documentation**: OpenAPI/Swagger specification
- **Rate Limits**: Request throttling information

#### Network Assets
- **IP Range**: Network segments to scan
- **Ports**: Specific ports to assess
- **Protocols**: TCP, UDP, ICMP
- **Access**: Network connectivity requirements

#### Mobile Applications
- **Platform**: iOS, Android, hybrid
- **App Store URL**: Download location
- **Binary**: Application package file
- **API Endpoints**: Backend services

### Asset Management

#### Viewing Assets
- **List View**: Tabular display with sorting and filtering
- **Card View**: Visual cards with key information
- **Map View**: Geographic distribution (if applicable)

#### Filtering Assets
- **By Type**: Web, API, Network, Mobile
- **By Status**: Active, Inactive, Scanning
- **By Risk Level**: Critical, High, Medium, Low
- **By Tags**: Custom labels
- **By Last Scan**: Date ranges

#### Asset Details
Click on any asset to view:
- **Overview**: Basic information and statistics
- **Findings**: Security issues discovered
- **Scan History**: Previous assessments
- **Risk Trends**: Risk score over time
- **Evidence**: Collected artifacts

## Running Security Scans

### Scan Types

#### Web Application Scans
- **Header Analysis**: Security headers assessment
- **Vulnerability Scanning**: Common web vulnerabilities
- **SSL/TLS Assessment**: Certificate and configuration analysis
- **Authentication Testing**: Login mechanism analysis

#### Network Scans
- **Port Scanning**: Open port discovery
- **Service Detection**: Running service identification
- **Vulnerability Assessment**: Known CVE detection
- **Configuration Review**: Security settings analysis

#### Code Scans
- **Static Analysis**: Source code vulnerability detection
- **Dependency Scanning**: Third-party library assessment
- **Secret Detection**: Hardcoded credentials discovery
- **License Compliance**: Open source license review

#### Cloud Scans
- **Configuration Assessment**: Cloud security posture
- **IAM Review**: Identity and access management
- **Storage Security**: Data protection analysis
- **Compliance Checks**: Framework adherence

### Starting a Scan

1. Navigate to the asset you want to scan
2. Click **"Start Scan"** button
3. Select scan type and configuration:
   - **Scan Type**: Choose appropriate scanner
   - **Depth Level**: Quick, Standard, or Deep scan
   - **Options**: Specific configuration parameters
   - **Schedule**: Immediate or scheduled execution

4. Click **"Start Scan"**

### Scan Scheduling

#### One-time Scans
- Immediate execution
- Specific date and time
- Dependency on other scans

#### Recurring Scans
- **Daily**: Every day at specified time
- **Weekly**: Specific day of the week
- **Monthly**: Specific date each month
- **Custom**: Cron expression for complex schedules

### Monitoring Scans

#### Scan Status
- **Queued**: Waiting for execution
- **Running**: Currently executing
- **Completed**: Successfully finished
- **Failed**: Encountered errors
- **Cancelled**: Manually stopped

#### Progress Tracking
- Real-time progress indicators
- Estimated completion time
- Current scan phase
- Findings discovered so far

#### Scan Logs
- Detailed execution logs
- Error messages and warnings
- Performance metrics
- Debug information

## Analyzing Findings

### Finding Overview

Security findings represent discovered vulnerabilities, misconfigurations, and security issues.

#### Finding Attributes
- **Title**: Brief description of the issue
- **Severity**: Critical, High, Medium, Low, Info
- **Confidence**: Scanner confidence level
- **CVSS Score**: Common Vulnerability Scoring System rating
- **CWE ID**: Common Weakness Enumeration identifier
- **Status**: New, Investigating, Resolved, False Positive
- **Asset**: Affected system or application
- **Location**: Specific URL, file, or network location

### Viewing Findings

#### List View
- Sortable and filterable table
- Bulk actions for multiple findings
- Export capabilities
- Pagination for large datasets

#### Details View
- Complete finding information
- Evidence and proof of concept
- Remediation recommendations
- Related findings and patterns

### Finding Filters

#### By Severity
- Critical: Immediate action required
- High: Address within 30 days
- Medium: Address within 90 days
- Low: Address when convenient
- Info: Informational only

#### By Status
- **New**: Recently discovered, not yet reviewed
- **Investigating**: Under active investigation
- **Resolved**: Fixed and verified
- **False Positive**: Not a real security issue
- **Risk Accepted**: Acknowledged but not fixed

#### By Framework
- OWASP Top 10 categories
- NIST Cybersecurity Framework
- CIS Controls
- ISO 27001 controls
- PCI DSS requirements

### Finding Management

#### Updating Status
1. Select finding(s)
2. Click **"Update Status"**
3. Choose new status
4. Add comments explaining the change
5. Click **"Update"**

#### Assigning Findings
1. Select finding(s)
2. Click **"Assign"**
3. Choose team member
4. Set due date
5. Add instructions
6. Click **"Assign"**

#### Bulk Actions
- Update status for multiple findings
- Assign to team members
- Export to various formats
- Apply tags for organization

## Risk Management

### Risk Scoring

Sentinel.AI uses a sophisticated risk scoring algorithm that considers:

#### Vulnerability Factors
- **CVSS Base Score**: Industry standard scoring
- **Exploitability**: Ease of exploitation
- **Impact**: Potential damage
- **Age**: Time since discovery

#### Contextual Factors
- **Asset Criticality**: Business importance
- **Exposure Level**: Internet accessibility
- **Data Sensitivity**: Information classification
- **Compliance Requirements**: Regulatory needs

#### Environmental Factors
- **Network Position**: DMZ, internal, privileged
- **User Access**: Number of users affected
- **Patch Level**: System update status
- **Security Controls**: Existing protections

### Risk Dashboard

#### Risk Trends
- Historical risk scores
- Improvement over time
- Comparison with industry benchmarks
- Goal tracking and KPIs

#### Risk Distribution
- Risk by asset type
- Risk by business unit
- Risk by geographic location
- Risk by technology stack

#### Top Risks
- Highest risk assets
- Most critical vulnerabilities
- Trending risk patterns
- Emerging threat indicators

### Risk Remediation

#### Prioritization
1. Review risk scores
2. Consider business impact
3. Evaluate remediation effort
4. Plan remediation timeline
5. Allocate resources

#### Tracking Progress
- Before/after risk scores
- Remediation timelines
- Resource allocation
- Success metrics

## Reports and Compliance

### Report Types

#### Executive Summary
- High-level risk overview
- Key metrics and trends
- Business impact analysis
- Strategic recommendations

#### Technical Report
- Detailed vulnerability information
- Technical remediation steps
- Evidence and proof of concept
- Testing methodologies

#### Compliance Report
- Framework adherence status
- Control implementation gaps
- Required remediation actions
- Compliance timeline

#### Trend Analysis
- Risk trends over time
- Vulnerability patterns
- Remediation effectiveness
- Comparative analysis

### Generating Reports

1. Navigate to **"Reports"** section
2. Select report type
3. Configure parameters:
   - **Time Period**: Date range for data
   - **Assets**: Specific systems to include
   - **Findings**: Severity levels to include
   - **Format**: PDF, HTML, CSV, SARIF

4. Click **"Generate Report"**

### Compliance Frameworks

#### OWASP Top 10
- Web application security risks
- Injection vulnerabilities
- Broken authentication
- Sensitive data exposure

#### NIST Cybersecurity Framework
- Identify, Protect, Detect, Respond, Recover
- Risk management approach
- Implementation tiers
- Profile development

#### CIS Controls
- 18 critical security controls
- Implementation groups
- Safeguard recommendations
- Measurement metrics

#### ISO 27001
- Information security management
- Risk assessment requirements
- Control objectives
- Audit compliance

#### PCI DSS
- Payment card data protection
- Network security requirements
- Data protection standards
- Regular testing requirements

## Evidence Management

### Evidence Types

#### Screenshots
- Web application interfaces
- Vulnerability demonstrations
- Configuration screenshots
- Error messages

#### Network Captures
- Packet captures (PCAP files)
- Traffic analysis
- Protocol communications
- Network topology

#### Log Files
- Application logs
- System logs
- Security event logs
- Audit trails

#### Code Snippets
- Vulnerable code samples
- Configuration files
- Scripts and automation
- Documentation

### Accessing Evidence

1. Navigate to finding details
2. Click **"Evidence"** tab
3. Browse available evidence
4. Download or view inline
5. Add annotations if needed

### Evidence Security

#### Encryption
- AES-256 encryption at rest
- Encrypted transmission
- Key management
- Access logging

#### Access Control
- Role-based permissions
- Asset-level restrictions
- Time-based access
- Audit trails

#### Retention
- Configurable retention periods
- Automatic cleanup
- Legal hold capabilities
- Export before deletion

## User Management

### User Roles

#### Administrator
- Full system access
- User management
- System configuration
- Global settings

#### Security Manager
- Asset management
- Scan configuration
- Report generation
- Team oversight

#### Security Analyst
- Finding analysis
- Evidence review
- Status updates
- Report viewing

#### Viewer
- Read-only access
- Dashboard viewing
- Report consumption
- Limited evidence access

### Account Settings

#### Profile Management
- Personal information
- Contact details
- Notification preferences
- Password changes

#### Notification Settings
- Email notifications
- Slack integration
- Webhook endpoints
- Frequency controls

#### API Access
- API key generation
- Access permissions
- Rate limiting
- Usage monitoring

## Troubleshooting

### Common Issues

#### Scan Failures
**Problem**: Scans fail to complete
**Solutions**:
- Check asset connectivity
- Verify credentials
- Review firewall rules
- Contact support

#### Missing Findings
**Problem**: Expected vulnerabilities not found
**Solutions**:
- Increase scan depth
- Check scan configuration
- Verify asset accessibility
- Review scanner capabilities

#### Performance Issues
**Problem**: Slow dashboard loading
**Solutions**:
- Clear browser cache
- Check network connectivity
- Reduce data range
- Contact administrator

#### Access Denied
**Problem**: Cannot access certain features
**Solutions**:
- Check user permissions
- Contact administrator
- Verify role assignments
- Review access policies

### Getting Help

#### Documentation
- User guides and tutorials
- API documentation
- Video training materials
- Best practices guides

#### Support Channels
- Help desk ticketing system
- Live chat support
- Email support
- Phone support (critical issues)

#### Community Resources
- User forums
- Knowledge base
- Community wikis
- Training webinars

### Contact Information

- **Support Email**: support@sentinel-ai.com
- **Emergency**: +1-555-SENTINEL
- **Documentation**: https://docs.sentinel-ai.com
- **Community**: https://community.sentinel-ai.com

## Best Practices

### Asset Management
1. Keep asset inventory up to date
2. Use descriptive names and tags
3. Set appropriate business criticality
4. Document authentication details

### Scanning Strategy
1. Start with quick scans for new assets
2. Schedule regular deep scans
3. Monitor scan performance
4. Review and update configurations

### Finding Workflow
1. Triage new findings promptly
2. Assign owners for remediation
3. Track progress regularly
4. Verify fixes with rescans

### Risk Management
1. Focus on highest risk items first
2. Consider business context
3. Track remediation progress
4. Review risk trends regularly

### Compliance
1. Map findings to frameworks
2. Generate regular compliance reports
3. Track remediation progress
4. Prepare for audits

This user guide provides comprehensive information for effectively using Sentinel.AI to improve your organization's security posture.