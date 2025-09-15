"""
Sentinel.AI Reports Module

Comprehensive reporting engine for security findings with support for
multiple formats (PDF, HTML, SARIF, CSV, JSON) and compliance frameworks.
"""

import os
import json
import csv
from typing import Dict, List, Any, Optional
from datetime import datetime, timezone
from pathlib import Path
import logging

# PDF generation
from reportlab.lib.pagesizes import letter, A4
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib import colors
from reportlab.lib.units import inch
from reportlab.graphics.shapes import Drawing
from reportlab.graphics.charts.piecharts import Pie
from reportlab.graphics.charts.barcharts import VerticalBarChart

# HTML generation
from jinja2 import Environment, FileSystemLoader
import weasyprint

logger = logging.getLogger(__name__)


class ReportGenerator:
    """Main report generator class with support for multiple formats."""
    
    def __init__(self, output_dir: str = "reports/output"):
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.templates_dir = Path("reports/templates")
        
        # Initialize Jinja2 environment for HTML templates
        self.jinja_env = Environment(
            loader=FileSystemLoader(str(self.templates_dir)),
            autoescape=True
        )
        
        # PDF styles
        self.styles = getSampleStyleSheet()
        self._setup_custom_styles()
    
    def _setup_custom_styles(self):
        """Setup custom PDF styles."""
        # Executive summary style
        self.styles.add(ParagraphStyle(
            name='ExecutiveTitle',
            parent=self.styles['Title'],
            fontSize=24,
            textColor=colors.darkblue,
            spaceAfter=30
        ))
        
        # Risk level styles
        self.styles.add(ParagraphStyle(
            name='Critical',
            parent=self.styles['Normal'],
            textColor=colors.red,
            fontName='Helvetica-Bold'
        ))
        
        self.styles.add(ParagraphStyle(
            name='High',
            parent=self.styles['Normal'],
            textColor=colors.orange,
            fontName='Helvetica-Bold'
        ))
        
        self.styles.add(ParagraphStyle(
            name='Medium',
            parent=self.styles['Normal'],
            textColor=colors.yellow,
            fontName='Helvetica-Bold'
        ))
        
        self.styles.add(ParagraphStyle(
            name='Low',
            parent=self.styles['Normal'],
            textColor=colors.green,
            fontName='Helvetica-Bold'
        ))
    
    def generate_executive_report(self, scan_data: Dict[str, Any], format: str = "pdf") -> str:
        """Generate executive summary report."""
        
        if format.lower() == "pdf":
            return self._generate_executive_pdf(scan_data)
        elif format.lower() == "html":
            return self._generate_executive_html(scan_data)
        else:
            raise ValueError(f"Unsupported format: {format}")
    
    def _generate_executive_pdf(self, scan_data: Dict[str, Any]) -> str:
        """Generate executive summary in PDF format."""
        
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        filename = f"executive_summary_{timestamp}.pdf"
        filepath = self.output_dir / filename
        
        doc = SimpleDocTemplate(str(filepath), pagesize=A4)
        story = []
        
        # Title
        story.append(Paragraph("Sentinel.AI - Executive Security Report", self.styles['ExecutiveTitle']))
        story.append(Spacer(1, 12))
        
        # Scan metadata
        story.append(Paragraph("Scan Information", self.styles['Heading1']))
        story.append(Paragraph(f"<b>Target:</b> {scan_data.get('target', 'N/A')}", self.styles['Normal']))
        story.append(Paragraph(f"<b>Scan Date:</b> {scan_data.get('scan_date', datetime.now().isoformat())}", self.styles['Normal']))
        story.append(Paragraph(f"<b>Asset Type:</b> {scan_data.get('asset_type', 'N/A')}", self.styles['Normal']))
        story.append(Spacer(1, 20))
        
        # Executive summary
        findings = scan_data.get('findings', [])
        risk_summary = self._calculate_risk_summary(findings)
        
        story.append(Paragraph("Executive Summary", self.styles['Heading1']))
        
        summary_text = f"""
        This security assessment identified <b>{len(findings)} security findings</b> across the target system.
        The risk distribution shows <b>{risk_summary['critical']} critical</b>, 
        <b>{risk_summary['high']} high</b>, <b>{risk_summary['medium']} medium</b>, 
        and <b>{risk_summary['low']} low</b> risk issues.
        """
        story.append(Paragraph(summary_text, self.styles['Normal']))
        story.append(Spacer(1, 20))
        
        # Risk distribution chart
        story.append(self._create_risk_chart(risk_summary))
        story.append(Spacer(1, 20))
        
        # Top critical findings
        critical_findings = [f for f in findings if f.get('risk_level') == 'critical'][:5]
        if critical_findings:
            story.append(Paragraph("Top Critical Findings", self.styles['Heading1']))
            
            for i, finding in enumerate(critical_findings, 1):
                story.append(Paragraph(f"{i}. {finding.get('title', 'Unknown Finding')}", self.styles['Critical']))
                story.append(Paragraph(f"   {finding.get('description', 'No description available')[:200]}...", self.styles['Normal']))
                story.append(Spacer(1, 10))
        
        # Recommendations
        story.append(PageBreak())
        story.append(Paragraph("Recommendations", self.styles['Heading1']))
        
        recommendations = self._generate_recommendations(risk_summary, findings)
        for rec in recommendations:
            story.append(Paragraph(f"• {rec}", self.styles['Normal']))
            story.append(Spacer(1, 5))
        
        # Compliance status
        compliance_data = scan_data.get('compliance', {})
        if compliance_data:
            story.append(Spacer(1, 20))
            story.append(Paragraph("Compliance Status", self.styles['Heading1']))
            
            for framework, status in compliance_data.items():
                story.append(Paragraph(f"<b>{framework}:</b> {status.get('score', 'N/A')}% compliant", self.styles['Normal']))
        
        doc.build(story)
        logger.info(f"Executive PDF report generated: {filepath}")
        return str(filepath)
    
    def _generate_executive_html(self, scan_data: Dict[str, Any]) -> str:
        """Generate executive summary in HTML format."""
        
        template = self.jinja_env.get_template('executive_summary.html')
        
        findings = scan_data.get('findings', [])
        risk_summary = self._calculate_risk_summary(findings)
        
        context = {
            'scan_data': scan_data,
            'risk_summary': risk_summary,
            'findings': findings,
            'critical_findings': [f for f in findings if f.get('risk_level') == 'critical'][:10],
            'recommendations': self._generate_recommendations(risk_summary, findings),
            'timestamp': datetime.now().isoformat(),
            'total_findings': len(findings)
        }
        
        html_content = template.render(context)
        
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        filename = f"executive_summary_{timestamp}.html"
        filepath = self.output_dir / filename
        
        with open(filepath, 'w', encoding='utf-8') as f:
            f.write(html_content)
        
        logger.info(f"Executive HTML report generated: {filepath}")
        return str(filepath)
    
    def generate_technical_report(self, scan_data: Dict[str, Any], format: str = "html") -> str:
        """Generate detailed technical report."""
        
        if format.lower() == "html":
            return self._generate_technical_html(scan_data)
        elif format.lower() == "pdf":
            return self._generate_technical_pdf(scan_data)
        else:
            raise ValueError(f"Unsupported format: {format}")
    
    def _generate_technical_html(self, scan_data: Dict[str, Any]) -> str:
        """Generate detailed technical report in HTML format."""
        
        template = self.jinja_env.get_template('technical_report.html')
        
        findings = scan_data.get('findings', [])
        findings_by_category = self._group_findings_by_category(findings)
        
        context = {
            'scan_data': scan_data,
            'findings': findings,
            'findings_by_category': findings_by_category,
            'risk_summary': self._calculate_risk_summary(findings),
            'scan_metadata': self._extract_scan_metadata(scan_data),
            'timestamp': datetime.now().isoformat()
        }
        
        html_content = template.render(context)
        
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        filename = f"technical_report_{timestamp}.html"
        filepath = self.output_dir / filename
        
        with open(filepath, 'w', encoding='utf-8') as f:
            f.write(html_content)
        
        logger.info(f"Technical HTML report generated: {filepath}")
        return str(filepath)
    
    def generate_sarif_report(self, scan_data: Dict[str, Any]) -> str:
        """Generate SARIF format report for tool interoperability."""
        
        sarif_report = {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "Sentinel.AI",
                            "version": "1.0.0",
                            "informationUri": "https://sentinel.ai",
                            "rules": self._generate_sarif_rules(scan_data.get('findings', []))
                        }
                    },
                    "results": self._convert_findings_to_sarif(scan_data.get('findings', [])),
                    "invocations": [
                        {
                            "startTimeUtc": scan_data.get('scan_date', datetime.now(timezone.utc).isoformat()),
                            "endTimeUtc": datetime.now(timezone.utc).isoformat(),
                            "executionSuccessful": True
                        }
                    ]
                }
            ]
        }
        
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        filename = f"security_findings_{timestamp}.sarif"
        filepath = self.output_dir / filename
        
        with open(filepath, 'w', encoding='utf-8') as f:
            json.dump(sarif_report, f, indent=2)
        
        logger.info(f"SARIF report generated: {filepath}")
        return str(filepath)
    
    def generate_csv_export(self, scan_data: Dict[str, Any]) -> str:
        """Generate CSV export of findings."""
        
        findings = scan_data.get('findings', [])
        
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        filename = f"findings_export_{timestamp}.csv"
        filepath = self.output_dir / filename
        
        with open(filepath, 'w', newline='', encoding='utf-8') as f:
            if not findings:
                f.write("No findings to export\n")
                return str(filepath)
            
            fieldnames = [
                'title', 'description', 'risk_level', 'category',
                'cvss_score', 'cwe_id', 'location', 'evidence',
                'recommendation', 'scan_date'
            ]
            
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()
            
            for finding in findings:
                writer.writerow({
                    'title': finding.get('title', ''),
                    'description': finding.get('description', ''),
                    'risk_level': finding.get('risk_level', ''),
                    'category': finding.get('category', ''),
                    'cvss_score': finding.get('cvss_score', ''),
                    'cwe_id': finding.get('cwe_id', ''),
                    'location': finding.get('location', ''),
                    'evidence': str(finding.get('evidence', '')),
                    'recommendation': finding.get('recommendation', ''),
                    'scan_date': scan_data.get('scan_date', '')
                })
        
        logger.info(f"CSV export generated: {filepath}")
        return str(filepath)
    
    def generate_compliance_report(self, scan_data: Dict[str, Any], framework: str = "all") -> str:
        """Generate compliance mapping report."""
        
        findings = scan_data.get('findings', [])
        compliance_mapping = self._map_findings_to_compliance(findings, framework)
        
        template = self.jinja_env.get_template('compliance_report.html')
        
        context = {
            'scan_data': scan_data,
            'framework': framework,
            'compliance_mapping': compliance_mapping,
            'compliance_score': self._calculate_compliance_score(compliance_mapping),
            'timestamp': datetime.now().isoformat()
        }
        
        html_content = template.render(context)
        
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        filename = f"compliance_report_{framework}_{timestamp}.html"
        filepath = self.output_dir / filename
        
        with open(filepath, 'w', encoding='utf-8') as f:
            f.write(html_content)
        
        logger.info(f"Compliance report generated: {filepath}")
        return str(filepath)
    
    def _calculate_risk_summary(self, findings: List[Dict[str, Any]]) -> Dict[str, int]:
        """Calculate risk distribution summary."""
        summary = {'critical': 0, 'high': 0, 'medium': 0, 'low': 0}
        
        for finding in findings:
            risk_level = finding.get('risk_level', '').lower()
            if risk_level in summary:
                summary[risk_level] += 1
        
        return summary
    
    def _group_findings_by_category(self, findings: List[Dict[str, Any]]) -> Dict[str, List[Dict[str, Any]]]:
        """Group findings by category."""
        grouped = {}
        
        for finding in findings:
            category = finding.get('category', 'Other')
            if category not in grouped:
                grouped[category] = []
            grouped[category].append(finding)
        
        return grouped
    
    def _extract_scan_metadata(self, scan_data: Dict[str, Any]) -> Dict[str, Any]:
        """Extract scan metadata for reporting."""
        return {
            'target': scan_data.get('target', 'N/A'),
            'asset_type': scan_data.get('asset_type', 'N/A'),
            'scan_date': scan_data.get('scan_date', datetime.now().isoformat()),
            'scanner_version': scan_data.get('scanner_version', '1.0.0'),
            'scan_duration': scan_data.get('scan_duration', 'N/A')
        }
    
    def _generate_recommendations(self, risk_summary: Dict[str, int], findings: List[Dict[str, Any]]) -> List[str]:
        """Generate actionable recommendations based on findings."""
        recommendations = []
        
        if risk_summary['critical'] > 0:
            recommendations.append("Immediately address all critical vulnerabilities as they pose severe security risks")
        
        if risk_summary['high'] > 0:
            recommendations.append("Prioritize high-risk findings for remediation within the next sprint")
        
        if risk_summary['medium'] > 0:
            recommendations.append("Schedule medium-risk findings for resolution within the next month")
        
        # Category-specific recommendations
        categories = self._group_findings_by_category(findings)
        
        if 'Web Application' in categories:
            recommendations.append("Implement secure coding practices and input validation for web applications")
        
        if 'Network' in categories:
            recommendations.append("Review network segmentation and firewall configurations")
        
        if 'Configuration' in categories:
            recommendations.append("Establish security configuration baselines and regular compliance checks")
        
        recommendations.append("Implement regular security scanning as part of CI/CD pipeline")
        recommendations.append("Provide security training for development and operations teams")
        
        return recommendations
    
    def _create_risk_chart(self, risk_summary: Dict[str, int]) -> Drawing:
        """Create risk distribution pie chart for PDF."""
        drawing = Drawing(400, 200)
        
        pie = Pie()
        pie.x = 50
        pie.y = 50
        pie.width = 150
        pie.height = 150
        
        labels = []
        data = []
        colors_list = []
        
        if risk_summary['critical'] > 0:
            labels.append(f"Critical ({risk_summary['critical']})")
            data.append(risk_summary['critical'])
            colors_list.append(colors.red)
        
        if risk_summary['high'] > 0:
            labels.append(f"High ({risk_summary['high']})")
            data.append(risk_summary['high'])
            colors_list.append(colors.orange)
        
        if risk_summary['medium'] > 0:
            labels.append(f"Medium ({risk_summary['medium']})")
            data.append(risk_summary['medium'])
            colors_list.append(colors.yellow)
        
        if risk_summary['low'] > 0:
            labels.append(f"Low ({risk_summary['low']})")
            data.append(risk_summary['low'])
            colors_list.append(colors.green)
        
        pie.data = data
        pie.labels = labels
        pie.slices.strokeColor = colors.white
        pie.slices.strokeWidth = 1
        
        for i, color in enumerate(colors_list):
            pie.slices[i].fillColor = color
        
        drawing.add(pie)
        return drawing
    
    def _convert_findings_to_sarif(self, findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Convert findings to SARIF result format."""
        sarif_results = []
        
        for finding in findings:
            result = {
                "ruleId": finding.get('rule_id', finding.get('cwe_id', 'unknown')),
                "level": self._map_risk_to_sarif_level(finding.get('risk_level', 'medium')),
                "message": {
                    "text": finding.get('description', 'No description available')
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {
                                "uri": finding.get('location', 'unknown')
                            }
                        }
                    }
                ]
            }
            
            if finding.get('cvss_score'):
                result["properties"] = {
                    "cvssScore": finding['cvss_score']
                }
            
            sarif_results.append(result)
        
        return sarif_results
    
    def _generate_sarif_rules(self, findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Generate SARIF rules from findings."""
        rules_dict = {}
        
        for finding in findings:
            rule_id = finding.get('rule_id', finding.get('cwe_id', 'unknown'))
            if rule_id not in rules_dict:
                rules_dict[rule_id] = {
                    "id": rule_id,
                    "name": finding.get('title', 'Unknown Rule'),
                    "shortDescription": {
                        "text": finding.get('title', 'Unknown vulnerability')
                    },
                    "fullDescription": {
                        "text": finding.get('description', 'No description available')
                    }
                }
        
        return list(rules_dict.values())
    
    def _map_risk_to_sarif_level(self, risk_level: str) -> str:
        """Map risk level to SARIF level."""
        mapping = {
            'critical': 'error',
            'high': 'error',
            'medium': 'warning',
            'low': 'note'
        }
        return mapping.get(risk_level.lower(), 'warning')
    
    def _map_findings_to_compliance(self, findings: List[Dict[str, Any]], framework: str) -> Dict[str, Any]:
        """Map findings to compliance frameworks."""
        # This would contain detailed mapping logic for each framework
        # For now, returning a simplified structure
        
        frameworks = {
            'owasp_top10': {
                'A01:2021 – Broken Access Control': [],
                'A02:2021 – Cryptographic Failures': [],
                'A03:2021 – Injection': [],
                'A04:2021 – Insecure Design': [],
                'A05:2021 – Security Misconfiguration': [],
                'A06:2021 – Vulnerable and Outdated Components': [],
                'A07:2021 – Identification and Authentication Failures': [],
                'A08:2021 – Software and Data Integrity Failures': [],
                'A09:2021 – Security Logging and Monitoring Failures': [],
                'A10:2021 – Server-Side Request Forgery': []
            },
            'nist': {
                'Identify': [],
                'Protect': [],
                'Detect': [],
                'Respond': [],
                'Recover': []
            }
        }
        
        if framework == "all":
            return frameworks
        else:
            return frameworks.get(framework, {})
    
    def _calculate_compliance_score(self, compliance_mapping: Dict[str, Any]) -> Dict[str, float]:
        """Calculate compliance scores."""
        scores = {}
        
        for framework, controls in compliance_mapping.items():
            total_controls = len(controls)
            if total_controls == 0:
                scores[framework] = 100.0
            else:
                failed_controls = sum(1 for control, findings in controls.items() if findings)
                scores[framework] = ((total_controls - failed_controls) / total_controls) * 100
        
        return scores


# Factory function for easy usage
def create_report_generator(output_dir: str = "reports/output") -> ReportGenerator:
    """Factory function to create report generator instance."""
    return ReportGenerator(output_dir)