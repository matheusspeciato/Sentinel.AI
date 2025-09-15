#!/usr/bin/env python3
"""
Sentinel.AI Automated Compliance Assessment Tool

This tool provides automated compliance assessment capabilities against
multiple security frameworks with detailed gap analysis and reporting.

Features:
- Automated finding-to-control mapping
- Multi-framework compliance assessment
- Gap analysis and remediation planning
- Compliance scoring and trending
- Export capabilities for reporting

Usage:
    python compliance_assessment.py --framework owasp_top10 --findings findings.json --asset web-app-1
    python compliance_assessment.py --batch-assess --config assessment_config.json
    python compliance_assessment.py --generate-report --assessment-id <id>

Author: Sentinel.AI Security Team
Version: 1.0.0
"""

import json
import argparse
import sys
import logging
from pathlib import Path
from datetime import datetime, timezone
from typing import Dict, List, Optional
import uuid

# Import the compliance manager
from compliance_manager import ComplianceFrameworkManager, FrameworkType, ComplianceStatus

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

class ComplianceAssessmentTool:
    """Automated compliance assessment tool"""
    
    def __init__(self, data_dir: str = "data"):
        """Initialize the assessment tool"""
        self.data_dir = Path(data_dir)
        self.data_dir.mkdir(exist_ok=True)
        
        # Initialize compliance manager
        self.compliance_manager = ComplianceFrameworkManager()
        
        # Load custom frameworks if they exist
        self._load_custom_frameworks()
        
        logger.info("Compliance Assessment Tool initialized")
    
    def _load_custom_frameworks(self):
        """Load custom frameworks from the frameworks directory"""
        frameworks_dir = Path("frameworks")
        if frameworks_dir.exists():
            for framework_file in frameworks_dir.glob("*.json"):
                try:
                    self.compliance_manager.load_custom_framework(str(framework_file))
                    logger.info(f"Loaded custom framework from {framework_file}")
                except Exception as e:
                    logger.warning(f"Failed to load framework {framework_file}: {e}")
    
    def load_findings_from_file(self, findings_file: str) -> List[Dict]:
        """Load security findings from JSON file"""
        try:
            with open(findings_file, 'r') as f:
                findings_data = json.load(f)
            
            # Handle different file formats
            if isinstance(findings_data, list):
                findings = findings_data
            elif isinstance(findings_data, dict):
                if 'findings' in findings_data:
                    findings = findings_data['findings']
                elif 'results' in findings_data:
                    findings = findings_data['results']
                else:
                    findings = [findings_data]
            else:
                raise ValueError("Invalid findings file format")
            
            logger.info(f"Loaded {len(findings)} findings from {findings_file}")
            return findings
            
        except Exception as e:
            logger.error(f"Failed to load findings from {findings_file}: {e}")
            raise
    
    def assess_single_framework(self, framework: str, asset_id: str, findings: List[Dict]) -> Dict:
        """Perform compliance assessment against a single framework"""
        try:
            # Perform assessment
            assessment = self.compliance_manager.assess_compliance(
                framework, asset_id, findings
            )
            
            # Generate detailed report
            report = self.compliance_manager.generate_compliance_report(
                assessment.assessment_id
            )
            
            # Save assessment data
            self._save_assessment_data(assessment.assessment_id, report)
            
            logger.info(f"Completed assessment {assessment.assessment_id} for framework {framework}")
            return report
            
        except Exception as e:
            logger.error(f"Assessment failed for framework {framework}: {e}")
            raise
    
    def assess_multiple_frameworks(self, asset_id: str, findings: List[Dict], 
                                 frameworks: Optional[List[str]] = None) -> Dict:
        """Perform compliance assessment against multiple frameworks"""
        if frameworks is None:
            frameworks = list(self.compliance_manager.frameworks.keys())
        
        results = {}
        summary = {
            'asset_id': asset_id,
            'assessment_date': datetime.now(timezone.utc).isoformat(),
            'frameworks_assessed': len(frameworks),
            'total_findings': len(findings),
            'framework_results': {}
        }
        
        for framework in frameworks:
            try:
                logger.info(f"Assessing compliance against {framework}")
                report = self.assess_single_framework(framework, asset_id, findings)
                
                results[framework] = report
                summary['framework_results'][framework] = {
                    'score': report['assessment_summary']['score'],
                    'status': report['assessment_summary']['status'],
                    'gaps': len(report['gap_analysis']),
                    'recommendations': len(report['recommendations'])
                }
                
            except Exception as e:
                logger.error(f"Failed assessment for {framework}: {e}")
                summary['framework_results'][framework] = {
                    'error': str(e),
                    'status': 'failed'
                }
        
        # Calculate overall compliance score
        valid_scores = [
            result['score'] for result in summary['framework_results'].values()
            if 'score' in result
        ]
        summary['overall_score'] = sum(valid_scores) / len(valid_scores) if valid_scores else 0
        summary['successful_assessments'] = len(valid_scores)
        
        # Save multi-framework report
        multi_report = {
            'summary': summary,
            'detailed_results': results
        }
        
        report_id = str(uuid.uuid4())
        self._save_multi_framework_report(report_id, multi_report)
        
        return multi_report
    
    def batch_assessment(self, config_file: str) -> Dict:
        """Perform batch assessment based on configuration file"""
        try:
            with open(config_file, 'r') as f:
                config = json.load(f)
            
            batch_results = {
                'batch_id': str(uuid.uuid4()),
                'started_at': datetime.now(timezone.utc).isoformat(),
                'config': config,
                'results': {}
            }
            
            # Process each asset in the configuration
            for asset_config in config.get('assets', []):
                asset_id = asset_config['asset_id']
                findings_file = asset_config['findings_file']
                frameworks = asset_config.get('frameworks', list(self.compliance_manager.frameworks.keys()))
                
                logger.info(f"Processing asset {asset_id}")
                
                try:
                    # Load findings
                    findings = self.load_findings_from_file(findings_file)
                    
                    # Perform assessment
                    result = self.assess_multiple_frameworks(asset_id, findings, frameworks)
                    batch_results['results'][asset_id] = result
                    
                except Exception as e:
                    logger.error(f"Failed to process asset {asset_id}: {e}")
                    batch_results['results'][asset_id] = {'error': str(e)}
            
            batch_results['completed_at'] = datetime.now(timezone.utc).isoformat()
            
            # Save batch results
            self._save_batch_results(batch_results['batch_id'], batch_results)
            
            return batch_results
            
        except Exception as e:
            logger.error(f"Batch assessment failed: {e}")
            raise
    
    def generate_compliance_dashboard_data(self) -> Dict:
        """Generate data for compliance dashboard"""
        dashboard_data = {
            'generated_at': datetime.now(timezone.utc).isoformat(),
            'frameworks': {},
            'recent_assessments': [],
            'compliance_trends': {},
            'gap_analysis': {}
        }
        
        # Framework information
        for framework_name, controls in self.compliance_manager.frameworks.items():
            dashboard_data['frameworks'][framework_name] = {
                'total_controls': len(controls),
                'categories': list(set(control.category for control in controls.values())),
                'risk_levels': {
                    'high': len([c for c in controls.values() if c.risk_level == 'high']),
                    'medium': len([c for c in controls.values() if c.risk_level == 'medium']),
                    'low': len([c for c in controls.values() if c.risk_level == 'low'])
                }
            }
        
        # Recent assessments (last 10)
        recent_assessments = sorted(
            self.compliance_manager.assessments,
            key=lambda x: x.assessment_date,
            reverse=True
        )[:10]
        
        for assessment in recent_assessments:
            dashboard_data['recent_assessments'].append({
                'assessment_id': assessment.assessment_id,
                'framework': assessment.framework,
                'asset_id': assessment.asset_id,
                'score': assessment.score,
                'status': assessment.status.value,
                'date': assessment.assessment_date.isoformat()
            })
        
        # Compliance trends by framework
        for framework_name in self.compliance_manager.frameworks.keys():
            framework_assessments = [
                a for a in self.compliance_manager.assessments
                if a.framework == framework_name
            ]
            
            if framework_assessments:
                scores = [a.score for a in framework_assessments]
                dashboard_data['compliance_trends'][framework_name] = {
                    'average_score': sum(scores) / len(scores),
                    'latest_score': framework_assessments[-1].score if framework_assessments else 0,
                    'assessment_count': len(framework_assessments),
                    'trend': 'improving' if len(scores) > 1 and scores[-1] > scores[-2] else 'stable'
                }
        
        return dashboard_data
    
    def export_assessment_report(self, assessment_id: str, format: str = "json") -> str:
        """Export assessment report in specified format"""
        # Find assessment
        assessment = next(
            (a for a in self.compliance_manager.assessments if a.assessment_id == assessment_id),
            None
        )
        
        if not assessment:
            raise ValueError(f"Assessment {assessment_id} not found")
        
        # Generate report
        report = self.compliance_manager.generate_compliance_report(assessment_id)
        
        if format.lower() == "json":
            return json.dumps(report, default=str, indent=2)
        elif format.lower() == "html":
            return self._generate_html_report(report)
        elif format.lower() == "csv":
            return self._generate_csv_report(report)
        else:
            raise ValueError(f"Format {format} not supported")
    
    def _generate_html_report(self, report: Dict) -> str:
        """Generate HTML compliance report"""
        html_template = """
<!DOCTYPE html>
<html>
<head>
    <title>Compliance Assessment Report</title>
    <style>
        body { font-family: Arial, sans-serif; margin: 40px; }
        .header { background-color: #f4f4f4; padding: 20px; border-radius: 5px; }
        .score { font-size: 24px; font-weight: bold; color: #2196F3; }
        .status { padding: 5px 10px; border-radius: 3px; color: white; }
        .compliant { background-color: #4CAF50; }
        .partially-compliant { background-color: #FF9800; }
        .non-compliant { background-color: #F44336; }
        .gap { margin: 10px 0; padding: 10px; border-left: 3px solid #F44336; background-color: #ffeaea; }
        .recommendation { margin: 5px 0; padding: 8px; background-color: #e3f2fd; border-radius: 3px; }
        table { width: 100%; border-collapse: collapse; margin: 20px 0; }
        th, td { border: 1px solid #ddd; padding: 12px; text-align: left; }
        th { background-color: #f2f2f2; }
    </style>
</head>
<body>
    <div class="header">
        <h1>Compliance Assessment Report</h1>
        <p><strong>Framework:</strong> {framework}</p>
        <p><strong>Asset:</strong> {asset_id}</p>
        <p><strong>Assessment Date:</strong> {assessment_date}</p>
        <p><strong>Score:</strong> <span class="score">{score:.1f}%</span></p>
        <p><strong>Status:</strong> <span class="status {status_class}">{status}</span></p>
    </div>
    
    <h2>Assessment Summary</h2>
    <table>
        <tr><th>Metric</th><th>Value</th></tr>
        <tr><td>Total Controls</td><td>{total_controls}</td></tr>
        <tr><td>Compliant Controls</td><td>{compliant_controls}</td></tr>
        <tr><td>Non-Compliant Controls</td><td>{non_compliant_controls}</td></tr>
        <tr><td>Findings</td><td>{findings_count}</td></tr>
    </table>
    
    <h2>Gap Analysis</h2>
    {gap_analysis_html}
    
    <h2>Recommendations</h2>
    {recommendations_html}
    
    <h2>Category Summary</h2>
    <table>
        <tr><th>Category</th><th>Total</th><th>Compliant</th><th>Non-Compliant</th><th>Score</th></tr>
        {category_summary_html}
    </table>
</body>
</html>
        """
        
        # Prepare data
        summary = report['assessment_summary']
        status_class = summary['status'].replace('_', '-')
        
        # Generate gap analysis HTML
        gap_html = ""
        for gap in report['gap_analysis']:
            gap_html += f"""
            <div class="gap">
                <h4>{gap['control_id']}: {gap['title']}</h4>
                <p><strong>Category:</strong> {gap['category']}</p>
                <p><strong>Risk Level:</strong> {gap['risk_level']}</p>
                <p>{gap['description']}</p>
            </div>
            """
        
        # Generate recommendations HTML
        rec_html = ""
        for rec in report['recommendations']:
            rec_html += f'<div class="recommendation">{rec}</div>'
        
        # Generate category summary HTML
        cat_html = ""
        for category, data in report['category_summary'].items():
            cat_html += f"""
            <tr>
                <td>{category}</td>
                <td>{data['total']}</td>
                <td>{data['compliant']}</td>
                <td>{data['non_compliant']}</td>
                <td>{data['score']:.1f}%</td>
            </tr>
            """
        
        # Fill template
        html_report = html_template.format(
            framework=summary['framework'],
            asset_id=summary['asset_id'],
            assessment_date=summary['assessment_date'][:10],
            score=summary['score'],
            status=summary['status'].replace('_', ' ').title(),
            status_class=status_class,
            total_controls=summary['total_controls'],
            compliant_controls=summary['compliant_controls'],
            non_compliant_controls=summary['non_compliant_controls'],
            findings_count=len(summary['findings']),
            gap_analysis_html=gap_html,
            recommendations_html=rec_html,
            category_summary_html=cat_html
        )
        
        return html_report
    
    def _generate_csv_report(self, report: Dict) -> str:
        """Generate CSV compliance report"""
        import csv
        import io
        
        output = io.StringIO()
        writer = csv.writer(output)
        
        # Write header
        writer.writerow(['Control ID', 'Title', 'Category', 'Risk Level', 'Status', 'Description'])
        
        # Write gap analysis
        for gap in report['gap_analysis']:
            writer.writerow([
                gap['control_id'],
                gap['title'],
                gap['category'],
                gap['risk_level'],
                'Non-Compliant',
                gap['description']
            ])
        
        return output.getvalue()
    
    def _save_assessment_data(self, assessment_id: str, report: Dict):
        """Save assessment data to file"""
        assessment_file = self.data_dir / f"assessment_{assessment_id}.json"
        with open(assessment_file, 'w') as f:
            json.dump(report, f, default=str, indent=2)
        logger.info(f"Saved assessment data to {assessment_file}")
    
    def _save_multi_framework_report(self, report_id: str, report: Dict):
        """Save multi-framework report to file"""
        report_file = self.data_dir / f"multi_framework_{report_id}.json"
        with open(report_file, 'w') as f:
            json.dump(report, f, default=str, indent=2)
        logger.info(f"Saved multi-framework report to {report_file}")
    
    def _save_batch_results(self, batch_id: str, results: Dict):
        """Save batch assessment results to file"""
        batch_file = self.data_dir / f"batch_{batch_id}.json"
        with open(batch_file, 'w') as f:
            json.dump(results, f, default=str, indent=2)
        logger.info(f"Saved batch results to {batch_file}")

def main():
    """Main CLI function"""
    parser = argparse.ArgumentParser(description="Sentinel.AI Compliance Assessment Tool")
    
    # Subcommands
    subparsers = parser.add_subparsers(dest='command', help='Available commands')
    
    # Single assessment
    assess_parser = subparsers.add_parser('assess', help='Perform compliance assessment')
    assess_parser.add_argument('--framework', required=True, help='Framework to assess against')
    assess_parser.add_argument('--findings', required=True, help='JSON file containing findings')
    assess_parser.add_argument('--asset-id', required=True, help='Asset identifier')
    assess_parser.add_argument('--output', help='Output file for report')
    assess_parser.add_argument('--format', choices=['json', 'html', 'csv'], default='json', help='Output format')
    
    # Multi-framework assessment
    multi_parser = subparsers.add_parser('multi-assess', help='Assess against multiple frameworks')
    multi_parser.add_argument('--findings', required=True, help='JSON file containing findings')
    multi_parser.add_argument('--asset-id', required=True, help='Asset identifier')
    multi_parser.add_argument('--frameworks', nargs='+', help='Frameworks to assess against')
    multi_parser.add_argument('--output', help='Output file for report')
    
    # Batch assessment
    batch_parser = subparsers.add_parser('batch', help='Perform batch assessment')
    batch_parser.add_argument('--config', required=True, help='Batch configuration file')
    batch_parser.add_argument('--output', help='Output file for results')
    
    # Generate report
    report_parser = subparsers.add_parser('report', help='Generate assessment report')
    report_parser.add_argument('--assessment-id', required=True, help='Assessment ID')
    report_parser.add_argument('--format', choices=['json', 'html', 'csv'], default='json', help='Output format')
    report_parser.add_argument('--output', help='Output file')
    
    # Dashboard data
    dashboard_parser = subparsers.add_parser('dashboard', help='Generate dashboard data')
    dashboard_parser.add_argument('--output', help='Output file for dashboard data')
    
    # List frameworks
    list_parser = subparsers.add_parser('list-frameworks', help='List available frameworks')
    
    args = parser.parse_args()
    
    if not args.command:
        parser.print_help()
        return
    
    # Initialize tool
    tool = ComplianceAssessmentTool()
    
    try:
        if args.command == 'assess':
            # Single framework assessment
            findings = tool.load_findings_from_file(args.findings)
            report = tool.assess_single_framework(args.framework, args.asset_id, findings)
            
            if args.output:
                with open(args.output, 'w') as f:
                    if args.format == 'json':
                        json.dump(report, f, default=str, indent=2)
                    else:
                        # Get assessment ID from report and export
                        assessment_id = report['assessment_summary']['assessment_id']
                        content = tool.export_assessment_report(assessment_id, args.format)
                        f.write(content)
                print(f"Assessment completed. Report saved to {args.output}")
            else:
                print(json.dumps(report, default=str, indent=2))
        
        elif args.command == 'multi-assess':
            # Multi-framework assessment
            findings = tool.load_findings_from_file(args.findings)
            report = tool.assess_multiple_frameworks(args.asset_id, findings, args.frameworks)
            
            if args.output:
                with open(args.output, 'w') as f:
                    json.dump(report, f, default=str, indent=2)
                print(f"Multi-framework assessment completed. Report saved to {args.output}")
            else:
                print(json.dumps(report, default=str, indent=2))
        
        elif args.command == 'batch':
            # Batch assessment
            results = tool.batch_assessment(args.config)
            
            if args.output:
                with open(args.output, 'w') as f:
                    json.dump(results, f, default=str, indent=2)
                print(f"Batch assessment completed. Results saved to {args.output}")
            else:
                print(json.dumps(results, default=str, indent=2))
        
        elif args.command == 'report':
            # Generate report
            content = tool.export_assessment_report(args.assessment_id, args.format)
            
            if args.output:
                with open(args.output, 'w') as f:
                    f.write(content)
                print(f"Report generated and saved to {args.output}")
            else:
                print(content)
        
        elif args.command == 'dashboard':
            # Generate dashboard data
            data = tool.generate_compliance_dashboard_data()
            
            if args.output:
                with open(args.output, 'w') as f:
                    json.dump(data, f, default=str, indent=2)
                print(f"Dashboard data saved to {args.output}")
            else:
                print(json.dumps(data, default=str, indent=2))
        
        elif args.command == 'list-frameworks':
            # List available frameworks
            print("Available Compliance Frameworks:")
            print("=" * 40)
            for framework_name, controls in tool.compliance_manager.frameworks.items():
                print(f"• {framework_name}: {len(controls)} controls")
            print()
    
    except Exception as e:
        logger.error(f"Command failed: {e}")
        sys.exit(1)

if __name__ == "__main__":
    main()