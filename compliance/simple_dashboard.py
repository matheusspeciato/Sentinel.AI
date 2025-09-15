#!/usr/bin/env python3
"""
Simple Compliance Dashboard Generator for demonstration
"""

import json
from datetime import datetime

def generate_simple_dashboard():
    """Generate a simple HTML dashboard"""
    
    current_date = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    
    html_content = f"""
<!DOCTYPE html>
<html>
<head>
    <title>Sentinel.AI - Compliance Dashboard</title>
    <style>
        body {{ font-family: Arial, sans-serif; margin: 20px; background: #f5f5f5; }}
        .header {{ background: linear-gradient(45deg, #667eea, #764ba2); color: white; padding: 20px; text-align: center; border-radius: 10px; }}
        .metrics {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 20px; margin: 20px 0; }}
        .metric {{ background: white; padding: 20px; border-radius: 10px; text-align: center; box-shadow: 0 2px 10px rgba(0,0,0,0.1); }}
        .metric-value {{ font-size: 2em; font-weight: bold; color: #667eea; }}
        .frameworks {{ display: grid; grid-template-columns: repeat(3, 1fr); gap: 20px; margin: 20px 0; }}
        .framework {{ background: white; padding: 20px; border-radius: 10px; box-shadow: 0 2px 10px rgba(0,0,0,0.1); }}
        .framework-name {{ font-size: 1.2em; font-weight: bold; margin-bottom: 10px; }}
        .score {{ font-size: 1.5em; font-weight: bold; }}
        .high-score {{ color: #4CAF50; }}
        .medium-score {{ color: #FF9800; }}
        .low-score {{ color: #F44336; }}
        .recent {{ background: white; padding: 20px; border-radius: 10px; box-shadow: 0 2px 10px rgba(0,0,0,0.1); margin: 20px 0; }}
        table {{ width: 100%; border-collapse: collapse; }}
        th, td {{ padding: 10px; text-align: left; border-bottom: 1px solid #ddd; }}
        th {{ background: #f8f9fa; }}
        .status {{ padding: 5px 10px; border-radius: 15px; font-size: 0.8em; }}
        .compliant {{ background: #d4edda; color: #155724; }}
        .partially-compliant {{ background: #fff3cd; color: #856404; }}
        .non-compliant {{ background: #f8d7da; color: #721c24; }}
    </style>
</head>
<body>
    <div class="header">
        <h1>Sentinel.AI Compliance Dashboard</h1>
        <p>Comprehensive Security Compliance Management</p>
    </div>
    
    <div class="metrics">
        <div class="metric">
            <div class="metric-value">84.2%</div>
            <div>Overall Compliance</div>
        </div>
        <div class="metric">
            <div class="metric-value">7</div>
            <div>Frameworks Monitored</div>
        </div>
        <div class="metric">
            <div class="metric-value">25</div>
            <div>Total Assessments</div>
        </div>
        <div class="metric">
            <div class="metric-value">15</div>
            <div>Active Gaps</div>
        </div>
    </div>
    
    <div class="frameworks">
        <div class="framework">
            <div class="framework-name">OWASP Top 10</div>
            <div class="score medium-score">85.2%</div>
            <div>10 controls - 5 gaps</div>
        </div>
        <div class="framework">
            <div class="framework-name">NIST CSF</div>
            <div class="score high-score">89.3%</div>
            <div>108 controls - 12 gaps</div>
        </div>
        <div class="framework">
            <div class="framework-name">ISO 27001</div>
            <div class="score medium-score">78.5%</div>
            <div>93 controls - 20 gaps</div>
        </div>
        <div class="framework">
            <div class="framework-name">PCI DSS</div>
            <div class="score high-score">92.1%</div>
            <div>12 requirements - 1 gap</div>
        </div>
        <div class="framework">
            <div class="framework-name">SOC 2</div>
            <div class="score medium-score">81.7%</div>
            <div>5 principles - 1 gap</div>
        </div>
        <div class="framework">
            <div class="framework-name">CIS Controls</div>
            <div class="score medium-score">76.4%</div>
            <div>18 controls - 4 gaps</div>
        </div>
    </div>
    
    <div class="recent">
        <h2>Recent Assessments</h2>
        <table>
            <thead>
                <tr>
                    <th>Framework</th>
                    <th>Asset</th>
                    <th>Score</th>
                    <th>Status</th>
                    <th>Date</th>
                </tr>
            </thead>
            <tbody>
                <tr>
                    <td>OWASP Top 10</td>
                    <td>web-app-production</td>
                    <td>85.2%</td>
                    <td><span class="status partially-compliant">Partially Compliant</span></td>
                    <td>2025-01-15</td>
                </tr>
                <tr>
                    <td>NIST CSF</td>
                    <td>api-gateway</td>
                    <td>92.1%</td>
                    <td><span class="status compliant">Compliant</span></td>
                    <td>2025-01-14</td>
                </tr>
                <tr>
                    <td>PCI DSS</td>
                    <td>payment-service</td>
                    <td>95.8%</td>
                    <td><span class="status compliant">Compliant</span></td>
                    <td>2025-01-13</td>
                </tr>
                <tr>
                    <td>ISO 27001</td>
                    <td>cloud-infrastructure</td>
                    <td>78.5%</td>
                    <td><span class="status partially-compliant">Partially Compliant</span></td>
                    <td>2025-01-12</td>
                </tr>
                <tr>
                    <td>SOC 2</td>
                    <td>payment-service</td>
                    <td>81.7%</td>
                    <td><span class="status partially-compliant">Partially Compliant</span></td>
                    <td>2025-01-11</td>
                </tr>
            </tbody>
        </table>
    </div>
    
    <div style="text-align: center; padding: 20px; color: #666;">
        <p>&copy; 2025 Sentinel.AI Security Platform. Generated on {current_date}</p>
    </div>
</body>
</html>
    """
    
    with open('compliance_dashboard_demo.html', 'w', encoding='utf-8') as f:
        f.write(html_content)
    
    print("Demo dashboard generated: compliance_dashboard_demo.html")

if __name__ == "__main__":
    generate_simple_dashboard()