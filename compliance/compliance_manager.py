#!/usr/bin/env python3
"""
Sentinel.AI Compliance Framework Manager

This module provides comprehensive compliance mapping and assessment capabilities
for security findings against major industry frameworks including OWASP, NIST,
CIS, ISO 27001, and custom frameworks.

Features:
- Automated compliance mapping for security findings
- Framework-specific scoring and risk assessment
- Compliance gap analysis and reporting
- Custom framework definition support
- Bulk compliance assessment and export

Author: Sentinel.AI Security Team
Version: 1.0.0
"""

import json
import uuid
import logging
from datetime import datetime, timezone
from typing import Dict, List, Optional, Set, Tuple, Union
from dataclasses import dataclass, asdict
from pathlib import Path
import re
from enum import Enum

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

class ComplianceStatus(Enum):
    """Compliance status levels"""
    COMPLIANT = "compliant"
    NON_COMPLIANT = "non_compliant"
    PARTIALLY_COMPLIANT = "partially_compliant"
    NOT_APPLICABLE = "not_applicable"
    UNKNOWN = "unknown"

class FrameworkType(Enum):
    """Supported compliance frameworks"""
    OWASP_ASVS = "owasp_asvs"
    OWASP_TOP10 = "owasp_top10"
    CIS_BENCHMARKS = "cis_benchmarks"
    NIST_CSF = "nist_csf"
    ISO_27001 = "iso_27001"
    PCI_DSS = "pci_dss"
    SOC2 = "soc2"
    CUSTOM = "custom"

@dataclass
class ComplianceControl:
    """Represents a single compliance control/requirement"""
    control_id: str
    framework: str
    title: str
    description: str
    category: str
    subcategory: Optional[str] = None
    risk_level: str = "medium"
    requirements: List[str] = None
    testing_procedures: List[str] = None
    references: List[str] = None
    
    def __post_init__(self):
        if self.requirements is None:
            self.requirements = []
        if self.testing_procedures is None:
            self.testing_procedures = []
        if self.references is None:
            self.references = []

@dataclass
class ComplianceMapping:
    """Maps security findings to compliance controls"""
    finding_id: str
    finding_type: str
    severity: str
    mappings: Dict[str, List[str]]  # framework -> control_ids
    confidence: float = 0.95
    auto_mapped: bool = True
    verified: bool = False
    notes: str = ""
    created_at: datetime = None
    updated_at: datetime = None
    
    def __post_init__(self):
        if self.created_at is None:
            self.created_at = datetime.now(timezone.utc)
        if self.updated_at is None:
            self.updated_at = self.created_at

@dataclass
class ComplianceAssessment:
    """Represents a compliance assessment result"""
    assessment_id: str
    framework: str
    asset_id: str
    assessment_date: datetime
    status: ComplianceStatus
    score: float  # 0-100%
    total_controls: int
    compliant_controls: int
    non_compliant_controls: int
    findings: List[str]  # finding_ids
    gaps: List[str]  # control_ids with gaps
    recommendations: List[str]
    assessor: str = "auto"
    notes: str = ""

class ComplianceFrameworkManager:
    """Manages compliance frameworks and their controls"""
    
    def __init__(self, frameworks_dir: str = "frameworks"):
        """Initialize the compliance framework manager"""
        self.frameworks_dir = Path(frameworks_dir)
        self.frameworks: Dict[str, Dict[str, ComplianceControl]] = {}
        self.mappings: Dict[str, ComplianceMapping] = {}
        self.assessments: List[ComplianceAssessment] = []
        
        # Ensure frameworks directory exists
        self.frameworks_dir.mkdir(exist_ok=True)
        
        # Load built-in frameworks
        self._load_builtin_frameworks()
        
        logger.info(f"Compliance Framework Manager initialized with {len(self.frameworks)} frameworks")
    
    def _load_builtin_frameworks(self):
        """Load built-in compliance frameworks"""
        
        # OWASP ASVS 4.0.3
        owasp_asvs = self._create_owasp_asvs_framework()
        self.frameworks[FrameworkType.OWASP_ASVS.value] = {
            control.control_id: control for control in owasp_asvs
        }
        
        # OWASP Top 10 2021
        owasp_top10 = self._create_owasp_top10_framework()
        self.frameworks[FrameworkType.OWASP_TOP10.value] = {
            control.control_id: control for control in owasp_top10
        }
        
        # NIST Cybersecurity Framework
        nist_csf = self._create_nist_csf_framework()
        self.frameworks[FrameworkType.NIST_CSF.value] = {
            control.control_id: control for control in nist_csf
        }
        
        # CIS Benchmarks (Web Application Security)
        cis_benchmarks = self._create_cis_benchmarks_framework()
        self.frameworks[FrameworkType.CIS_BENCHMARKS.value] = {
            control.control_id: control for control in cis_benchmarks
        }
        
        # ISO 27001:2022
        iso_27001 = self._create_iso_27001_framework()
        self.frameworks[FrameworkType.ISO_27001.value] = {
            control.control_id: control for control in iso_27001
        }
    
    def _create_owasp_asvs_framework(self) -> List[ComplianceControl]:
        """Create OWASP ASVS 4.0.3 framework controls"""
        controls = []
        
        # V1: Architecture, Design and Threat Modeling
        controls.extend([
            ComplianceControl(
                "V1.1.1", "owasp_asvs",
                "Secure Development Lifecycle",
                "Verify the use of a secure software development lifecycle that addresses security in all stages of development.",
                "Architecture", "Secure Development Lifecycle", "high",
                ["Implement secure SDLC", "Security training for developers", "Threat modeling"],
                ["Review SDLC documentation", "Interview development teams", "Assess security training records"],
                ["OWASP SAMM", "NIST SP 800-64"]
            ),
            ComplianceControl(
                "V1.2.1", "owasp_asvs",
                "Authentication Architecture",
                "Verify the use of unique or special low-privilege operating system accounts for all application components, services, and servers.",
                "Architecture", "Authentication", "high",
                ["Separate service accounts", "Principle of least privilege", "Account isolation"],
                ["Review service account configurations", "Verify privilege assignments", "Test account isolation"],
                ["NIST SP 800-53 AC-2"]
            ),
            ComplianceControl(
                "V1.4.1", "owasp_asvs",
                "Access Control Architecture",
                "Verify that trusted enforcement points such as at access control gateways, servers, and serverless functions enforce access controls.",
                "Architecture", "Access Control", "high",
                ["Centralized access control", "Trusted enforcement points", "Gateway security"],
                ["Review access control architecture", "Test enforcement mechanisms", "Verify centralized controls"],
                ["NIST SP 800-53 AC-3"]
            )
        ])
        
        # V2: Authentication
        controls.extend([
            ComplianceControl(
                "V2.1.1", "owasp_asvs",
                "Password Security",
                "Verify that user set passwords are at least 12 characters in length.",
                "Authentication", "Password Policy", "medium",
                ["Minimum 12 character passwords", "Password complexity", "Password strength validation"],
                ["Test password policy enforcement", "Review password requirements", "Validate minimum length"],
                ["NIST SP 800-63B"]
            ),
            ComplianceControl(
                "V2.2.1", "owasp_asvs",
                "Generic Authentication Security",
                "Verify that anti-automation controls are effective at mitigating breached credential testing, brute force, and account lockout attacks.",
                "Authentication", "Anti-Automation", "high",
                ["Rate limiting", "CAPTCHA", "Account lockout", "Anti-automation"],
                ["Test rate limiting", "Verify CAPTCHA implementation", "Test account lockout"],
                ["OWASP Authentication Cheat Sheet"]
            ),
            ComplianceControl(
                "V2.3.1", "owasp_asvs",
                "Authenticator Lifecycle",
                "Verify system generated initial passwords or activation codes SHALL be securely randomly generated, SHALL be at least 6 characters long, and MAY contain letters and numbers.",
                "Authentication", "Authenticator Management", "medium",
                ["Secure password generation", "Minimum 6 characters", "Random generation"],
                ["Review password generation", "Test randomness", "Verify minimum length"],
                ["NIST SP 800-63B"]
            )
        ])
        
        # V3: Session Management
        controls.extend([
            ComplianceControl(
                "V3.1.1", "owasp_asvs",
                "Fundamental Session Management Security",
                "Verify the application never reveals session tokens in URLs, error messages, or logs.",
                "Session Management", "Token Security", "high",
                ["No tokens in URLs", "No tokens in logs", "Secure token handling"],
                ["Review application logs", "Test URL parameters", "Check error messages"],
                ["OWASP Session Management Cheat Sheet"]
            ),
            ComplianceControl(
                "V3.2.1", "owasp_asvs",
                "Session Binding",
                "Verify the application generates a new session token on user authentication.",
                "Session Management", "Session Binding", "high",
                ["New session on authentication", "Session token regeneration", "Prevent session fixation"],
                ["Test session regeneration", "Verify new tokens", "Test session fixation"],
                ["OWASP Session Management Cheat Sheet"]
            )
        ])
        
        # V4: Access Control
        controls.extend([
            ComplianceControl(
                "V4.1.1", "owasp_asvs",
                "General Access Control Design",
                "Verify that the application enforces access control rules on a trusted service layer.",
                "Access Control", "Architecture", "high",
                ["Trusted service layer", "Centralized access control", "Server-side enforcement"],
                ["Review access control architecture", "Test server-side enforcement", "Verify centralized controls"],
                ["OWASP Access Control Cheat Sheet"]
            ),
            ComplianceControl(
                "V4.2.1", "owasp_asvs",
                "Operation Level Access Control",
                "Verify that sensitive data and APIs are protected against Insecure Direct Object References (IDOR) attacks targeting creation, reading, updating and deletion of records.",
                "Access Control", "IDOR Protection", "high",
                ["IDOR protection", "Object-level authorization", "Reference validation"],
                ["Test IDOR vulnerabilities", "Verify object authorization", "Test reference validation"],
                ["OWASP IDOR Prevention Cheat Sheet"]
            )
        ])
        
        return controls
    
    def _create_owasp_top10_framework(self) -> List[ComplianceControl]:
        """Create OWASP Top 10 2021 framework controls"""
        return [
            ComplianceControl(
                "A01:2021", "owasp_top10",
                "Broken Access Control",
                "Access control enforces policy such that users cannot act outside of their intended permissions.",
                "Access Control", "Authorization", "high",
                ["Implement proper access controls", "Validate user permissions", "Prevent privilege escalation"],
                ["Test access control mechanisms", "Verify authorization", "Test for privilege escalation"],
                ["OWASP Access Control Cheat Sheet"]
            ),
            ComplianceControl(
                "A02:2021", "owasp_top10",
                "Cryptographic Failures",
                "Failures related to cryptography which often leads to sensitive data exposure.",
                "Cryptography", "Data Protection", "high",
                ["Strong encryption", "Proper key management", "Secure data transmission"],
                ["Review encryption implementation", "Test key management", "Verify data protection"],
                ["OWASP Cryptographic Storage Cheat Sheet"]
            ),
            ComplianceControl(
                "A03:2021", "owasp_top10",
                "Injection",
                "An application is vulnerable to injection attacks when user-supplied data is not validated, filtered, or sanitized.",
                "Input Validation", "Injection Prevention", "high",
                ["Input validation", "Parameterized queries", "Output encoding"],
                ["Test for injection vulnerabilities", "Review input validation", "Verify parameterized queries"],
                ["OWASP Injection Prevention Cheat Sheet"]
            ),
            ComplianceControl(
                "A04:2021", "owasp_top10",
                "Insecure Design",
                "Risks related to design flaws. We need more threat modeling, secure design patterns and principles.",
                "Secure Design", "Architecture", "high",
                ["Threat modeling", "Secure design patterns", "Security by design"],
                ["Review architecture design", "Conduct threat modeling", "Verify secure patterns"],
                ["OWASP Threat Modeling Cheat Sheet"]
            ),
            ComplianceControl(
                "A05:2021", "owasp_top10",
                "Security Misconfiguration",
                "Missing appropriate security hardening across any part of the application stack.",
                "Configuration", "Hardening", "medium",
                ["Security hardening", "Configuration management", "Default configurations"],
                ["Review security configurations", "Test default settings", "Verify hardening"],
                ["OWASP Configuration Cheat Sheet"]
            ),
            ComplianceControl(
                "A06:2021", "owasp_top10",
                "Vulnerable and Outdated Components",
                "Components run with the same privileges as the application. If a vulnerable component is exploited, such an attack can facilitate serious data loss.",
                "Component Security", "Vulnerability Management", "high",
                ["Component inventory", "Vulnerability scanning", "Update management"],
                ["Scan for vulnerable components", "Review component inventory", "Test update procedures"],
                ["OWASP Dependency Check"]
            ),
            ComplianceControl(
                "A07:2021", "owasp_top10",
                "Identification and Authentication Failures",
                "Confirmation of the user's identity, authentication, and session management is critical to protect against authentication-related attacks.",
                "Authentication", "Identity Management", "high",
                ["Strong authentication", "Session management", "Password policies"],
                ["Test authentication mechanisms", "Review session management", "Verify password policies"],
                ["OWASP Authentication Cheat Sheet"]
            ),
            ComplianceControl(
                "A08:2021", "owasp_top10",
                "Software and Data Integrity Failures",
                "Software and data integrity failures relate to code and infrastructure that does not protect against integrity violations.",
                "Integrity", "Software Supply Chain", "high",
                ["Code signing", "Digital signatures", "Supply chain security"],
                ["Verify code signing", "Test integrity checks", "Review supply chain"],
                ["OWASP Software Supply Chain Security"]
            ),
            ComplianceControl(
                "A09:2021", "owasp_top10",
                "Security Logging and Monitoring Failures",
                "Insufficient logging and monitoring, coupled with missing or ineffective integration with incident response.",
                "Logging", "Monitoring", "medium",
                ["Comprehensive logging", "Security monitoring", "Incident response"],
                ["Review logging mechanisms", "Test monitoring systems", "Verify incident response"],
                ["OWASP Logging Cheat Sheet"]
            ),
            ComplianceControl(
                "A10:2021", "owasp_top10",
                "Server-Side Request Forgery (SSRF)",
                "SSRF flaws occur whenever a web application is fetching a remote resource without validating the user-supplied URL.",
                "Input Validation", "SSRF Prevention", "medium",
                ["URL validation", "Network segmentation", "Allowlist validation"],
                ["Test for SSRF vulnerabilities", "Review URL validation", "Verify network controls"],
                ["OWASP SSRF Prevention Cheat Sheet"]
            )
        ]
    
    def _create_nist_csf_framework(self) -> List[ComplianceControl]:
        """Create NIST Cybersecurity Framework controls"""
        return [
            # Identify (ID)
            ComplianceControl(
                "ID.AM-1", "nist_csf",
                "Physical devices and systems within the organization are inventoried",
                "Maintain an inventory of physical devices and systems within the organization.",
                "Identify", "Asset Management", "medium",
                ["Asset inventory", "Device tracking", "System cataloging"],
                ["Review asset inventory", "Verify device tracking", "Test cataloging process"],
                ["NIST SP 800-53 CM-8"]
            ),
            ComplianceControl(
                "ID.AM-2", "nist_csf",
                "Software platforms and applications within the organization are inventoried",
                "Maintain an inventory of software platforms and applications within the organization.",
                "Identify", "Asset Management", "medium",
                ["Software inventory", "Application tracking", "License management"],
                ["Review software inventory", "Verify application tracking", "Test license compliance"],
                ["NIST SP 800-53 CM-8"]
            ),
            
            # Protect (PR)
            ComplianceControl(
                "PR.AC-1", "nist_csf",
                "Identities and credentials are issued, managed, verified, revoked, and audited",
                "Implement identity and credential management processes.",
                "Protect", "Access Control", "high",
                ["Identity management", "Credential lifecycle", "Access auditing"],
                ["Review identity processes", "Test credential management", "Verify audit trails"],
                ["NIST SP 800-53 IA-2"]
            ),
            ComplianceControl(
                "PR.DS-1", "nist_csf",
                "Data-at-rest is protected",
                "Implement protection mechanisms for data at rest.",
                "Protect", "Data Security", "high",
                ["Data encryption", "Access controls", "Storage security"],
                ["Test encryption", "Verify access controls", "Review storage security"],
                ["NIST SP 800-53 SC-28"]
            ),
            
            # Detect (DE)
            ComplianceControl(
                "DE.AE-1", "nist_csf",
                "A baseline of network operations and expected data flows is established",
                "Establish and maintain baseline network operations and data flows.",
                "Detect", "Anomalies and Events", "medium",
                ["Network baseline", "Traffic monitoring", "Anomaly detection"],
                ["Review network baseline", "Test monitoring", "Verify anomaly detection"],
                ["NIST SP 800-53 SI-4"]
            ),
            
            # Respond (RS)
            ComplianceControl(
                "RS.RP-1", "nist_csf",
                "Response plan is executed during or after an incident",
                "Execute incident response plan during or after security incidents.",
                "Respond", "Response Planning", "high",
                ["Incident response plan", "Response procedures", "Plan execution"],
                ["Review response plan", "Test procedures", "Verify execution capability"],
                ["NIST SP 800-53 IR-8"]
            ),
            
            # Recover (RC)
            ComplianceControl(
                "RC.RP-1", "nist_csf",
                "Recovery plan is executed during or after a cybersecurity incident",
                "Execute recovery plan during or after cybersecurity incidents.",
                "Recover", "Recovery Planning", "high",
                ["Recovery plan", "Recovery procedures", "Business continuity"],
                ["Review recovery plan", "Test procedures", "Verify continuity"],
                ["NIST SP 800-53 CP-10"]
            )
        ]
    
    def _create_cis_benchmarks_framework(self) -> List[ComplianceControl]:
        """Create CIS Benchmarks framework controls"""
        return [
            ComplianceControl(
                "CIS-1.1", "cis_benchmarks",
                "Maintain Inventory of Authorized Software",
                "Actively manage (inventory, track, and correct) all software on the network so that only authorized software is installed and can execute.",
                "Basic", "Software Management", "high",
                ["Software inventory", "Authorization tracking", "Installation controls"],
                ["Review software inventory", "Verify authorization", "Test installation controls"],
                ["CIS Control 2"]
            ),
            ComplianceControl(
                "CIS-3.4", "cis_benchmarks",
                "Deploy Automated Operating System Patch Management Tools",
                "Deploy automated software update tools in order to ensure that the operating systems are running the most recent security updates provided by the software vendor.",
                "Basic", "Patch Management", "high",
                ["Automated patching", "Update management", "Vulnerability remediation"],
                ["Review patch management", "Test automation", "Verify updates"],
                ["CIS Control 3"]
            ),
            ComplianceControl(
                "CIS-5.1", "cis_benchmarks",
                "Establish Secure Configurations",
                "Establish, implement, and actively manage (track, report on, correct) the security configuration of network infrastructure devices using a rigorous configuration management and change control process.",
                "Basic", "Configuration Management", "high",
                ["Secure configurations", "Configuration management", "Change control"],
                ["Review configurations", "Test management process", "Verify change control"],
                ["CIS Control 5"]
            ),
            ComplianceControl(
                "CIS-6.2", "cis_benchmarks",
                "Activate Audit Logging",
                "Ensure that local logging has been enabled on all systems and networking devices.",
                "Basic", "Audit Logging", "medium",
                ["Audit logging", "Log activation", "System monitoring"],
                ["Review logging configuration", "Test log activation", "Verify monitoring"],
                ["CIS Control 6"]
            ),
            ComplianceControl(
                "CIS-11.1", "cis_benchmarks",
                "Maintain Standard Security Configurations for Network Devices",
                "Maintain standard, documented security configuration standards for all authorized network devices.",
                "Foundational", "Network Security", "high",
                ["Network device standards", "Security configurations", "Documentation"],
                ["Review device standards", "Test configurations", "Verify documentation"],
                ["CIS Control 11"]
            )
        ]
    
    def _create_iso_27001_framework(self) -> List[ComplianceControl]:
        """Create ISO 27001:2022 framework controls"""
        return [
            ComplianceControl(
                "A.5.1", "iso_27001",
                "Policies for information security",
                "Information security policy and topic-specific policies shall be defined, approved by management, published, communicated to and acknowledged by relevant personnel and relevant interested parties.",
                "Organizational", "Information Security Policies", "high",
                ["Security policies", "Management approval", "Policy communication"],
                ["Review security policies", "Verify management approval", "Test communication process"],
                ["ISO/IEC 27001:2022 Annex A"]
            ),
            ComplianceControl(
                "A.8.1", "iso_27001",
                "Inventory of assets",
                "Assets associated with information and information processing facilities shall be identified, and an inventory of these assets shall be drawn up and maintained.",
                "Asset Management", "Asset Inventory", "medium",
                ["Asset identification", "Asset inventory", "Inventory maintenance"],
                ["Review asset inventory", "Verify identification process", "Test maintenance procedures"],
                ["ISO/IEC 27001:2022 Annex A"]
            ),
            ComplianceControl(
                "A.9.1", "iso_27001",
                "Access control policy",
                "An access control policy shall be established, documented and reviewed based on business and information security requirements.",
                "Access Control", "Access Policy", "high",
                ["Access control policy", "Policy documentation", "Regular review"],
                ["Review access policy", "Verify documentation", "Test review process"],
                ["ISO/IEC 27001:2022 Annex A"]
            ),
            ComplianceControl(
                "A.10.1", "iso_27001",
                "Cryptographic controls",
                "A policy on the use of cryptographic controls for protection of information shall be developed and implemented.",
                "Cryptography", "Cryptographic Policy", "high",
                ["Cryptographic policy", "Control implementation", "Key management"],
                ["Review crypto policy", "Test implementation", "Verify key management"],
                ["ISO/IEC 27001:2022 Annex A"]
            ),
            ComplianceControl(
                "A.12.1", "iso_27001",
                "Secure development policy",
                "Rules for the secure development of software and systems shall be established and applied.",
                "System Acquisition", "Secure Development", "high",
                ["Secure development rules", "Development standards", "Security integration"],
                ["Review development rules", "Test standards", "Verify integration"],
                ["ISO/IEC 27001:2022 Annex A"]
            ),
            ComplianceControl(
                "A.16.1", "iso_27001",
                "Incident management responsibilities and procedures",
                "Responsibilities and procedures shall be established to ensure a quick, effective and orderly response to information security incidents.",
                "Incident Management", "Incident Response", "high",
                ["Incident responsibilities", "Response procedures", "Incident management"],
                ["Review responsibilities", "Test procedures", "Verify response capability"],
                ["ISO/IEC 27001:2022 Annex A"]
            )
        ]
    
    def map_finding_to_controls(self, finding_data: Dict) -> ComplianceMapping:
        """Automatically map a security finding to compliance controls"""
        finding_id = finding_data.get('id', str(uuid.uuid4()))
        finding_type = finding_data.get('type', 'unknown')
        severity = finding_data.get('severity', 'medium')
        title = finding_data.get('title', '').lower()
        description = finding_data.get('description', '').lower()
        
        mappings = {}
        confidence = 0.95
        
        # OWASP Top 10 2021 mappings
        owasp_top10_mappings = []
        if any(keyword in title or keyword in description for keyword in ['access control', 'authorization', 'privilege']):
            owasp_top10_mappings.append('A01:2021')
        if any(keyword in title or keyword in description for keyword in ['encryption', 'crypto', 'ssl', 'tls']):
            owasp_top10_mappings.append('A02:2021')
        if any(keyword in title or keyword in description for keyword in ['injection', 'sql', 'xss', 'script']):
            owasp_top10_mappings.append('A03:2021')
        if any(keyword in title or keyword in description for keyword in ['design', 'architecture', 'threat model']):
            owasp_top10_mappings.append('A04:2021')
        if any(keyword in title or keyword in description for keyword in ['configuration', 'default', 'hardening']):
            owasp_top10_mappings.append('A05:2021')
        if any(keyword in title or keyword in description for keyword in ['component', 'library', 'dependency', 'outdated']):
            owasp_top10_mappings.append('A06:2021')
        if any(keyword in title or keyword in description for keyword in ['authentication', 'session', 'password']):
            owasp_top10_mappings.append('A07:2021')
        if any(keyword in title or keyword in description for keyword in ['integrity', 'signature', 'supply chain']):
            owasp_top10_mappings.append('A08:2021')
        if any(keyword in title or keyword in description for keyword in ['logging', 'monitoring', 'audit']):
            owasp_top10_mappings.append('A09:2021')
        if any(keyword in title or keyword in description for keyword in ['ssrf', 'server-side request']):
            owasp_top10_mappings.append('A10:2021')
        
        if owasp_top10_mappings:
            mappings[FrameworkType.OWASP_TOP10.value] = owasp_top10_mappings
        
        # OWASP ASVS mappings
        asvs_mappings = []
        if any(keyword in title or keyword in description for keyword in ['architecture', 'design', 'threat']):
            asvs_mappings.extend(['V1.1.1', 'V1.4.1'])
        if any(keyword in title or keyword in description for keyword in ['authentication', 'password', 'login']):
            asvs_mappings.extend(['V2.1.1', 'V2.2.1', 'V2.3.1'])
        if any(keyword in title or keyword in description for keyword in ['session', 'token', 'cookie']):
            asvs_mappings.extend(['V3.1.1', 'V3.2.1'])
        if any(keyword in title or keyword in description for keyword in ['access control', 'authorization', 'idor']):
            asvs_mappings.extend(['V4.1.1', 'V4.2.1'])
        
        if asvs_mappings:
            mappings[FrameworkType.OWASP_ASVS.value] = asvs_mappings
        
        # NIST CSF mappings
        nist_mappings = []
        if any(keyword in title or keyword in description for keyword in ['inventory', 'asset']):
            nist_mappings.extend(['ID.AM-1', 'ID.AM-2'])
        if any(keyword in title or keyword in description for keyword in ['access control', 'identity', 'authentication']):
            nist_mappings.append('PR.AC-1')
        if any(keyword in title or keyword in description for keyword in ['encryption', 'data protection']):
            nist_mappings.append('PR.DS-1')
        if any(keyword in title or keyword in description for keyword in ['monitoring', 'detection', 'baseline']):
            nist_mappings.append('DE.AE-1')
        if any(keyword in title or keyword in description for keyword in ['incident', 'response']):
            nist_mappings.append('RS.RP-1')
        if any(keyword in title or keyword in description for keyword in ['recovery', 'backup', 'continuity']):
            nist_mappings.append('RC.RP-1')
        
        if nist_mappings:
            mappings[FrameworkType.NIST_CSF.value] = nist_mappings
        
        # CIS Benchmarks mappings
        cis_mappings = []
        if any(keyword in title or keyword in description for keyword in ['software', 'inventory']):
            cis_mappings.append('CIS-1.1')
        if any(keyword in title or keyword in description for keyword in ['patch', 'update', 'vulnerability']):
            cis_mappings.append('CIS-3.4')
        if any(keyword in title or keyword in description for keyword in ['configuration', 'hardening']):
            cis_mappings.append('CIS-5.1')
        if any(keyword in title or keyword in description for keyword in ['logging', 'audit']):
            cis_mappings.append('CIS-6.2')
        if any(keyword in title or keyword in description for keyword in ['network', 'device']):
            cis_mappings.append('CIS-11.1')
        
        if cis_mappings:
            mappings[FrameworkType.CIS_BENCHMARKS.value] = cis_mappings
        
        # ISO 27001 mappings
        iso_mappings = []
        if any(keyword in title or keyword in description for keyword in ['policy', 'governance']):
            iso_mappings.append('A.5.1')
        if any(keyword in title or keyword in description for keyword in ['asset', 'inventory']):
            iso_mappings.append('A.8.1')
        if any(keyword in title or keyword in description for keyword in ['access control', 'authorization']):
            iso_mappings.append('A.9.1')
        if any(keyword in title or keyword in description for keyword in ['crypto', 'encryption']):
            iso_mappings.append('A.10.1')
        if any(keyword in title or keyword in description for keyword in ['development', 'secure coding']):
            iso_mappings.append('A.12.1')
        if any(keyword in title or keyword in description for keyword in ['incident', 'response']):
            iso_mappings.append('A.16.1')
        
        if iso_mappings:
            mappings[FrameworkType.ISO_27001.value] = iso_mappings
        
        # Adjust confidence based on number of mappings
        if not mappings:
            confidence = 0.3
        elif len(mappings) == 1:
            confidence = 0.7
        elif len(mappings) <= 3:
            confidence = 0.85
        
        mapping = ComplianceMapping(
            finding_id=finding_id,
            finding_type=finding_type,
            severity=severity,
            mappings=mappings,
            confidence=confidence,
            auto_mapped=True,
            verified=False
        )
        
        self.mappings[finding_id] = mapping
        logger.info(f"Mapped finding {finding_id} to {len(mappings)} frameworks with confidence {confidence}")
        
        return mapping
    
    def assess_compliance(self, framework: str, asset_id: str, findings: List[Dict]) -> ComplianceAssessment:
        """Assess compliance against a specific framework"""
        if framework not in self.frameworks:
            raise ValueError(f"Framework {framework} not supported")
        
        framework_controls = self.frameworks[framework]
        assessment_id = str(uuid.uuid4())
        
        # Map all findings
        finding_mappings = []
        for finding in findings:
            mapping = self.map_finding_to_controls(finding)
            finding_mappings.append(mapping)
        
        # Calculate compliance status
        total_controls = len(framework_controls)
        non_compliant_controls = set()
        compliant_controls = set()
        
        # Mark controls as non-compliant if they have findings
        for mapping in finding_mappings:
            if framework in mapping.mappings:
                for control_id in mapping.mappings[framework]:
                    if control_id in framework_controls:
                        non_compliant_controls.add(control_id)
        
        # Mark remaining controls as compliant (assumption)
        for control_id in framework_controls:
            if control_id not in non_compliant_controls:
                compliant_controls.add(control_id)
        
        # Calculate score
        compliant_count = len(compliant_controls)
        non_compliant_count = len(non_compliant_controls)
        score = (compliant_count / total_controls) * 100 if total_controls > 0 else 0
        
        # Determine overall status
        if score >= 95:
            status = ComplianceStatus.COMPLIANT
        elif score >= 70:
            status = ComplianceStatus.PARTIALLY_COMPLIANT
        else:
            status = ComplianceStatus.NON_COMPLIANT
        
        # Generate recommendations
        recommendations = []
        for control_id in non_compliant_controls:
            control = framework_controls[control_id]
            recommendations.append(f"Address {control_id}: {control.title}")
        
        assessment = ComplianceAssessment(
            assessment_id=assessment_id,
            framework=framework,
            asset_id=asset_id,
            assessment_date=datetime.now(timezone.utc),
            status=status,
            score=score,
            total_controls=total_controls,
            compliant_controls=compliant_count,
            non_compliant_controls=non_compliant_count,
            findings=[f['id'] for f in findings],
            gaps=list(non_compliant_controls),
            recommendations=recommendations
        )
        
        self.assessments.append(assessment)
        logger.info(f"Completed compliance assessment for {framework}: {score:.1f}% compliant")
        
        return assessment
    
    def generate_compliance_report(self, assessment_id: str) -> Dict:
        """Generate a comprehensive compliance report"""
        assessment = next((a for a in self.assessments if a.assessment_id == assessment_id), None)
        if not assessment:
            raise ValueError(f"Assessment {assessment_id} not found")
        
        framework_controls = self.frameworks.get(assessment.framework, {})
        
        # Detailed gap analysis
        gap_details = []
        for control_id in assessment.gaps:
            if control_id in framework_controls:
                control = framework_controls[control_id]
                gap_details.append({
                    'control_id': control_id,
                    'title': control.title,
                    'description': control.description,
                    'category': control.category,
                    'risk_level': control.risk_level,
                    'requirements': control.requirements,
                    'testing_procedures': control.testing_procedures
                })
        
        # Compliance summary by category
        category_summary = {}
        for control in framework_controls.values():
            category = control.category
            if category not in category_summary:
                category_summary[category] = {'total': 0, 'compliant': 0, 'non_compliant': 0}
            category_summary[category]['total'] += 1
            if control.control_id in assessment.gaps:
                category_summary[category]['non_compliant'] += 1
            else:
                category_summary[category]['compliant'] += 1
        
        # Calculate category scores
        for category in category_summary:
            total = category_summary[category]['total']
            compliant = category_summary[category]['compliant']
            category_summary[category]['score'] = (compliant / total * 100) if total > 0 else 0
        
        report = {
            'assessment_summary': asdict(assessment),
            'gap_analysis': gap_details,
            'category_summary': category_summary,
            'recommendations': assessment.recommendations,
            'next_steps': [
                "Review and prioritize identified gaps",
                "Implement security controls for high-risk items",
                "Develop remediation timeline",
                "Schedule follow-up assessment"
            ],
            'generated_at': datetime.now(timezone.utc).isoformat()
        }
        
        return report
    
    def export_compliance_data(self, format: str = "json") -> str:
        """Export compliance data in various formats"""
        data = {
            'frameworks': {name: [asdict(control) for control in controls.values()] 
                          for name, controls in self.frameworks.items()},
            'mappings': [asdict(mapping) for mapping in self.mappings.values()],
            'assessments': [asdict(assessment) for assessment in self.assessments]
        }
        
        if format.lower() == "json":
            return json.dumps(data, default=str, indent=2)
        else:
            raise ValueError(f"Format {format} not supported")
    
    def load_custom_framework(self, framework_file: str):
        """Load a custom compliance framework from file"""
        try:
            with open(framework_file, 'r') as f:
                framework_data = json.load(f)
            
            framework_name = framework_data.get('name', 'custom')
            controls = []
            
            for control_data in framework_data.get('controls', []):
                control = ComplianceControl(**control_data)
                controls.append(control)
            
            self.frameworks[framework_name] = {
                control.control_id: control for control in controls
            }
            
            logger.info(f"Loaded custom framework '{framework_name}' with {len(controls)} controls")
            
        except Exception as e:
            logger.error(f"Failed to load custom framework: {e}")
            raise

def main():
    """Main function for CLI usage"""
    import argparse
    
    parser = argparse.ArgumentParser(description="Sentinel.AI Compliance Framework Manager")
    parser.add_argument("--framework", choices=[f.value for f in FrameworkType], 
                       help="Framework to use for assessment")
    parser.add_argument("--findings-file", help="JSON file containing security findings")
    parser.add_argument("--asset-id", help="Asset ID for compliance assessment")
    parser.add_argument("--export", choices=["json"], help="Export compliance data")
    parser.add_argument("--report", help="Generate compliance report for assessment ID")
    
    args = parser.parse_args()
    
    # Initialize compliance manager
    compliance_manager = ComplianceFrameworkManager()
    
    if args.export:
        # Export compliance data
        data = compliance_manager.export_compliance_data(args.export)
        print(data)
    
    elif args.findings_file and args.framework and args.asset_id:
        # Perform compliance assessment
        with open(args.findings_file, 'r') as f:
            findings = json.load(f)
        
        assessment = compliance_manager.assess_compliance(
            args.framework, args.asset_id, findings
        )
        
        print(f"Compliance Assessment Results:")
        print(f"Framework: {assessment.framework}")
        print(f"Score: {assessment.score:.1f}%")
        print(f"Status: {assessment.status.value}")
        print(f"Compliant Controls: {assessment.compliant_controls}/{assessment.total_controls}")
    
    elif args.report:
        # Generate compliance report
        report = compliance_manager.generate_compliance_report(args.report)
        print(json.dumps(report, default=str, indent=2))
    
    else:
        # List available frameworks
        print("Available Compliance Frameworks:")
        for framework_name, controls in compliance_manager.frameworks.items():
            print(f"- {framework_name}: {len(controls)} controls")

if __name__ == "__main__":
    main()