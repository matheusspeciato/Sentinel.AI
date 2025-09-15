"""
Web Scanner - Headers, SSL, OWASP checks
"""
import requests
import ssl
import socket
from urllib.parse import urlparse
from typing import Dict, List, Any
import json

class WebScanner:
    def __init__(self):
        self.name = "web_scanner"
        self.version = "1.0.0"
        
    def scan(self, target: str, config: Dict = None) -> Dict[str, Any]:
        """Executa scan completo em target web"""
        findings = []
        evidence = {}
        
        try:
            # Headers HTTP
            header_findings = self._check_security_headers(target)
            findings.extend(header_findings)
            
            # SSL/TLS
            ssl_findings = self._check_ssl(target)
            findings.extend(ssl_findings)
            
            # Cookies
            cookie_findings = self._check_cookies(target)
            findings.extend(cookie_findings)
            
            return {
                "scanner": self.name,
                "target": target,
                "findings": findings,
                "evidence": evidence,
                "status": "completed"
            }
            
        except Exception as e:
            return {
                "scanner": self.name,
                "target": target,
                "error": str(e),
                "status": "failed"
            }
    
    def _check_security_headers(self, target: str) -> List[Dict]:
        """Verifica headers de segurança"""
        findings = []
        
        try:
            response = requests.get(target, timeout=10, verify=False)
            headers = dict(response.headers)
            
            # Headers obrigatórios
            required_headers = {
                'X-Frame-Options': {
                    'severity': 'medium',
                    'description': 'X-Frame-Options header missing - vulnerable to clickjacking'
                },
                'X-Content-Type-Options': {
                    'severity': 'low', 
                    'description': 'X-Content-Type-Options header missing - MIME sniffing enabled'
                },
                'X-XSS-Protection': {
                    'severity': 'low',
                    'description': 'X-XSS-Protection header missing'
                },
                'Strict-Transport-Security': {
                    'severity': 'medium',
                    'description': 'HSTS header missing - vulnerable to protocol downgrade'
                },
                'Content-Security-Policy': {
                    'severity': 'high',
                    'description': 'Content-Security-Policy header missing - XSS protection disabled'
                }
            }
            
            for header, config in required_headers.items():
                if header not in headers:
                    findings.append({
                        'rule_id': f'missing-{header.lower()}',
                        'severity': config['severity'],
                        'description': config['description'],
                        'category': 'security_headers'
                    })
            
            # Headers perigosos
            dangerous_headers = ['Server', 'X-Powered-By', 'X-AspNet-Version']
            for header in dangerous_headers:
                if header in headers:
                    findings.append({
                        'rule_id': f'information-disclosure-{header.lower()}',
                        'severity': 'info',
                        'description': f'{header} header exposes server information',
                        'category': 'information_disclosure',
                        'value': headers[header]
                    })
                    
        except Exception as e:
            findings.append({
                'rule_id': 'http-request-failed',
                'severity': 'high',
                'description': f'Failed to connect to target: {str(e)}',
                'category': 'connectivity'
            })
            
        return findings
    
    def _check_ssl(self, target: str) -> List[Dict]:
        """Verifica configuração SSL/TLS"""
        findings = []
        
        try:
            parsed = urlparse(target)
            if parsed.scheme != 'https':
                findings.append({
                    'rule_id': 'no-https',
                    'severity': 'high',
                    'description': 'Site not using HTTPS',
                    'category': 'transport_security'
                })
                return findings
                
            hostname = parsed.hostname
            port = parsed.port or 443
            
            context = ssl.create_default_context()
            with socket.create_connection((hostname, port), timeout=10) as sock:
                with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                    cert = ssock.getpeercert()
                    cipher = ssock.cipher()
                    
                    # Verificar versão TLS
                    if ssock.version() in ['TLSv1', 'TLSv1.1']:
                        findings.append({
                            'rule_id': 'weak-tls-version',
                            'severity': 'high',
                            'description': f'Weak TLS version: {ssock.version()}',
                            'category': 'transport_security'
                        })
                    
                    # Verificar cipher suite
                    if cipher and 'RC4' in cipher[0]:
                        findings.append({
                            'rule_id': 'weak-cipher',
                            'severity': 'high', 
                            'description': f'Weak cipher suite: {cipher[0]}',
                            'category': 'transport_security'
                        })
                        
        except Exception as e:
            findings.append({
                'rule_id': 'ssl-check-failed',
                'severity': 'medium',
                'description': f'SSL check failed: {str(e)}',
                'category': 'transport_security'
            })
            
        return findings
    
    def _check_cookies(self, target: str) -> List[Dict]:
        """Verifica configuração de cookies"""
        findings = []
        
        try:
            response = requests.get(target, timeout=10)
            
            for cookie in response.cookies:
                # Cookie sem Secure flag
                if not cookie.secure:
                    findings.append({
                        'rule_id': 'cookie-missing-secure',
                        'severity': 'medium',
                        'description': f'Cookie {cookie.name} missing Secure flag',
                        'category': 'session_management'
                    })
                
                # Cookie sem HttpOnly flag  
                if not cookie.has_nonstandard_attr('HttpOnly'):
                    findings.append({
                        'rule_id': 'cookie-missing-httponly',
                        'severity': 'medium',
                        'description': f'Cookie {cookie.name} missing HttpOnly flag',
                        'category': 'session_management'
                    })
                    
        except Exception as e:
            pass # Cookies são opcionais
            
        return findings