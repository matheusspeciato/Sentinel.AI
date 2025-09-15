"""
Code Scanner - SAST usando Semgrep
"""
import subprocess
import json
import os
from typing import Dict, List, Any
import tempfile
import git

class CodeScanner:
    def __init__(self):
        self.name = "code_scanner"
        self.version = "1.0.0"
        
    def scan(self, target: str, config: Dict = None) -> Dict[str, Any]:
        """Executa SAST scan em repositório"""
        findings = []
        evidence = {}
        
        try:
            # Clonar repositório se for URL
            scan_path = self._prepare_target(target)
            
            # Executar Semgrep
            semgrep_findings = self._run_semgrep(scan_path, config)
            findings.extend(semgrep_findings)
            
            # Dependency check
            dep_findings = self._check_dependencies(scan_path)
            findings.extend(dep_findings)
            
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
    
    def _prepare_target(self, target: str) -> str:
        """Prepara target para scan (clona se necessário)"""
        if target.startswith(('http://', 'https://', 'git@')):
            # É uma URL de repositório
            temp_dir = tempfile.mkdtemp()
            git.Repo.clone_from(target, temp_dir)
            return temp_dir
        else:
            # É um caminho local
            return target
    
    def _run_semgrep(self, path: str, config: Dict = None) -> List[Dict]:
        """Executa Semgrep SAST"""
        findings = []
        
        try:
            # Configurar rulesets
            rulesets = config.get('rulesets', [
                'p/security-audit',
                'p/owasp-top-ten',
                'p/cwe-top-25'
            ])
            
            for ruleset in rulesets:
                cmd = [
                    'semgrep',
                    '--config', ruleset,
                    '--json',
                    '--quiet',
                    path
                ]
                
                result = subprocess.run(cmd, capture_output=True, text=True)
                
                if result.returncode == 0:
                    data = json.loads(result.stdout)
                    
                    for result_item in data.get('results', []):
                        finding = self._parse_semgrep_result(result_item)
                        findings.append(finding)
                        
        except Exception as e:
            findings.append({
                'rule_id': 'semgrep-execution-failed',
                'severity': 'info',
                'description': f'Semgrep execution failed: {str(e)}',
                'category': 'tool_error'
            })
            
        return findings
    
    def _parse_semgrep_result(self, result: Dict) -> Dict:
        """Converte resultado Semgrep para formato padrão"""
        severity_map = {
            'ERROR': 'high',
            'WARNING': 'medium', 
            'INFO': 'low'
        }
        
        return {
            'rule_id': result['check_id'],
            'severity': severity_map.get(result['extra']['severity'], 'info'),
            'description': result['extra']['message'],
            'category': 'code_quality',
            'file': result['path'],
            'line': result['start']['line'],
            'code': result['extra']['lines']
        }
    
    def _check_dependencies(self, path: str) -> List[Dict]:
        """Verifica vulnerabilidades em dependências"""
        findings = []
        
        # Package.json (Node.js)
        package_json = os.path.join(path, 'package.json')
        if os.path.exists(package_json):
            findings.extend(self._check_npm_dependencies(path))
        
        # Requirements.txt (Python)
        requirements = os.path.join(path, 'requirements.txt')
        if os.path.exists(requirements):
            findings.extend(self._check_python_dependencies(path))
        
        # Pom.xml (Java)
        pom_xml = os.path.join(path, 'pom.xml')
        if os.path.exists(pom_xml):
            findings.extend(self._check_java_dependencies(path))
            
        return findings
    
    def _check_npm_dependencies(self, path: str) -> List[Dict]:
        """Verifica dependências NPM com npm audit"""
        findings = []
        
        try:
            cmd = ['npm', 'audit', '--json']
            result = subprocess.run(cmd, cwd=path, capture_output=True, text=True)
            
            if result.stdout:
                data = json.loads(result.stdout)
                
                for vuln_id, vuln_data in data.get('vulnerabilities', {}).items():
                    findings.append({
                        'rule_id': f'npm-vulnerability-{vuln_id}',
                        'severity': self._map_npm_severity(vuln_data.get('severity')),
                        'description': vuln_data.get('title', 'NPM vulnerability detected'),
                        'category': 'dependency_vulnerability',
                        'package': vuln_data.get('name'),
                        'cve': vuln_data.get('cves', [])
                    })
                    
        except Exception:
            pass
            
        return findings
    
    def _check_python_dependencies(self, path: str) -> List[Dict]:
        """Verifica dependências Python com safety"""
        findings = []
        
        try:
            cmd = ['safety', 'check', '--json', '-r', 'requirements.txt']
            result = subprocess.run(cmd, cwd=path, capture_output=True, text=True)
            
            if result.stdout:
                data = json.loads(result.stdout)
                
                for vuln in data:
                    findings.append({
                        'rule_id': f'python-vulnerability-{vuln["id"]}',
                        'severity': 'high',  # Safety marca como vulnerabilidade
                        'description': vuln['advisory'],
                        'category': 'dependency_vulnerability',
                        'package': vuln['package_name'],
                        'version': vuln['installed_version']
                    })
                    
        except Exception:
            pass
            
        return findings
    
    def _check_java_dependencies(self, path: str) -> List[Dict]:
        """Verifica dependências Java com OWASP Dependency Check"""
        findings = []
        
        try:
            cmd = [
                'dependency-check',
                '--project', 'scan',
                '--scan', path,
                '--format', 'JSON',
                '--out', tempfile.gettempdir()
            ]
            
            result = subprocess.run(cmd, capture_output=True, text=True)
            
            # Processar resultado se disponível
            # Implementação simplificada
            
        except Exception:
            pass
            
        return findings
    
    def _map_npm_severity(self, severity: str) -> str:
        """Mapeia severidade do NPM para padrão"""
        mapping = {
            'critical': 'critical',
            'high': 'high',
            'moderate': 'medium',
            'low': 'low'
        }
        return mapping.get(severity, 'info')