"""
Network Scanner - Nmap wrapper para descoberta de portas e serviços
"""
import nmap
import socket
from typing import Dict, List, Any
import subprocess
import json

class NetworkScanner:
    def __init__(self):
        self.name = "network_scanner"
        self.version = "1.0.0"
        self.nm = nmap.PortScanner()
        
    def scan(self, target: str, config: Dict = None) -> Dict[str, Any]:
        """Executa scan de rede em target"""
        findings = []
        evidence = {}
        
        try:
            # Configuração padrão - safe scan
            ports = config.get('ports', '22,23,53,80,135,139,443,445,993,995,1723,3306,3389,5432,5900,8080')
            scan_type = config.get('scan_type', '-sS')  # SYN scan
            
            # Executar scan
            scan_result = self.nm.scan(target, ports, scan_type + ' -T3 --max-rate 1000')
            
            for host in scan_result['scan']:
                host_info = scan_result['scan'][host]
                
                # Host up
                if host_info['status']['state'] == 'up':
                    findings.extend(self._analyze_host(host, host_info))
                    
            evidence['nmap_result'] = scan_result
            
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
    
    def _analyze_host(self, host: str, host_info: Dict) -> List[Dict]:
        """Analisa informações do host"""
        findings = []
        
        # Verificar portas abertas
        if 'tcp' in host_info:
            for port, port_info in host_info['tcp'].items():
                if port_info['state'] == 'open':
                    finding = self._analyze_open_port(host, port, port_info)
                    if finding:
                        findings.append(finding)
        
        return findings
    
    def _analyze_open_port(self, host: str, port: int, port_info: Dict) -> Dict:
        """Analisa porta aberta específica"""
        service = port_info.get('name', 'unknown')
        version = port_info.get('version', '')
        
        # Portas sensíveis
        sensitive_ports = {
            22: {'service': 'SSH', 'severity': 'info'},
            23: {'service': 'Telnet', 'severity': 'high'},  # Inseguro
            135: {'service': 'RPC', 'severity': 'medium'},
            139: {'service': 'NetBIOS', 'severity': 'medium'},
            445: {'service': 'SMB', 'severity': 'medium'},
            1433: {'service': 'MSSQL', 'severity': 'high'},
            3306: {'service': 'MySQL', 'severity': 'high'},
            3389: {'service': 'RDP', 'severity': 'medium'},
            5432: {'service': 'PostgreSQL', 'severity': 'high'},
            5900: {'service': 'VNC', 'severity': 'high'}
        }
        
        if port in sensitive_ports:
            config = sensitive_ports[port]
            return {
                'rule_id': f'open-{service.lower()}-port',
                'severity': config['severity'],
                'description': f'{config["service"]} service exposed on port {port}',
                'category': 'network_exposure',
                'host': host,
                'port': port,
                'service': service,
                'version': version
            }
        
        # Porta web em porta não padrão
        if service in ['http', 'https'] and port not in [80, 443]:
            return {
                'rule_id': 'web-service-nonstandard-port',
                'severity': 'info',
                'description': f'Web service running on non-standard port {port}',
                'category': 'service_discovery',
                'host': host,
                'port': port,
                'service': service
            }
        
        # Serviço genérico
        return {
            'rule_id': 'open-port',
            'severity': 'info',
            'description': f'Open port {port}/{service}',
            'category': 'service_discovery',
            'host': host,
            'port': port,
            'service': service,
            'version': version
        }
    
    def banner_grab(self, host: str, port: int, timeout: int = 5) -> str:
        """Captura banner de serviço"""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            sock.connect((host, port))
            
            # Enviar requisição básica dependendo da porta
            if port == 80:
                sock.send(b"GET / HTTP/1.0\r\n\r\n")
            elif port == 21:
                pass  # FTP envia banner automaticamente
            elif port == 25:
                pass  # SMTP envia banner automaticamente
            else:
                sock.send(b"\r\n")
                
            banner = sock.recv(1024).decode('utf-8', errors='ignore')
            sock.close()
            return banner.strip()
            
        except Exception:
            return ""