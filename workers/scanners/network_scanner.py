"""
Network Scanner - Nmap wrapper para descoberta de portas e serviços
"""
import nmap
import socket
import subprocess
from typing import Dict, List, Any
import json

class NetworkScanner:
    def __init__(self):
        self.name = "network_scanner"
        self.version = "1.0.0"
        try:
            self.nm = nmap.PortScanner()
        except nmap.PortScannerError as e:
            print(f"Erro ao inicializar nmap: {e}")
            self.nm = None
        
    def scan(self, target: str, config: Dict = None) -> Dict[str, Any]:
        """Executa scan de rede em target"""
        findings = []
        evidence = {}
        
        try:
            if not self.nm:
                return {
                    "scanner": self.name,
                    "target": target,
                    "error": "Nmap não disponível. Instale nmap no sistema.",
                    "status": "failed"
                }

            # Se target for 'local' ou 'localhost', escanear rede local
            if target.lower() in ['local', 'localhost', '127.0.0.1']:
                target = self._get_local_network()
                print(f"🔍 Escaneando rede local: {target}")

            # Configuração padrão - safe scan
            ports = config.get('ports', '22,23,53,80,135,139,443,445,993,995,1723,3306,3389,5432,5900,8080') if config else '22,23,53,80,135,139,443,445,993,995,1723,3306,3389,5432,5900,8080'
            scan_type = config.get('scan_type', '-sS') if config else '-sS'  # SYN scan
            
            print(f"🔍 Iniciando scan de rede: {target} - Portas: {ports}")
            
            # Executar scan
            scan_result = self.nm.scan(target, ports, scan_type + ' -T3 --max-rate 1000')
            
            print(f"📊 Scan concluído. Hosts encontrados: {len(scan_result.get('scan', {}))}")
            
            for host in scan_result['scan']:
                host_info = scan_result['scan'][host]
                
                # Host up
                if host_info['status']['state'] == 'up':
                    host_findings = self._analyze_host(host, host_info)
                    findings.extend(host_findings)
                    print(f"✅ Host {host} analisado - {len(host_findings)} findings")
                    
            evidence['nmap_result'] = scan_result
            
            print(f"🔍 Scan finalizado - {len(findings)} findings total")
            
            return {
                "scanner": self.name,
                "target": target,
                "findings": findings,
                "evidence": evidence,
                "status": "completed"
            }
            
        except Exception as e:
            print(f"❌ Erro no scan: {e}")
            return {
                "scanner": self.name,
                "target": target,
                "error": str(e),
                "status": "failed"
            }

    def _get_local_network(self) -> str:
        """Detecta a rede local automaticamente"""
        try:
            # Tentar obter IP local conectando a um servidor externo
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.connect(("8.8.8.8", 80))
            local_ip = sock.getsockname()[0]
            sock.close()
            
            # Assumir máscara /24 para redes privadas
            if local_ip.startswith('192.168.'):
                return f"{'.'.join(local_ip.split('.')[:-1])}.0/24"
            elif local_ip.startswith('10.'):
                return f"{'.'.join(local_ip.split('.')[:-1])}.0/24"
            elif local_ip.startswith('172.'):
                return f"{'.'.join(local_ip.split('.')[:-1])}.0/24"
            else:
                return "192.168.1.0/24"  # Fallback final
                
        except Exception as e:
            print(f"⚠️ Erro ao detectar rede local: {e}")
            return "192.168.1.0/24"  # Fallback absoluto
    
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