
import time
import json
import pika
import requests
from typing import Dict, Any
import sys
import os

# Adicionar o diretório scanners ao path
sys.path.append(os.path.join(os.path.dirname(__file__), 'scanners'))

from web_scanner import WebScanner
from network_scanner import NetworkScanner
from code_scanner import CodeScanner
from cloud_scanner import CloudScanner
from wifi_scanner import WiFiScanner

class SentinelWorker:
    def __init__(self):
        rabbitmq_url = os.getenv('RABBITMQ_URL', 'amqp://sentinel:sentinel@localhost:5672')
        self.orchestrator_url = os.getenv('ORCHESTRATOR_URL', 'http://localhost:3002')
        
        self.connection = pika.BlockingConnection(
            pika.URLParameters(rabbitmq_url)
        )
        self.channel = self.connection.channel()
        self.channel.queue_declare(queue='scan_tasks', durable=True)
        
        # Inicializar scanners
        self.scanners = {
            'web_scan': WebScanner(),
            'network_scan': NetworkScanner(), 
            'code_scan': CodeScanner(),
            'cloud_scan': CloudScanner(),
            'wifi_scan': WiFiScanner()
        }
        
    def process_task(self, ch, method, properties, body):
        """Processa tarefa recebida via RabbitMQ"""
        try:
            task = json.loads(body)
            print(f"Processando tarefa: {task}")
            
            scan_type = task.get('type')
            target = task.get('target')
            config = task.get('config', {})
            
            if scan_type in self.scanners:
                # Executar scanner apropriado
                scanner = self.scanners[scan_type]
                result = scanner.scan(target, config)
                
                print(f"Resultado do scan: {result}")
                
                # Enviar resultados de volta ao orchestrator
                if result.get('status') == 'completed':
                    self._send_findings_to_orchestrator(task, result)
                else:
                    print(f"Scan falhou: {result.get('error')}")
                    
            else:
                print(f"Tipo de scan não suportado: {scan_type}")
                
            ch.basic_ack(delivery_tag=method.delivery_tag)
            
        except Exception as e:
            print(f"Erro ao processar tarefa: {e}")
            ch.basic_nack(delivery_tag=method.delivery_tag, requeue=False)
    
    def _send_findings_to_orchestrator(self, task: Dict, result: Dict):
        """Envia findings para o orchestrator via HTTP"""
        try:
            # Converter findings para formato da API
            for finding in result.get('findings', []):
                finding_data = {
                    'asset_id': task.get('asset_id'),
                    'scanner': result['scanner'],
                    'severity': finding.get('severity', 'info'),
                    'description': finding.get('description', ''),
                    'sarif': self._convert_to_sarif(finding, result)
                }
                
                # Enviar finding
                response = requests.post(
                    f"{self.orchestrator_url}/findings",
                    json=finding_data,
                    timeout=10
                )
                
                if response.status_code == 201:
                    print(f"Finding enviado: {finding['rule_id']}")
                else:
                    print(f"Erro ao enviar finding: {response.status_code}")
                    
        except Exception as e:
            print(f"Erro ao enviar findings: {e}")
    
    def _convert_to_sarif(self, finding: Dict, scan_result: Dict) -> Dict:
        """Converte finding para formato SARIF"""
        return {
            "version": "2.1.0",
            "runs": [{
                "tool": {
                    "driver": {
                        "name": scan_result['scanner'],
                        "version": "1.0.0"
                    }
                },
                "results": [{
                    "ruleId": finding.get('rule_id', 'unknown'),
                    "message": {
                        "text": finding.get('description', '')
                    },
                    "level": self._map_severity_to_sarif(finding.get('severity', 'info')),
                    "locations": [{
                        "physicalLocation": {
                            "artifactLocation": {
                                "uri": scan_result.get('target', '')
                            }
                        }
                    }],
                    "properties": {
                        "category": finding.get('category', 'unknown'),
                        "scanner": scan_result['scanner']
                    }
                }]
            }]
        }
    
    def _map_severity_to_sarif(self, severity: str) -> str:
        """Mapeia severidade para níveis SARIF"""
        mapping = {
            'critical': 'error',
            'high': 'error',
            'medium': 'warning',
            'low': 'note',
            'info': 'note'
        }
        return mapping.get(severity, 'note')
    
    def start_consuming(self):
        """Inicia consumo de tarefas"""
        self.channel.basic_qos(prefetch_count=1)
        self.channel.basic_consume(
            queue='scan_tasks',
            on_message_callback=self.process_task
        )
        
        print("🔍 Sentinel Worker iniciado - aguardando tarefas...")
        print("Scanners disponíveis:", list(self.scanners.keys()))
        self.channel.start_consuming()

if __name__ == "__main__":
    worker = SentinelWorker()
    try:
        worker.start_consuming()
    except KeyboardInterrupt:
        print("Parando worker...")
        worker.channel.stop_consuming()
        worker.connection.close()
