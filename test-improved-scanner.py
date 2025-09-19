import sys
import os

# Adicionar path dos scanners
sys.path.append(os.path.join(os.path.dirname(__file__), 'workers', 'scanners'))

from wifi_scanner import WiFiScanner

def test_improved_wifi_scanner():
    print("🔍 Testando WiFi Scanner Melhorado")
    print("=" * 50)
    
    scanner = WiFiScanner()
    result = scanner.scan()
    
    print(f"\n📊 Resultados:")
    print(f"Scanner: {result.get('scanner', 'N/A')}")
    print(f"Status: {result.get('status', 'N/A')}")
    print(f"Redes encontradas: {len(result.get('findings', []))}")
    
    if 'error' in result:
        print(f"❌ Erro: {result['error']}")
        return
    
    print(f"\n🌐 Redes detectadas:")
    for i, finding in enumerate(result.get('findings', []), 1):
        ssid = finding.get('network_name', 'N/A')
        severity = finding.get('severity', 'N/A')
        description = finding.get('description', 'N/A')
        print(f"{i}. SSID: {ssid} | Severidade: {severity}")
        print(f"   Descrição: {description}")
    
    # Estatísticas por severidade
    findings = result.get('findings', [])
    severities = {}
    for finding in findings:
        sev = finding.get('severity', 'unknown')
        severities[sev] = severities.get(sev, 0) + 1
    
    print(f"\n📈 Estatísticas por severidade:")
    for sev, count in severities.items():
        print(f"   {sev}: {count} findings")

if __name__ == "__main__":
    test_improved_wifi_scanner()