"""
Teste simples do worker
"""
import os
import sys

# Adicionar o diretório scanners ao path
sys.path.append(os.path.join(os.path.dirname(__file__), 'scanners'))

try:
    from wifi_scanner import WiFiScanner
    
    print("🔍 Testando WiFi Scanner Worker...")
    
    scanner = WiFiScanner()
    print(f"Scanner criado: {scanner.name} v{scanner.version}")
    
    result = scanner.scan("local")
    print(f"Scanner: {result.get('scanner')}")
    print(f"Status: {result.get('status')}")
    print(f"Findings: {len(result.get('findings', []))}")
    print("✅ WiFi Scanner Worker funcionando!")
    
except Exception as e:
    print(f"❌ Erro: {e}")
    import traceback
    traceback.print_exc()