"""
Teste do WiFi Scanner Worker - Direto
"""
import platform
import subprocess
import json
import re
from typing import List, Dict, Any

def run_command(cmd: List[str]) -> str:
    return subprocess.check_output(cmd, encoding="utf-8", errors="ignore")

def test_wifi_direct():
    print("🔍 Testando scan WiFi direto...")
    
    osname = platform.system().lower()
    print(f"Sistema operacional: {osname}")
    
    if "windows" in osname:
        try:
            print("📶 Executando netsh wlan show networks mode=bssid...")
            output = run_command(["netsh", "wlan", "show", "networks", "mode=bssid"])
            
            print(f"\n📋 Output do comando:")
            print(output[:500] + "..." if len(output) > 500 else output)
            
            # Parse simples para contar redes
            lines = output.splitlines()
            ssid_count = 0
            bssid_count = 0
            
            for line in lines:
                if re.match(r"^SSID\s+\d+\s*:", line, re.I):
                    ssid_count += 1
                if re.match(r"^BSSID\s+\d+\s*:", line, re.I):
                    bssid_count += 1
            
            print(f"\n� Estatísticas:")
            print(f"  - SSIDs encontrados: {ssid_count}")
            print(f"  - BSSIDs encontrados: {bssid_count}")
            
        except Exception as e:
            print(f"❌ Erro: {e}")
    else:
        print(f"⚠️ Sistema {osname} não suportado neste teste")

if __name__ == "__main__":
    test_wifi_direct()