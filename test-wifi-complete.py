"""
Teste completo do WiFi Scanner
"""
import platform
import subprocess
import json
import re
from typing import List, Dict, Any

def run_command(cmd: List[str]) -> str:
    return subprocess.check_output(cmd, encoding="utf-8", errors="ignore")

def parse_windows_netsh(output: str) -> List[Dict[str, Any]]:
    """Parser para output do netsh no Windows"""
    lines = output.splitlines()
    networks = []
    current = None
    bssid_current = None

    # Regexes corrigidos
    re_ssid = re.compile(r"^SSID\s+\d+\s*:\s*(.*)$", re.I)
    re_bssid = re.compile(r"^\s*BSSID\s+\d+\s*:\s*([0-9A-Fa-f:-]{11,})$", re.I)
    re_kv = {
        "signal": re.compile(r"^\s*(?:Sinal|Signal)\s*:\s*(\d+)%", re.I),
        "channel": re.compile(r"^\s*(?:Canal|Channel)\s*:\s*([\d]+)", re.I),
        "frequency": re.compile(r"^\s*(?:Frequência|Frequency)\s*:\s*([\d]+)\s*MHz", re.I),
        "radio_type": re.compile(r"^\s*(?:Tipo de rádio|Radio type)\s*:\s*(.+)$", re.I),
        "band": re.compile(r"^\s*(?:Banda|Band)\s*:\s*(.+)$", re.I),
        "auth": re.compile(r"^\s*(?:Autenticação|Authentication)\s*:\s*(.+)$", re.I),
        "encryption": re.compile(r"^\s*(?:Criptografia|Encryption)\s*:\s*(.+)$", re.I),
        "network_type": re.compile(r"^\s*(?:Tipo de rede|Network type)\s*:\s*(.+)$", re.I),
    }

    for raw in lines:
        line = raw.rstrip()
        if not line:
            continue

        m_ssid = re_ssid.match(line)
        if m_ssid:
            if current:
                networks.append(current)
            current = {
                "ssid": m_ssid.group(1).strip(),
                "network_type": None,
                "auth": None,
                "encryption": None,
                "bssids": []
            }
            bssid_current = None
            continue

        if current is None:
            continue

        # Campos do SSID
        for key in ("network_type", "auth", "encryption"):
            m = re_kv[key].match(line)
            if m:
                current[key] = m.group(1).strip()
                break

        # Novo BSSID
        m_b = re_bssid.match(line)
        if m_b:
            bssid_current = {
                "bssid": m_b.group(1).replace("-", ":").upper(),
                "signal_percent": None,
                "channel": None,
                "frequency_mhz": None,
                "radio_type": None,
                "band": None,
            }
            current["bssids"].append(bssid_current)
            continue

        # Atributos do BSSID atual
        if bssid_current is not None:
            for attr, regex in re_kv.items():
                if attr in ("network_type", "auth", "encryption"):
                    continue
                m = regex.match(line)
                if m:
                    if attr == "signal":
                        bssid_current["signal_percent"] = int(m.group(1))
                    elif attr == "channel":
                        bssid_current["channel"] = int(m.group(1))
                    elif attr == "frequency":
                        try:
                            bssid_current["frequency_mhz"] = int(m.group(1))
                        except:
                            bssid_current["frequency_mhz"] = None
                    else:
                        bssid_current[attr] = m.group(1).strip()
                    break

    if current:
        networks.append(current)

    return networks

def analyze_network(network: Dict, bssid_info: Dict) -> Dict[str, Any]:
    """Analisa uma rede WiFi e gera finding"""
    ssid = network.get('ssid', '')
    bssid = bssid_info.get('bssid', '')
    
    # Análise de segurança
    security_issues = []
    security_level = "info"
    
    # Verificar criptografia
    auth = network.get('auth', '').lower()
    encryption = network.get('encryption', '').lower()
    
    if 'open' in auth or 'none' in encryption:
        security_issues.append("Rede sem criptografia (insegura)")
        security_level = "high"
    elif 'wep' in auth or 'wep' in encryption:
        security_issues.append("Rede usando WEP (inseguro)")
        security_level = "high"
    elif 'wpa-personal' in auth and 'wpa2' not in auth:
        security_issues.append("Rede usando WPA1 (deprecado)")
        security_level = "medium"
    
    # Verificar força do sinal
    signal = bssid_info.get('signal_percent')
    signal_info = f"Sinal: {signal}%" if signal else "Sinal: desconhecido"
    
    # Informações da rede
    description_parts = [f"Rede WiFi: {ssid}"]
    if bssid:
        description_parts.append(f"BSSID: {bssid}")
    description_parts.append(signal_info)
    
    channel = bssid_info.get('channel')
    if channel:
        description_parts.append(f"Canal: {channel}")
    
    band = bssid_info.get('band')
    if band:
        description_parts.append(f"Banda: {band}")
    
    if security_issues:
        description_parts.extend(security_issues)
    
    return {
        "type": "wifi_network",
        "severity": security_level,
        "description": " | ".join(description_parts),
        "details": {
            "ssid": ssid,
            "bssid": bssid,
            "security": {
                "auth": network.get('auth'),
                "encryption": network.get('encryption'),
            },
            "signal": bssid_info,
            "channel": channel,
            "band": band,
            "security_issues": security_issues
        }
    }

def test_wifi_complete():
    print("🔍 Teste completo do WiFi Scanner...")
    
    try:
        print("📶 Executando netsh wlan show networks mode=bssid...")
        output = run_command(["netsh", "wlan", "show", "networks", "mode=bssid"])
        
        print(f"\n📋 Parsing das redes...")
        networks = parse_windows_netsh(output)
        
        print(f"📡 Encontradas {len(networks)} redes WiFi")
        
        findings = []
        for network in networks:
            ssid = network.get('ssid', '')
            if not ssid:
                continue
                
            print(f"\n🌐 Rede: {ssid}")
            print(f"  - Autenticação: {network.get('auth')}")
            print(f"  - Criptografia: {network.get('encryption')}")
            print(f"  - BSSIDs: {len(network.get('bssids', []))}")
            
            for bssid_info in network.get('bssids', []):
                finding = analyze_network(network, bssid_info)
                findings.append(finding)
                print(f"    - BSSID: {bssid_info.get('bssid')}")
                print(f"    - Sinal: {bssid_info.get('signal_percent')}%")
                print(f"    - Canal: {bssid_info.get('channel')}")
                print(f"    - Banda: {bssid_info.get('band')}")
                print(f"    - Severidade: {finding['severity']}")
        
        result = {
            "scanner": "wifi_scanner",
            "target": "local",
            "findings": findings,
            "evidence": {
                'networks_found': len(networks),
                'scan_method': 'netsh wlan',
                'raw_networks': networks
            },
            "status": "completed"
        }
        
        print(f"\n📊 Resultado final:")
        print(f"  - Networks: {len(networks)}")
        print(f"  - Findings: {len(findings)}")
        print(f"  - Status: {result['status']}")
        
        # Salvar resultado para debug
        with open('wifi-scan-result.json', 'w', encoding='utf-8') as f:
            json.dump(result, f, ensure_ascii=False, indent=2)
        print(f"\n💾 Resultado salvo em wifi-scan-result.json")
        
    except Exception as e:
        print(f"❌ Erro: {e}")

if __name__ == "__main__":
    test_wifi_complete()