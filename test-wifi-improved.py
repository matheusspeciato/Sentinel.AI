#!/usr/bin/env python3
"""
Script para testar o WiFi scanner completo
"""

import subprocess
import json
import re
from datetime import datetime

def run_command(command):
    """Executa comando e retorna a saída"""
    try:
        result = subprocess.run(command, shell=True, capture_output=True, text=True, encoding='utf-8')
        return result.stdout, result.stderr, result.returncode
    except Exception as e:
        return "", str(e), 1

def disconnect_wifi():
    """Desconecta do WiFi temporariamente para fazer scan completo"""
    print("🔌 Desconectando temporariamente do WiFi para scan completo...")
    stdout, stderr, code = run_command("netsh wlan disconnect")
    if code == 0:
        print("✅ Desconectado com sucesso")
        return True
    else:
        print(f"❌ Erro ao desconectar: {stderr}")
        return False

def scan_wifi_networks():
    """Faz scan completo das redes WiFi"""
    print("📡 Escaneando redes WiFi...")
    stdout, stderr, code = run_command("netsh wlan show networks mode=bssid")
    
    if code != 0:
        print(f"❌ Erro no scan: {stderr}")
        return []
    
    return parse_netsh_output(stdout)

def reconnect_wifi(ssid="CAIFORA-5G"):
    """Reconecta à rede WiFi"""
    print(f"🔗 Reconectando à rede {ssid}...")
    stdout, stderr, code = run_command(f'netsh wlan connect name="{ssid}"')
    if code == 0:
        print("✅ Reconectado com sucesso")
    else:
        print(f"⚠️ Erro ao reconectar: {stderr}")

def parse_netsh_output(output):
    """Parse da saída do comando netsh"""
    networks = []
    current_network = None
    current_bssid = None
    
    lines = output.split('\n')
    
    for line in lines:
        line = line.strip()
        
        # Match SSID
        ssid_match = re.match(r'SSID (\d+) : (.*)$', line)
        if ssid_match:
            if current_network:
                networks.append(current_network)
            
            ssid = ssid_match.group(2).strip()
            current_network = {
                'ssid': ssid if ssid else '[Rede Oculta]',
                'type': '',
                'authentication': '',
                'encryption': '',
                'signal': '',
                'channel': '',
                'frequency': '',
                'bssids': []
            }
            current_bssid = None
            continue
        
        # Informações da rede
        if current_network:
            if line.startswith('Tipo de rede'):
                current_network['type'] = line.split(':', 1)[1].strip()
            elif line.startswith('Autenticação'):
                current_network['authentication'] = line.split(':', 1)[1].strip()
            elif line.startswith('Criptografia'):
                current_network['encryption'] = line.split(':', 1)[1].strip()
            
            # BSSID
            bssid_match = re.match(r'BSSID (\d+)\s*:\s*([a-fA-F0-9:]{17})', line)
            if bssid_match:
                current_bssid = {
                    'bssid': bssid_match.group(2),
                    'signal': '',
                    'channel': '',
                    'frequency': ''
                }
                current_network['bssids'].append(current_bssid)
                continue
            
            # Informações do BSSID atual
            if current_bssid:
                if 'Sinal' in line:
                    current_bssid['signal'] = line.split(':', 1)[1].strip()
                elif 'Canal' in line:
                    current_bssid['channel'] = line.split(':', 1)[1].strip()
                elif 'Banda' in line:
                    current_bssid['frequency'] = line.split(':', 1)[1].strip()
    
    # Adicionar última rede
    if current_network:
        networks.append(current_network)
    
    return networks

def analyze_security(network):
    """Analisa segurança da rede"""
    vulnerabilities = []
    auth = network.get('authentication', '').lower()
    encryption = network.get('encryption', '').lower()
    
    if 'abrir' in auth or auth == '':
        vulnerabilities.append({
            'type': 'CRITICAL',
            'title': 'Rede Aberta - Sem Autenticação',
            'description': 'Esta rede não possui proteção por senha'
        })
    
    if 'wep' in encryption:
        vulnerabilities.append({
            'type': 'HIGH',
            'title': 'Criptografia WEP Vulnerável',
            'description': 'WEP é facilmente quebrado, recomenda-se WPA2/WPA3'
        })
    
    if 'wpa-personal' in auth and 'wpa2' not in auth:
        vulnerabilities.append({
            'type': 'MEDIUM',
            'title': 'WPA1 Desatualizado',
            'description': 'WPA1 possui vulnerabilidades conhecidas'
        })
    
    return vulnerabilities

def generate_findings(networks):
    """Gera findings de segurança"""
    findings = []
    
    for network in networks:
        vulnerabilities = analyze_security(network)
        
        for vuln in vulnerabilities:
            finding = {
                'id': f"wifi_{network['ssid'].replace(' ', '_')}_{vuln['type']}".lower(),
                'title': f"{vuln['title']} - {network['ssid']}",
                'severity': vuln['type'],
                'description': vuln['description'],
                'network': network['ssid'],
                'authentication': network.get('authentication', 'Unknown'),
                'encryption': network.get('encryption', 'Unknown'),
                'bssid_count': len(network.get('bssids', [])),
                'timestamp': datetime.now().isoformat()
            }
            findings.append(finding)
    
    return findings

def main():
    print("🔍 Teste Completo do WiFi Scanner")
    print("=" * 50)
    
    # Passo 1: Desconectar
    if not disconnect_wifi():
        print("❌ Não foi possível desconectar. Tentando scan mesmo assim...")
    
    # Passo 2: Scan
    networks = scan_wifi_networks()
    
    # Passo 3: Reconectar
    reconnect_wifi()
    
    # Passo 4: Análise
    print(f"\n📊 Resultados do Scan:")
    print(f"🌐 Total de redes encontradas: {len(networks)}")
    
    for i, network in enumerate(networks, 1):
        print(f"\n{i}. SSID: {network['ssid']}")
        print(f"   Autenticação: {network.get('authentication', 'N/A')}")
        print(f"   Criptografia: {network.get('encryption', 'N/A')}")
        print(f"   BSSIDs: {len(network.get('bssids', []))}")
    
    # Passo 5: Análise de Segurança
    findings = generate_findings(networks)
    print(f"\n🚨 Findings de segurança: {len(findings)}")
    
    for finding in findings:
        print(f"   [{finding['severity']}] {finding['title']}")
    
    # Passo 6: Salvar resultados
    result = {
        'timestamp': datetime.now().isoformat(),
        'networks_found': len(networks),
        'networks': networks,
        'findings': findings
    }
    
    with open('wifi_scan_complete.json', 'w', encoding='utf-8') as f:
        json.dump(result, f, indent=2, ensure_ascii=False)
    
    print(f"\n💾 Resultados salvos em 'wifi_scan_complete.json'")
    return result

if __name__ == "__main__":
    result = main()