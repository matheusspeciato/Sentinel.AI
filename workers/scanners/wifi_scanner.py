"""
WiFi Scanner - Scanner de redes WiFi disponíveis multiplataforma
"""
import platform
import subprocess
import json
import re
import time
from typing import Dict, List, Any

class WiFiScanner:
    def __init__(self):
        self.name = "wifi_scanner"
        self.version = "1.0.0"
        
    def scan(self, target: str = "local", config: Dict = None) -> Dict[str, Any]:
        """Executa scan de redes WiFi disponíveis"""
        findings = []
        evidence = {}
        
        try:
            print(f"🔍 Iniciando scan de redes WiFi...")
            
            # Obter redes disponíveis
            networks = self._scan_wifi()
            
            print(f"📡 Encontradas {len(networks)} redes WiFi")
            
            # Processar cada rede encontrada
            for network in networks:
                ssid = network.get('ssid', '')
                if not ssid:
                    continue
                    
                # Analisar cada BSSID da rede
                for bssid_info in network.get('bssids', []):
                    finding = self._analyze_network(network, bssid_info)
                    if finding:
                        findings.append(finding)
            
            # Evidências do scan
            evidence = {
                'networks_found': len(networks),
                'scan_method': self._get_scan_method(),
                'raw_networks': networks
            }
            
            return {
                "scanner": self.name,
                "target": target,
                "findings": findings,
                "evidence": evidence,
                "status": "completed"
            }
            
        except Exception as e:
            print(f"❌ Erro no scan WiFi: {e}")
            return {
                "scanner": self.name,
                "target": target,
                "error": str(e),
                "status": "failed"
            }
    
    def _scan_wifi(self) -> List[Dict[str, Any]]:
        """Executa scan de WiFi baseado no OS"""
        osname = platform.system().lower()
        
        if "windows" in osname:
            # Desconectar temporariamente para scan completo
            try:
                print("🔌 Desconectando temporariamente para scan completo...")
                subprocess.run(["netsh", "wlan", "disconnect"], capture_output=True, timeout=10)
                time.sleep(2)  # Aguardar desconexão
            except Exception as e:
                print(f"⚠️ Aviso: Não foi possível desconectar - {e}")
            
            # Executar scan
            out = self._run_command(["netsh", "wlan", "show", "networks", "mode=bssid"])
            networks = self._parse_windows_netsh(out)
            
            # Reconectar à rede principal
            try:
                print("🔗 Reconectando à rede...")
                subprocess.run(['netsh', 'wlan', 'connect', 'name=CAIFORA-5G'], capture_output=True, timeout=10)
            except Exception as e:
                print(f"⚠️ Aviso: Não foi possível reconectar automaticamente - {e}")
            
            return networks
            
        elif "darwin" in osname:
            airport = "/System/Library/PrivateFrameworks/Apple80211.framework/Versions/Current/Resources/airport"
            out = self._run_command([airport, "-s"])
            return self._parse_macos_airport(out)
        else:
            # Linux: tenta nmcli, cai para iwlist
            try:
                out = self._run_command(["nmcli", "-t", "-f", "SSID,BSSID,CHAN,FREQ,RATE,SIGNAL,SECURITY", "device", "wifi", "list"])
                return self._parse_linux_nmcli(out)
            except Exception:
                out = self._run_command(["sudo", "iwlist", "scanning"])
                return self._parse_linux_iwlist(out)
    
    def _run_command(self, cmd: List[str]) -> str:
        """Executa comando e retorna output"""
        return subprocess.check_output(cmd, encoding="utf-8", errors="ignore")
    
    def _get_scan_method(self) -> str:
        """Retorna método de scan baseado no OS"""
        osname = platform.system().lower()
        if "windows" in osname:
            return "netsh wlan"
        elif "darwin" in osname:
            return "airport"
        else:
            return "nmcli/iwlist"
    
    def _analyze_network(self, network: Dict, bssid_info: Dict) -> Dict[str, Any]:
        """Analisa uma rede WiFi e gera finding se necessário"""
        ssid = network.get('ssid', '')
        bssid = bssid_info.get('bssid', '')
        
        # Análise de segurança
        security_issues = []
        security_level = "info"
        
        # Verificar criptografia
        auth = network.get('auth', '').lower()
        encryption = network.get('encryption', '').lower()
        security = bssid_info.get('security', '').lower()
        
        if any(keyword in text for text in [auth, encryption, security] for keyword in ['open', 'none', 'wep']):
            security_issues.append("Rede sem criptografia ou com WEP (inseguro)")
            security_level = "high"
        elif any(keyword in text for text in [auth, encryption, security] for keyword in ['wpa']):
            if not any(keyword in text for text in [auth, encryption, security] for keyword in ['wpa2', 'wpa3']):
                security_issues.append("Rede usando WPA1 (deprecado)")
                security_level = "medium"
        
        # Verificar força do sinal
        signal = bssid_info.get('signal_percent') or bssid_info.get('rssi_dbm')
        signal_info = ""
        if signal:
            if isinstance(signal, int):
                if signal > 0:  # Percentual
                    signal_info = f"Sinal: {signal}%"
                else:  # RSSI em dBm
                    signal_info = f"RSSI: {signal} dBm"
        
        # Informações da rede
        description_parts = [f"Rede WiFi: {ssid}"]
        if bssid:
            description_parts.append(f"BSSID: {bssid}")
        if signal_info:
            description_parts.append(signal_info)
        
        channel = bssid_info.get('channel')
        if channel:
            description_parts.append(f"Canal: {channel}")
        
        frequency = bssid_info.get('frequency_mhz') or bssid_info.get('frequency_ghz')
        if frequency:
            freq_unit = "MHz" if bssid_info.get('frequency_mhz') else "GHz"
            description_parts.append(f"Frequência: {frequency} {freq_unit}")
        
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
                    "security_type": security
                },
                "signal": bssid_info,
                "channel": channel,
                "frequency": frequency,
                "security_issues": security_issues
            }
        }
    
    def _parse_windows_netsh(self, output: str) -> List[Dict[str, Any]]:
        """Parser para output do netsh no Windows"""
        lines = output.splitlines()
        networks = []
        current = None
        bssid_current = None

        # Regexes
        re_ssid = re.compile(r"^SSID\s+\d+\s*:\s*(.*)$", re.I)
        re_bssid = re.compile(r"^BSSID\s+\d+\s*:\s*([0-9A-Fa-f:-]{11,})$", re.I)
        re_kv = {
            "signal": re.compile(r"^(?:Sinal|Signal)\s*:\s*(\d+)%", re.I),
            "channel": re.compile(r"^(?:Canal|Channel)\s*:\s*([\d]+)", re.I),
            "frequency": re.compile(r"^(?:Frequência|Frequency)\s*:\s*([\d]+)\s*MHz", re.I),
            "radio_type": re.compile(r"^(?:Tipo de rádio|Radio type)\s*:\s*(.+)$", re.I),
            "band": re.compile(r"^(?:Banda|Band)\s*:\s*(.+)$", re.I),
            "auth": re.compile(r"^(?:Autenticação|Authentication)\s*:\s*(.+)$", re.I),
            "encryption": re.compile(r"^(?:Criptografia|Encryption)\s*:\s*(.+)$", re.I),
            "network_type": re.compile(r"^(?:Tipo de rede|Network type)\s*:\s*(.+)$", re.I),
        }

        for raw in lines:
            line = raw.strip()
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

    def _parse_macos_airport(self, output: str) -> List[Dict[str, Any]]:
        """Parser para output do airport no macOS"""
        networks = []
        mac_re = re.compile(r"([0-9A-Fa-f]{2}(:[0-9A-Fa-f]{2}){5})")
        
        for line in output.splitlines()[1:]:  # pula cabeçalho
            line = line.rstrip()
            m = mac_re.search(line)
            if not m:
                continue
            bssid = m.group(1).upper()
            left = line[:m.start()].rstrip()
            right = line[m.end():].strip()
            cols = re.split(r"\s{2,}", right)
            
            rssi = None
            channel = None
            security = None
            if cols:
                try:
                    rssi = int(cols[0])
                except:
                    rssi = None
            if len(cols) > 1:
                channel = cols[1]
            if len(cols) > 4:
                security = cols[4]
            
            ssid = left.strip()
            networks.append({
                "ssid": ssid,
                "bssids": [{
                    "bssid": bssid,
                    "rssi_dbm": rssi,
                    "channel": channel,
                    "security": security
                }]
            })
        
        # Consolidar por SSID
        consolidated = {}
        for n in networks:
            k = n["ssid"]
            consolidated.setdefault(k, {"ssid": k, "bssids": []})
            consolidated[k]["bssids"].extend(n["bssids"])
        return list(consolidated.values())

    def _parse_linux_nmcli(self, output: str) -> List[Dict[str, Any]]:
        """Parser para output do nmcli no Linux"""
        networks = {}
        for ln in output.splitlines():
            parts = []
            buf = ""
            esc = False
            for ch in ln:
                if esc:
                    buf += ch
                    esc = False
                elif ch == "\\":
                    esc = True
                elif ch == ":":
                    parts.append(buf)
                    buf = ""
                else:
                    buf += ch
            parts.append(buf)
            while len(parts) < 7:
                parts.append("")
            ssid, bssid, chan, freq, rate, signal, sec = parts[:7]
            entry = networks.setdefault(ssid, {"ssid": ssid, "bssids": [], "security": sec or None})
            try:
                sig = int(signal)
            except:
                sig = None
            entry["bssids"].append({
                "bssid": bssid.upper(),
                "channel": int(chan) if chan.isdigit() else None,
                "frequency_mhz": int(freq) if freq.isdigit() else None,
                "rate": rate or None,
                "signal_percent": sig,
                "security": sec or None
            })
        return list(networks.values())

    def _parse_linux_iwlist(self, output: str) -> List[Dict[str, Any]]:
        """Parser para output do iwlist no Linux"""
        networks = {}
        for cell in output.split("Cell "):
            essid_m = re.search(r'ESSID:"(.*)"', cell)
            if not essid_m:
                continue
            ssid = essid_m.group(1)
            bssid_m = re.search(r"Address:\s*([0-9A-Fa-f:]{17})", cell)
            qual_m = re.search(r"Quality=(\d+)/(\d+)", cell)
            freq_m = re.search(r"Frequency[:=]([\d\.]+)", cell)
            chan_m = re.search(r"Channel\s*(\d+)", cell)
            enc = "encrypted" if "Encryption key:on" in cell else "open"
            networks.setdefault(ssid, {"ssid": ssid, "bssids": []})
            networks[ssid]["bssids"].append({
                "bssid": bssid_m.group(1).upper() if bssid_m else None,
                "quality_percent": int(qual_m.group(1)) / int(qual_m.group(2)) * 100 if qual_m else None,
                "frequency_ghz": float(freq_m.group(1)) if freq_m else None,
                "channel": int(chan_m.group(1)) if chan_m else None,
                "security": enc
            })
        return list(networks.values())