import subprocess
import json

def test_wifi_scan():
    print("Testing WiFi scan with disconnect/reconnect...")
    
    # Step 1: Disconnect
    print("1. Disconnecting...")
    result = subprocess.run("netsh wlan disconnect", shell=True, capture_output=True, text=True)
    print(f"   Disconnect result: {result.returncode}")
    
    # Step 2: Scan networks
    print("2. Scanning networks...")
    result = subprocess.run("netsh wlan show networks mode=bssid", shell=True, capture_output=True, text=True)
    
    if result.returncode == 0:
        lines = result.stdout.split('\n')
        network_count = 0
        networks = []
        
        for line in lines:
            if line.strip().startswith('SSID'):
                network_count += 1
                ssid_part = line.split(':', 1)
                if len(ssid_part) > 1:
                    ssid = ssid_part[1].strip()
                    networks.append(ssid if ssid else '[Hidden Network]')
        
        print(f"   Networks found: {network_count}")
        for i, net in enumerate(networks, 1):
            print(f"   {i}. {net}")
    
    # Step 3: Reconnect
    print("3. Reconnecting to CAIFORA-5G...")
    result = subprocess.run('netsh wlan connect name="CAIFORA-5G"', shell=True, capture_output=True, text=True)
    print(f"   Reconnect result: {result.returncode}")
    
    return network_count

if __name__ == "__main__":
    count = test_wifi_scan()
    print(f"\n✅ Total networks detected: {count}")