// Teste do parser de redes WiFi
function parseNetworksWithBSSID(networksOutput) {
    const networks = [];
    const lines = networksOutput.split('\n');
    let currentNetwork = null;

    for (const line of lines) {
        const trimmedLine = line.trim();

        // Detectar nova rede pelo SSID
        const ssidMatch = trimmedLine.match(/^SSID (\d+) : (.*)$/);
        if (ssidMatch) {
            // Salvar rede anterior se existir
            if (currentNetwork) {
                networks.push(currentNetwork);
            }

            // Iniciar nova rede
            const ssid = ssidMatch[2].trim();
            currentNetwork = {
                ssid: ssid || '[Rede Oculta]',
                source: 'real_scan_bssid',
                isAvailable: true,
                authentication: '',
                encryption: '',
                networkType: '',
                signal: '',
                bssids: [],
            };
            continue;
        }

        if (currentNetwork) {
            // Parse de informações da rede
            if (trimmedLine.startsWith('Tipo de rede')) {
                currentNetwork.networkType = trimmedLine.split(':')[1]?.trim() || '';
            } else if (trimmedLine.startsWith('Autenticação')) {
                currentNetwork.authentication = trimmedLine.split(':')[1]?.trim() || '';
            } else if (trimmedLine.startsWith('Criptografia')) {
                currentNetwork.encryption = trimmedLine.split(':')[1]?.trim() || '';
            }

            // Parse de BSSID
            const bssidMatch = trimmedLine.match(/^BSSID (\d+)\s*:\s*([a-fA-F0-9:]{17})/);
            if (bssidMatch) {
                currentNetwork.bssids.push({
                    bssid: bssidMatch[2],
                    signal: '',
                    channel: '',
                    frequency: '',
                });
            }

            // Parse de informações do BSSID atual
            if (currentNetwork.bssids.length > 0) {
                const lastBssid = currentNetwork.bssids[currentNetwork.bssids.length - 1];
                
                if (trimmedLine.includes('Sinal')) {
                    lastBssid.signal = trimmedLine.split(':')[1]?.trim() || '';
                    // Usar sinal do primeiro BSSID como sinal principal da rede
                    if (!currentNetwork.signal) {
                        currentNetwork.signal = lastBssid.signal;
                    }
                } else if (trimmedLine.includes('Canal')) {
                    lastBssid.channel = trimmedLine.split(':')[1]?.trim() || '';
                } else if (trimmedLine.includes('Banda')) {
                    lastBssid.frequency = trimmedLine.split(':')[1]?.trim() || '';
                }
            }
        }
    }

    // Adicionar última rede
    if (currentNetwork) {
        networks.push(currentNetwork);
    }

    return networks;
}

// Executar comando e testar parser
const { exec } = require('child_process');
const util = require('util');
const execAsync = util.promisify(exec);

async function testParser() {
    try {
        console.log('🔍 Testando parser de redes WiFi...');
        
        const { stdout: networksOutput } = await execAsync('netsh wlan show networks mode=bssid');
        console.log('📡 Output do comando netsh obtido');
        
        const networks = parseNetworksWithBSSID(networksOutput);
        
        console.log(`✅ Parser processou ${networks.length} redes:`);
        
        networks.forEach((network, index) => {
            console.log(`${index + 1}. SSID: ${network.ssid}`);
            console.log(`   Auth: ${network.authentication}`);
            console.log(`   Encryption: ${network.encryption}`);
            console.log(`   Signal: ${network.signal}`);
            console.log(`   BSSIDs: ${network.bssids.length}`);
            console.log('');
        });
        
        return networks;
        
    } catch (error) {
        console.error('❌ Erro no teste:', error);
        return [];
    }
}

testParser();