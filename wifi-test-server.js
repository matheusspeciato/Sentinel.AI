const express = require('express');
const { exec } = require('child_process');
const util = require('util');
const execAsync = util.promisify(exec);

const app = express();
app.use(express.json());

// Parser de redes WiFi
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

// Endpoint de teste WiFi
app.post('/scan-wifi-test', async (req, res) => {
    try {
        console.log('🔍 Testando scan WiFi direto (sem mock)...');
        
        // Executar comando direto
        const { stdout: networksOutput } = await execAsync('netsh wlan show networks mode=bssid');
        console.log('✅ Comando netsh executado com sucesso');
        
        // Parse das redes
        const networks = parseNetworksWithBSSID(networksOutput);
        console.log(`✅ Parser processou ${networks.length} redes`);
        
        res.json({
            status: 'success',
            networks: networks,
            message: `${networks.length} redes WiFi REAIS encontradas (teste direto)`,
            timestamp: new Date().toISOString()
        });
        
    } catch (error) {
        console.error('❌ Erro no scan:', error);
        res.status(500).json({
            status: 'error',
            message: error.message
        });
    }
});

app.get('/health', (req, res) => {
    res.json({ status: 'ok', service: 'WiFi Test Server' });
});

const PORT = 3003;
app.listen(PORT, () => {
    console.log(`🚀 Servidor de teste WiFi rodando em http://localhost:${PORT}`);
    console.log(`📡 Endpoint de teste: POST http://localhost:${PORT}/scan-wifi-test`);
    console.log(`🔍 Health check: GET http://localhost:${PORT}/health`);
});