const express = require('express');
const { exec } = require('child_process');
const util = require('util');
const execAsync = util.promisify(exec);

const app = express();
const port = 3002;

// Middleware para JSON
app.use(express.json());

// Função para parse das redes WiFi
function parseAvailableNetworks(networksOutput, interfaceOutput) {
    const networks = [];
    
    const lines = networksOutput.split('\n');
    for (const line of lines) {
        if (line.includes('SSID') && line.includes(':')) {
            const match = line.match(/SSID \d+ : (.+)/);
            if (match) {
                networks.push({
                    ssid: match[1].trim(),
                    signal: 'Detectado',
                    security: 'WPA2',
                    connected: false
                });
            }
        }
    }
    
    return networks;
}

// Endpoint para scan WiFi
app.post('/scan-wifi', async (req, res) => {
    try {
        console.log('📶 [API] Iniciando scan WiFi...');
        
        // Executar comando netsh
        const { stdout: networksOutput } = await execAsync('netsh wlan show networks');
        const { stdout: interfaceOutput } = await execAsync('netsh wlan show interfaces');
        
        // Parse das redes
        const networks = parseAvailableNetworks(networksOutput, interfaceOutput);
        
        console.log(`📡 [API] Encontradas ${networks.length} redes WiFi`);
        
        const response = {
            status: 'success',
            networks: networks,
            message: `${networks.length} redes WiFi encontradas (scan direto)`
        };
        
        res.json(response);
        
    } catch (error) {
        console.error('❌ [API] Erro no scan WiFi:', error.message);
        
        // Fallback com dados demo
        const fallbackResponse = {
            status: 'error',
            networks: [
                { ssid: 'Demo Network 1', signal: '75%', security: 'WPA2', connected: false },
                { ssid: 'Demo Network 2', signal: '50%', security: 'Open', connected: false }
            ],
            message: 'Erro no scan real - dados de demonstração'
        };
        
        res.json(fallbackResponse);
    }
});

// Health check
app.get('/health', (req, res) => {
    res.json({ status: 'ok' });
});

// Iniciar servidor
app.listen(port, () => {
    console.log(`🚀 Servidor de teste rodando em http://localhost:${port}`);
    console.log(`📡 Endpoint WiFi: POST http://localhost:${port}/scan-wifi`);
    console.log(`🔍 Health check: GET http://localhost:${port}/health`);
});

module.exports = app;