const http = require('http');
const { exec } = require('child_process');
const util = require('util');
const execAsync = util.promisify(exec);

const port = 3003;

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

// Servidor HTTP
const server = http.createServer(async (req, res) => {
    // CORS headers
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
    
    if (req.method === 'OPTIONS') {
        res.writeHead(200);
        res.end();
        return;
    }
    
    if (req.method === 'POST' && req.url === '/scan-wifi') {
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
                message: `${networks.length} redes WiFi encontradas (scan direto - sem worker)`
            };
            
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify(response, null, 2));
            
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
            
            res.writeHead(500, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify(fallbackResponse, null, 2));
        }
    } 
    else if (req.method === 'GET' && req.url === '/health') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ status: 'ok' }));
    }
    else {
        res.writeHead(404, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'Endpoint não encontrado' }));
    }
});

// Iniciar servidor
server.listen(port, () => {
    console.log(`🚀 Servidor de teste rodando em http://localhost:${port}`);
    console.log(`📡 Endpoint WiFi: POST http://localhost:${port}/scan-wifi`);
    console.log(`🔍 Health check: GET http://localhost:${port}/health`);
    console.log(`\n💡 Teste com: curl -X POST http://localhost:${port}/scan-wifi`);
});