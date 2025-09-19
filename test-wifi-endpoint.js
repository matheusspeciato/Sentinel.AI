const { exec } = require('child_process');
const util = require('util');
const execAsync = util.promisify(exec);

async function testWifiScan() {
    try {
        console.log('🔍 Testando scan WiFi direto...');
        
        // Comando para escanear redes WiFi
        const { stdout: networksOutput } = await execAsync('netsh wlan show networks');
        const { stdout: interfaceOutput } = await execAsync('netsh wlan show interfaces');
        
        // Parse simples das redes
        const networks = parseAvailableNetworks(networksOutput, interfaceOutput);
        
        console.log(`📡 Encontradas ${networks.length} redes WiFi:`);
        networks.forEach((network, index) => {
            console.log(`  ${index + 1}. ${network.ssid} (${network.signal || 'N/A'})`);
        });
        
        // Simular resposta da API
        const response = {
            status: 'success',
            networks: networks,
            message: `${networks.length} redes WiFi encontradas (scan direto)`
        };
        
        console.log('\n✅ Teste concluído com sucesso!');
        console.log('📊 Resposta da API:', JSON.stringify(response, null, 2));
        
    } catch (error) {
        console.error('❌ Erro no teste:', error.message);
        
        // Fallback com dados demo
        const fallbackResponse = {
            status: 'success',
            networks: [
                { ssid: 'Demo Network 1', signal: '75%', security: 'WPA2' },
                { ssid: 'Demo Network 2', signal: '50%', security: 'Open' }
            ],
            message: 'Dados de demonstração (erro no scan real)'
        };
        
        console.log('🔄 Usando dados de fallback:', JSON.stringify(fallbackResponse, null, 2));
    }
}

function parseAvailableNetworks(networksOutput, interfaceOutput) {
    const networks = [];
    
    // Parse das redes disponíveis usando regex correto
    const lines = networksOutput.split('\n');
    for (const line of lines) {
        if (line.includes('SSID') && line.includes(':')) {
            const match = line.match(/SSID \d+ : (.+)/);
            if (match) {
                networks.push({
                    ssid: match[1].trim(),
                    signal: 'Desconhecido',
                    security: 'Desconhecido',
                    connected: false
                });
            }
        }
    }
    
    return networks;
}

// Executar teste
testWifiScan();