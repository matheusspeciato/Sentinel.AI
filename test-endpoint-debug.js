const http = require('http');

function testWifiEndpoint() {
    console.log('🔍 Testando endpoint WiFi...');
    
    const postData = JSON.stringify({ target: 'local' });
    
    const options = {
        hostname: 'localhost',
        port: 3002,
        path: '/scan-wifi',
        method: 'POST',
        headers: {
            'Content-Type': 'application/json',
            'Content-Length': Buffer.byteLength(postData)
        }
    };

    const req = http.request(options, (res) => {
        let data = '';
        
        res.on('data', (chunk) => {
            data += chunk;
        });
        
        res.on('end', () => {
            try {
                const result = JSON.parse(data);
                
                console.log('\n✅ RESPOSTA RECEBIDA:');
                console.log(`Status: ${result.status}`);
                console.log(`Mensagem: ${result.message}`);
                
                if (result.networks) {
                    const networks = result.networks;
                    console.log(`\n📊 Total de redes: ${networks.length}`);
                    
                    // Verificar se são dados reais ou mockados
                    const hasRealNetworks = networks.some(net => 
                        net.source === 'real_scan_bssid' || 
                        net.ssid === 'CAIFORA-5G' ||
                        net.ssid === 'CAIFORA'
                    );
                    
                    const hasMockNetworks = networks.some(net => 
                        net.source === 'demo' ||
                        net.ssid === 'Casa_Principal_5G' ||
                        net.ssid === 'Rede_Irmao_WiFi'
                    );
                    
                    console.log(`\n🔍 ANÁLISE DOS DADOS:`);
                    console.log(`  Dados reais detectados: ${hasRealNetworks ? '✅ SIM' : '❌ NÃO'}`);
                    console.log(`  Dados mockados detectados: ${hasMockNetworks ? '⚠️ SIM' : '✅ NÃO'}`);
                    
                    console.log(`\n🌐 Primeiras 5 redes:`);
                    networks.slice(0, 5).forEach((network, index) => {
                        console.log(`${index + 1}. ${network.ssid} (source: ${network.source || 'N/A'})`);
                    });
                    
                    if (hasMockNetworks) {
                        console.log(`\n❌ PROBLEMA: Endpoint ainda retorna dados mockados!`);
                    } else if (hasRealNetworks) {
                        console.log(`\n✅ SUCESSO: Endpoint retorna dados reais!`);
                    } else {
                        console.log(`\n⚠️ INCERTO: Não foi possível determinar o tipo dos dados`);
                    }
                }
                
            } catch (error) {
                console.error('❌ Erro ao fazer parse da resposta:', error);
                console.log('Raw response:', data);
            }
        });
    });

    req.on('error', (error) => {
        console.error('❌ Erro na requisição:', error.message);
        console.log('💡 Dica: Verifique se o orchestrator está rodando em localhost:3002');
    });

    req.write(postData);
    req.end();
}

testWifiEndpoint();