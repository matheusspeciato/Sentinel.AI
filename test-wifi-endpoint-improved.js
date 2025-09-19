const https = require('http');

function testWifiEndpoint() {
    console.log('🔍 Testando endpoint WiFi melhorado...');
    
    const postData = JSON.stringify({
        target: 'local'
    });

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

    const req = https.request(options, (res) => {
        let data = '';

        res.on('data', (chunk) => {
            data += chunk;
        });

        res.on('end', () => {
            try {
                const result = JSON.parse(data);
                console.log('✅ Resposta recebida:');
                console.log(`Status: ${result.status}`);
                console.log(`Mensagem: ${result.message}`);
                
                if (result.networks) {
                    console.log(`📊 Total de redes: ${result.networks.length}`);
                    
                    console.log('\n🌐 Redes detectadas:');
                    result.networks.forEach((network, index) => {
                        console.log(`${index + 1}. ${network.ssid}`);
                        console.log(`   Autenticação: ${network.authentication || 'N/A'}`);
                        console.log(`   Sinal: ${network.signal || 'N/A'}`);
                        console.log(`   BSSIDs: ${network.bssids ? network.bssids.length : 0}`);
                        console.log('');
                    });
                }
                
                console.log(`\n🎯 RESULTADO: ${result.networks ? result.networks.length : 0} redes detectadas!`);
                
            } catch (error) {
                console.error('❌ Erro ao fazer parse da resposta:', error);
                console.log('Raw response:', data);
            }
        });
    });

    req.on('error', (error) => {
        console.error('❌ Erro na requisição:', error.message);
    });

    req.write(postData);
    req.end();
}

testWifiEndpoint();