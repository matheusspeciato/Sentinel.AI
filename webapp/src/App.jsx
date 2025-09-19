import React, { useEffect, useState } from 'react';

function App() {
  const [health, setHealth] = useState(null);
  const [tasks, setTasks] = useState([]);
  const [findings, setFindings] = useState([]);
  const [assets, setAssets] = useState([]);
  const [activeTab, setActiveTab] = useState('dashboard');
  const [targetUrl, setTargetUrl] = useState('https://example.com');
  const [wifiNetworks, setWifiNetworks] = useState([]);
  const [scanningWifi, setScanningWifi] = useState(false);

  useEffect(() => {
    fetchDashboardData();
  }, []);

  const fetchDashboardData = () => {
    fetch('http://localhost:3002/health')
      .then((res) => res.json())
      .then(setHealth)
      .catch(() => setHealth({ status: 'error' }));

    fetch('http://localhost:3002/tasks')
      .then((res) => res.json())
      .then(setTasks)
      .catch(() => setTasks([]));

    fetch('http://localhost:3002/findings')
      .then((res) => res.json())
      .then(setFindings)
      .catch(() => setFindings([]));

    fetch('http://localhost:3002/assets')
      .then((res) => res.json())
      .then(setAssets)
      .catch(() => setAssets([]));
  };

  const startWebScan = async () => {
    if (!targetUrl.trim()) {
      alert('Por favor, digite uma URL válida');
      return;
    }

    try {
      const response = await fetch('http://localhost:3002/scan', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          asset_id: 1,
          type: 'web_scan',
          target: targetUrl,
        }),
      });
      
      const result = await response.json();
      
      if (result.status === 'scheduled') {
        alert(`✅ ${result.message || 'Scan agendado com sucesso!'}\nTask ID: ${result.task_id}`);
        
        setTimeout(() => {
          fetchDashboardData();
        }, 3000);
      } else {
        alert(`❌ Erro: ${result.message || 'Falha ao agendar scan'}`);
      }
    } catch (error) {
      alert('❌ Erro de conexão com o servidor');
      console.error('Erro:', error);
    }
  };

  const scanWifiNetworks = async () => {
    setScanningWifi(true);
    try {
      const response = await fetch('http://localhost:3002/scan-wifi', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
      });
      
      const result = await response.json();
      
      if (result.status === 'success') {
        setWifiNetworks(result.networks || []);
        const isReal = result.networks?.some(net => 
          net.source === 'real_scan_bssid' || 
          net.source === 'real' ||
          net.source === 'real_scan'
        ) || false;
        const dataType = isReal ? '(Scan Real do Sistema)' : '(Dados de Demonstração)';
        alert(`✅ Encontradas ${result.networks?.length || 0} redes WiFi ${dataType}`);
      } else {
        alert(`❌ Erro: ${result.message || 'Falha ao escanear redes WiFi'}`);
      }
    } catch (error) {
      alert('❌ Erro de conexão com o servidor');
      console.error('Erro:', error);
    } finally {
      setScanningWifi(false);
    }
  };

  const testWifiSecurity = async (ssid, bssid) => {
    try {
      const response = await fetch('http://localhost:3002/test-wifi-security', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ssid, bssid }),
      });
      
      const result = await response.json();
      
      if (result.status === 'scheduled') {
        alert(`🔍 Teste de segurança iniciado para ${ssid}\nTask ID: ${result.task_id}`);
        setTimeout(() => {
          fetchDashboardData();
        }, 2000);
      } else {
        alert(`❌ Erro: ${result.message || 'Falha ao iniciar teste'}`);
      }
    } catch (error) {
      alert('❌ Erro de conexão com o servidor');
      console.error('Erro:', error);
    }
  };

  const TabButton = ({ id, label, icon }) => (
    <button
      onClick={() => setActiveTab(id)}
      className={`flex items-center space-x-2 px-4 py-2 rounded-t-lg transition-colors ${
        activeTab === id
          ? 'bg-blue-600 text-white'
          : 'bg-gray-200 text-gray-700 hover:bg-gray-300'
      }`}
    >
      <span>{icon}</span>
      <span>{label}</span>
    </button>
  );

  const DashboardTab = () => (
    <div className="space-y-6">
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-6">
        <div className="bg-white p-4 rounded shadow">
          <h2 className="text-lg font-semibold mb-2">API Status</h2>
          <span
            className={`px-2 py-1 rounded text-sm ${
              health?.status === 'ok' ? 'bg-green-100 text-green-800' : 'bg-red-100 text-red-800'
            }`}
          >
            {health ? health.status : 'Loading...'}
          </span>
        </div>

        <div className="bg-white p-4 rounded shadow">
          <h2 className="text-lg font-semibold mb-2">Tarefas</h2>
          <p className="text-2xl font-bold">{tasks.length}</p>
        </div>

        <div className="bg-white p-4 rounded shadow">
          <h2 className="text-lg font-semibold mb-2">Achados</h2>
          <p className="text-2xl font-bold">{findings.length}</p>
        </div>

        <div className="bg-white p-4 rounded shadow">
          <h2 className="text-lg font-semibold mb-2">Ativos</h2>
          <p className="text-2xl font-bold">{assets.length}</p>
        </div>
      </div>

      <div className="bg-white p-6 rounded shadow">
        <h2 className="text-xl font-semibold mb-4">Achados Recentes</h2>
        {findings.length === 0 ? (
          <p className="text-gray-500">Nenhum achado encontrado.</p>
        ) : (
          <div className="space-y-4">
            {findings.slice(0, 5).map((finding) => (
              <div key={finding.id} className={`border-l-4 pl-4 p-4 rounded-r-lg ${
                finding.severity === 'high' ? 'border-red-500 bg-red-50' :
                finding.severity === 'medium' ? 'border-yellow-500 bg-yellow-50' :
                finding.severity === 'low' ? 'border-blue-500 bg-blue-50' :
                'border-gray-500 bg-gray-50'
              }`}>
                <div className="flex items-center justify-between mb-2">
                  <h3 className="font-semibold text-lg">{finding.description}</h3>
                  <span className={`px-2 py-1 rounded text-xs font-medium ${
                    finding.severity === 'high' ? 'bg-red-100 text-red-800' :
                    finding.severity === 'medium' ? 'bg-yellow-100 text-yellow-800' :
                    finding.severity === 'low' ? 'bg-blue-100 text-blue-800' :
                    'bg-gray-100 text-gray-800'
                  }`}>
                    {finding.severity?.toUpperCase()}
                  </span>
                </div>
                
                {finding.details && (
                  <div className="mb-3">
                    <p className="text-sm text-gray-700">{finding.details}</p>
                  </div>
                )}
                
                {finding.recommendation && (
                  <div className="mb-3 p-3 bg-white rounded border-l-2 border-green-400">
                    <h4 className="font-medium text-green-800 mb-1">💡 Recomendação:</h4>
                    <p className="text-sm text-green-700">{finding.recommendation}</p>
                  </div>
                )}
                
                <div className="flex justify-between text-xs text-gray-500">
                  <span>Scanner: {finding.scanner}</span>
                  <span>Asset ID: {finding.asset_id}</span>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );

  const WebTab = () => (
    <div className="space-y-6">
      <div className="bg-white p-6 rounded shadow">
        <h2 className="text-xl font-semibold mb-4">🌐 Auditoria Web</h2>
        <p className="text-gray-600 mb-4">
          Realize auditorias de segurança em websites e aplicações web. Analise SSL/TLS, cabeçalhos de segurança e vulnerabilidades comuns.
        </p>
        
        <div className="space-y-4">
          <div>
            <label className="block text-sm font-medium text-gray-700 mb-2">
              URL do site para auditoria:
            </label>
            <input
              type="url"
              value={targetUrl}
              onChange={(e) => setTargetUrl(e.target.value)}
              placeholder="https://exemplo.com"
              className="w-full px-3 py-2 border border-gray-300 rounded-md focus:outline-none focus:ring-2 focus:ring-blue-500"
            />
          </div>
          
          <button
            onClick={startWebScan}
            className="bg-blue-600 text-white px-6 py-3 rounded-lg hover:bg-blue-700 disabled:bg-gray-400 flex items-center space-x-2"
            disabled={!targetUrl.trim()}
          >
            <span>🔍</span>
            <span>Iniciar Auditoria Web</span>
          </button>
        </div>
      </div>

      <div className="bg-blue-50 p-4 rounded-lg border border-blue-200">
        <h3 className="font-semibold text-blue-800 mb-2">🛡️ O que será verificado:</h3>
        <ul className="text-sm text-blue-700 space-y-1">
          <li>• Configuração SSL/TLS e certificados</li>
          <li>• Cabeçalhos de segurança HTTP</li>
          <li>• Análise de portas e serviços expostos</li>
          <li>• Verificação de vulnerabilidades conhecidas</li>
        </ul>
      </div>
    </div>
  );

  const LocalTab = () => (
    <div className="space-y-6">
      <div className="bg-white p-6 rounded shadow">
        <h2 className="text-xl font-semibold mb-4">📡 Auditoria Local - Redes WiFi</h2>
        <p className="text-gray-600 mb-4">
          Escaneie redes WiFi próximas e teste a segurança das configurações. 
          <span className="text-orange-600 font-medium"> Use apenas em redes próprias para auditoria de segurança.</span>
        </p>
        
        <div className="space-y-4">
          <button
            onClick={scanWifiNetworks}
            disabled={scanningWifi}
            className="bg-green-600 text-white px-6 py-3 rounded-lg hover:bg-green-700 disabled:bg-gray-400 flex items-center space-x-2"
          >
            <span>📶</span>
            <span>{scanningWifi ? 'Escaneando...' : 'Escanear Redes WiFi'}</span>
          </button>
        </div>
      </div>

      {wifiNetworks.length > 0 && (
        <div className="bg-white p-6 rounded shadow">
          <h3 className="text-lg font-semibold mb-4">Redes WiFi Encontradas ({wifiNetworks.length})</h3>
          <div className="space-y-3">
            {wifiNetworks.map((network, index) => (
              <div key={index} className={`border p-4 rounded-lg ${
                network.known ? 'border-blue-300 bg-blue-50' : 'border-gray-300'
              }`}>
                <div className="flex justify-between items-start">
                  <div className="flex-1">
                    <div className="flex items-center space-x-2 mb-2">
                      <h4 className="font-medium text-lg">{network.ssid || 'Rede Oculta'}</h4>
                      {network.known && (
                        <span className="bg-blue-100 text-blue-800 text-xs px-2 py-1 rounded">
                          Conhecida
                        </span>
                      )}
                      {network.available === false && (
                        <span className="bg-gray-100 text-gray-600 text-xs px-2 py-1 rounded">
                          Fora de alcance
                        </span>
                      )}
                    </div>
                    
                    <div className="grid grid-cols-2 md:grid-cols-4 gap-2 text-sm text-gray-600 mb-2">
                      <div>
                        <span className="font-medium">BSSID:</span><br />
                        <span className="font-mono text-xs">{network.bssid}</span>
                      </div>
                      <div>
                        <span className="font-medium">Sinal:</span><br />
                        <span className={`font-medium ${
                          network.signal > -50 ? 'text-green-600' :
                          network.signal > -70 ? 'text-yellow-600' : 'text-red-600'
                        }`}>
                          {network.signal}dBm
                        </span>
                      </div>
                      <div>
                        <span className="font-medium">Segurança:</span><br />
                        <span className={`font-medium ${
                          network.security === 'WPA3' ? 'text-green-600' :
                          network.security === 'WPA2' ? 'text-blue-600' :
                          network.security === 'WEP' ? 'text-red-600' :
                          network.security === 'Open' ? 'text-red-600' : 'text-gray-600'
                        }`}>
                          {network.security}
                        </span>
                      </div>
                      <div>
                        <span className="font-medium">Canal:</span><br />
                        <span>{network.channel || 'N/A'}</span>
                      </div>
                    </div>

                    {/* Senha da rede (se disponível) */}
                    {network.password && (
                      <div className="mt-3 p-3 bg-yellow-50 border border-yellow-200 rounded-lg">
                        <div className="flex items-center justify-between">
                          <div>
                            <span className="font-medium text-yellow-800">🔑 Senha da Rede:</span>
                            <div className="mt-1">
                              <span className="font-mono bg-yellow-100 px-2 py-1 rounded text-yellow-900">
                                {network.password}
                              </span>
                            </div>
                          </div>
                          <div className="text-xs text-yellow-700">
                            ⚠️ Informação sensível
                          </div>
                        </div>
                        <div className="mt-2 text-xs text-yellow-700">
                          <strong>Nota de Segurança:</strong> Esta senha foi encontrada nos perfis salvos do sistema. 
                          Considere alterar senhas fracas ou compartilhadas.
                        </div>
                      </div>
                    )}

                    {/* Barra de força do sinal */}
                    <div className="mb-2">
                      <div className="flex items-center space-x-2">
                        <span className="text-xs text-gray-500">Força do sinal:</span>
                        <div className="flex-1 bg-gray-200 rounded-full h-2">
                          <div 
                            className={`h-2 rounded-full ${
                              network.signal > -50 ? 'bg-green-500' :
                              network.signal > -70 ? 'bg-yellow-500' : 'bg-red-500'
                            }`}
                            style={{
                              width: `${Math.max(0, Math.min(100, (100 + network.signal)))}%`
                            }}
                          ></div>
                        </div>
                        <span className="text-xs text-gray-500">
                          {network.signal > -50 ? 'Excelente' :
                           network.signal > -70 ? 'Bom' : 'Fraco'}
                        </span>
                      </div>
                    </div>
                  </div>
                  
                  <button
                    onClick={() => testWifiSecurity(network.ssid, network.bssid)}
                    className="bg-orange-600 text-white px-4 py-2 rounded hover:bg-orange-700 text-sm ml-4"
                  >
                    🔐 Testar Segurança
                  </button>
                </div>
              </div>
            ))}
          </div>
          
          <div className="mt-4 p-3 bg-blue-50 rounded border border-blue-200">
            <h4 className="font-medium text-blue-800 mb-1">ℹ️ Informações do Scan:</h4>
            <p className="text-sm text-blue-700">
              • <strong>Redes Conhecidas:</strong> Perfis salvos no seu computador<br />
              • <strong>Força do Sinal:</strong> -30dBm (excelente) a -90dBm (muito fraco)<br />
              • <strong>Segurança:</strong> WPA3 &gt; WPA2 &gt; WEP &gt; Open (sem proteção)
            </p>
          </div>
        </div>
      )}

      <div className="bg-orange-50 p-4 rounded-lg border border-orange-200">
        <h3 className="font-semibold text-orange-800 mb-2">⚠️ Aviso Legal:</h3>
        <p className="text-sm text-orange-700">
          Esta funcionalidade deve ser usada APENAS para auditoria de segurança em suas próprias redes ou com autorização explícita. 
          O uso não autorizado pode violar leis locais. Use responsavelmente.
        </p>
      </div>
    </div>
  );

  return (
    <div className="min-h-screen p-8 bg-gray-100">
      <h1 className="text-4xl font-bold text-blue-700 mb-8">Sentinel.AI - Plataforma de Auditoria</h1>

      {/* Sistema de Tabs */}
      <div className="mb-6">
        <div className="flex space-x-2 border-b border-gray-300">
          <TabButton id="dashboard" label="Dashboard" icon="📊" />
          <TabButton id="web" label="Web" icon="🌐" />
          <TabButton id="local" label="Local" icon="📡" />
        </div>
      </div>

      {/* Conteúdo das Tabs */}
      <div className="tab-content">
        {activeTab === 'dashboard' && <DashboardTab />}
        {activeTab === 'web' && <WebTab />}
        {activeTab === 'local' && <LocalTab />}
      </div>
    </div>
  );
}

export default App;