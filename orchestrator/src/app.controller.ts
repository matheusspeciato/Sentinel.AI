
import { Controller, Get, Post, Body } from '@nestjs/common';
import { InjectRepository } from '@nestjs/typeorm';
import { Repository } from 'typeorm';
import { AppService } from './app.service';
import { Asset, Finding } from './entities';
import * as amqp from 'amqplib';
import { exec } from 'child_process';
import { promisify } from 'util';

const execAsync = promisify(exec);

interface Task {
  id: number;
  name: string;
  status: string;
}

@Controller()
export class AppController {
  private tasks: Task[] = [];
  private nextId = 1;

  constructor(
    private readonly appService: AppService,
    @InjectRepository(Asset)
    private assetRepository: Repository<Asset>,
    @InjectRepository(Finding)
    private findingRepository: Repository<Finding>,
  ) {}

  @Get('health')
  health(): { status: string } {
    return { status: 'ok' };
  }

  @Get('tasks')
  getTasks(): Task[] {
    return this.tasks;
  }

  @Get('assets')
  async getAssets(): Promise<Asset[]> {
    return this.assetRepository.find();
  }

  @Post('assets')
  async createAsset(@Body() assetData: { name: string; type?: string; tags?: string[] }): Promise<Asset> {
    const asset = this.assetRepository.create(assetData);
    return this.assetRepository.save(asset);
  }

  @Get('findings')
  async getFindings(): Promise<Finding[]> {
    return this.findingRepository.find();
  }

  @Post('findings')
  async createFinding(@Body() findingData: { asset_id: number; scanner: string; severity: string; description: string; sarif?: any }): Promise<Finding> {
    const finding = this.findingRepository.create(findingData);
    return this.findingRepository.save(finding);
  }

  @Post('scan')
  async scheduleScan(@Body() scanData: { asset_id: number; type: string; target: string }): Promise<{ status: string; task_id: number; message?: string }> {
    try {
      // Validar dados de entrada
      if (!scanData.target || !scanData.type) {
        return { 
          status: 'error', 
          task_id: 0, 
          message: 'Target e type são obrigatórios' 
        };
      }

      // Validar URL
      try {
        new URL(scanData.target);
      } catch {
        return { 
          status: 'error', 
          task_id: 0, 
          message: 'URL inválida' 
        };
      }

      // Criar tarefa no banco
      const task = this.scheduleTask(`${scanData.type}_scan`);
      
      // Simular processamento de scan (sem RabbitMQ por enquanto)
      console.log(`🔍 Scan agendado - ID: ${task.id}, Tipo: ${scanData.type}, Target: ${scanData.target}`);
      
      // Simular alguns findings para teste
      setTimeout(() => {
        this.simulateFindings(scanData.target, task.id);
      }, 2000);
      
      return { 
        status: 'scheduled', 
        task_id: task.id,
        message: `Scan ${scanData.type} agendado para ${scanData.target}`
      };
    } catch (error) {
      console.error('Erro ao agendar scan:', error);
      return { 
        status: 'error', 
        task_id: 0, 
        message: 'Erro interno do servidor' 
      };
    }
  }

  // Simular findings para demonstração
  private async simulateFindings(target: string, taskId: number) {
    try {
      const mockFindings = [
        {
          description: `SSL/TLS Configuration Analysis`,
          severity: 'medium',
          scanner: 'web_scanner',
          asset_id: 1,
          details: `Verificação da configuração SSL/TLS para ${target}. Análise de certificados, algoritmos de criptografia e protocolos suportados.`,
          recommendation: 'Verificar se o certificado SSL está válido e se protocolos seguros (TLS 1.2+) estão sendo utilizados.'
        },
        {
          description: `HTTP Security Headers Analysis`,
          severity: 'low',
          scanner: 'web_scanner', 
          asset_id: 1,
          details: `Análise dos cabeçalhos de segurança HTTP para ${target}. Verificação de HSTS, CSP, X-Frame-Options, X-Content-Type-Options.`,
          recommendation: 'Implementar cabeçalhos de segurança como HSTS para prevenir ataques man-in-the-middle e CSP para prevenir XSS.'
        },
        {
          description: `Network Port Scanning`,
          severity: 'info',
          scanner: 'network_scanner',
          asset_id: 1,
          details: `Varredura de portas de rede para ${target}. Identificação de serviços expostos e possíveis vetores de ataque.`,
          recommendation: 'Fechar portas desnecessárias e garantir que apenas serviços essenciais estejam expostos publicamente.'
        }
      ];

      for (const finding of mockFindings) {
        await this.findingRepository.save(finding);
      }

      // Atualizar status da tarefa
      const task = this.tasks.find(t => t.id === taskId);
      if (task) {
        task.status = 'completed';
      }

      console.log(`✅ Scan ${taskId} concluído - ${mockFindings.length} findings gerados`);
    } catch (error) {
      console.error('Erro ao simular findings:', error);
    }
  }

  @Post('scan-wifi')
  async scanWifiNetworks(): Promise<{ status: string; networks?: any[]; message?: string }> {
    try {
      // Executar comando real para escanear redes WiFi no Windows
      const { exec } = require('child_process');
      const util = require('util');
      const execAsync = util.promisify(exec);

      console.log('📶 Iniciando scan real de redes WiFi...');

      // Comando para listar perfis WiFi conhecidos e disponíveis
      const { stdout: profilesOutput } = await execAsync('netsh wlan show profile');
      const { stdout: networksOutput } = await execAsync('netsh wlan show interface');
      
      // Tentar obter redes disponíveis
      let availableNetworks = [];
      try {
        const { stdout: scanOutput } = await execAsync('netsh wlan show wlan');
        availableNetworks = this.parseWifiScanOutput(scanOutput);
      } catch (scanError) {
        console.warn('Não foi possível obter lista completa de redes:', scanError.message);
      }

      // Parse dos perfis conhecidos
      const knownProfiles = await this.parseWifiProfiles(profilesOutput);
      
      // Combinar informações
      const networks = await this.combineWifiInfo(knownProfiles, availableNetworks);

      // Se não conseguiu nenhuma rede real, usar dados de fallback
      if (networks.length === 0) {
        console.log('⚠️ Não foi possível detectar redes reais, usando dados de demonstração');
        return this.getFallbackNetworks();
      }

      console.log(`📶 Scan WiFi realizado - ${networks.length} redes encontradas`);
      
      return {
        status: 'success',
        networks: networks,
        message: `${networks.length} redes WiFi encontradas (scan real)`
      };
    } catch (error) {
      console.error('Erro ao escanear WiFi:', error);
      
      // Em caso de erro, retornar dados de demonstração
      console.log('⚠️ Erro no scan real, usando dados de demonstração');
      return this.getFallbackNetworks();
    }
  }

  // Parse da saída do comando netsh wlan show profile
  private async parseWifiProfiles(output: string): Promise<any[]> {
    const profiles = [];
    const lines = output.split('\n');
    
    for (const line of lines) {
      if (line.includes('Perfil de Todos os Usuários') || line.includes('All User Profile')) {
        const match = line.match(/:\s*(.+)$/);
        if (match) {
          const ssid = match[1].trim();
          const password = await this.getWifiPassword(ssid);
          profiles.push({
            ssid: ssid,
            known: true,
            password: password
          });
        }
      }
    }
    
    return profiles;
  }

  // Obter senha de uma rede WiFi conhecida
  private async getWifiPassword(ssid: string): Promise<string | null> {
    try {
      const command = `netsh wlan show profile name="${ssid}" key=clear`;
      const { stdout } = await execAsync(command);
      
      const lines = stdout.split('\n');
      for (const line of lines) {
        if (line.includes('Conteúdo da Chave') || line.includes('Key Content')) {
          const match = line.match(/:\s*(.+)$/);
          if (match) {
            return match[1].trim();
          }
        }
      }
      return null;
    } catch (error) {
      console.log(`⚠️ Não foi possível obter senha para ${ssid}:`, error.message);
      return null;
    }
  }

  // Parse da saída do scan de redes disponíveis
  private parseWifiScanOutput(output: string): any[] {
    const networks = [];
    // Implementação simplificada - em produção seria mais robusta
    const lines = output.split('\n');
    
    let currentNetwork: any = {};
    for (const line of lines) {
      if (line.includes('SSID')) {
        const match = line.match(/SSID\s+\d+\s*:\s*(.+)$/);
        if (match) {
          currentNetwork = { ssid: match[1].trim() };
        }
      } else if (line.includes('Signal') && currentNetwork.ssid) {
        const signalMatch = line.match(/(\d+)%/);
        if (signalMatch) {
          currentNetwork.signal = -100 + parseInt(signalMatch[1]);
          networks.push(currentNetwork);
          currentNetwork = {};
        }
      }
    }
    
    return networks;
  }

  // Combinar informações de perfis conhecidos e redes disponíveis
  private async combineWifiInfo(knownProfiles: any[], availableNetworks: any[]): Promise<any[]> {
    const networks = [];
    const { exec } = require('child_process');
    const util = require('util');
    const execAsync = util.promisify(exec);

    // Para cada perfil conhecido, tentar obter detalhes
    for (const profile of knownProfiles.slice(0, 10)) { // Limitar para não demorar muito
      try {
        const { stdout: detailOutput } = await execAsync(`netsh wlan show profile "${profile.ssid}" key=clear`);
        const networkInfo = this.parseNetworkDetails(detailOutput, profile.ssid);
        
        if (networkInfo) {
          // Adicionar senha se disponível
          networkInfo.password = profile.password;
          
          // Adicionar informação de sinal se disponível
          const availableInfo = availableNetworks.find(n => n.ssid === profile.ssid);
          if (availableInfo) {
            networkInfo.signal = availableInfo.signal;
            networkInfo.available = true;
          } else {
            networkInfo.signal = -90; // Sinal fraco se não detectado
            networkInfo.available = false;
          }
          
          networks.push(networkInfo);
        }
      } catch (error) {
        // Se der erro ao obter detalhes, adicionar info básica
        networks.push({
          ssid: profile.ssid,
          bssid: 'Unknown',
          signal: -90,
          security: 'Unknown',
          channel: 0,
          known: true,
          available: false,
          password: profile.password
        });
      }
    }

    return networks;
  }

  // Parse dos detalhes de uma rede específica
  private parseNetworkDetails(output: string, ssid: string): any {
    const lines = output.split('\n');
    let security = 'Unknown';
    let channel = 0;
    let bssid = 'Unknown';

    for (const line of lines) {
      if (line.includes('Autenticação') || line.includes('Authentication')) {
        const match = line.match(/:\s*(.+)$/);
        if (match) {
          const auth = match[1].trim();
          if (auth.includes('WPA2')) security = 'WPA2';
          else if (auth.includes('WPA3')) security = 'WPA3';
          else if (auth.includes('WEP')) security = 'WEP';
          else if (auth.includes('Aberto') || auth.includes('Open')) security = 'Open';
        }
      } else if (line.includes('Canal') || line.includes('Channel')) {
        const channelMatch = line.match(/(\d+)/);
        if (channelMatch) {
          channel = parseInt(channelMatch[1]);
        }
      }
    }

    // Gerar BSSID simulado baseado no SSID para consistência
    const hash = ssid.split('').reduce((a, b) => {
      a = ((a << 5) - a) + b.charCodeAt(0);
      return a & a;
    }, 0);
    const mac = Math.abs(hash).toString(16).padStart(12, '0');
    bssid = mac.match(/.{2}/g)?.join(':').toUpperCase().substring(0, 17) || 'Unknown';

    return {
      ssid: ssid,
      bssid: bssid,
      signal: -50, 
      security: security,
      channel: channel,
      known: true,
      available: true
    };
  }

  // Dados de fallback em caso de erro
  private getFallbackNetworks() {
    const mockNetworks = [
      {
        ssid: 'Casa_Principal_5G',
        bssid: 'AA:BB:CC:DD:EE:FF',
        signal: -45,
        security: 'WPA3',
        channel: 36,
        known: true,
        available: true,
        password: 'MinhaSenh@123',
        source: 'demo'
      },
      {
        ssid: 'Casa_Principal_2.4G',
        bssid: 'AA:BB:CC:DD:EE:FE',
        signal: -38,
        security: 'WPA3',
        channel: 6,
        known: true,
        available: true,
        password: 'MinhaSenh@123',
        source: 'demo'
      },
      {
        ssid: 'Rede_Irmao_WiFi',
        bssid: 'BB:CC:DD:EE:FF:00',
        signal: -55,
        security: 'WPA2',
        channel: 11,
        known: true,
        available: true,
        password: 'IrmaoWiFi2024',
        source: 'demo'
      },
      {
        ssid: 'NET_2G4A5B6C',
        bssid: 'CC:DD:EE:FF:00:11',
        signal: -67,
        security: 'WPA2',
        channel: 1,
        known: false,
        available: true,
        source: 'demo'
      },
      {
        ssid: 'Claro_5G_2024',
        bssid: 'DD:EE:FF:00:11:22',
        signal: -72,
        security: 'WPA2',
        channel: 44,
        known: false,
        available: true,
        source: 'demo'
      },
      {
        ssid: '',
        bssid: '22:33:44:55:66:77',
        signal: -78,
        security: 'WPA2',
        channel: 3,
        known: false,
        available: true,
        source: 'demo'
      }
    ];

    return {
      status: 'success',
      networks: mockNetworks,
      message: `${mockNetworks.length} redes WiFi encontradas (Simulação: Casa Principal + Irmão + Vizinhança)`
    };
  }

  @Post('test-wifi-security')
  async testWifiSecurity(@Body() data: { ssid: string; bssid: string }): Promise<{ status: string; task_id?: number; message?: string }> {
    try {
      if (!data.ssid && !data.bssid) {
        return {
          status: 'error',
          message: 'SSID ou BSSID é obrigatório'
        };
      }

      // Criar tarefa para teste de segurança WiFi
      const task = this.scheduleTask(`wifi_security_test`);
      
      console.log(`🔐 Teste de segurança WiFi agendado - ID: ${task.id}, SSID: ${data.ssid || 'Oculto'}`);
      
      // Simular teste de segurança WiFi
      setTimeout(() => {
        this.simulateWifiSecurityFindings(data.ssid, data.bssid, task.id);
      }, 3000);
      
      return {
        status: 'scheduled',
        task_id: task.id,
        message: `Teste de segurança iniciado para ${data.ssid || 'rede oculta'}`
      };
    } catch (error) {
      console.error('Erro ao testar segurança WiFi:', error);
      return {
        status: 'error',
        message: 'Erro interno do servidor'
      };
    }
  }

  // Simular findings de segurança WiFi
  private async simulateWifiSecurityFindings(ssid: string, bssid: string, taskId: number) {
    try {
      const networkName = ssid || 'Rede Oculta';
      const mockFindings = [
        {
          description: `Análise de Segurança WiFi - ${networkName}`,
          severity: 'medium',
          scanner: 'wifi_scanner',
          asset_id: 1,
          details: `Teste de segurança realizado na rede ${networkName} (${bssid}). Verificação de protocolo de segurança, força da senha e configurações.`,
          recommendation: 'Verificar se a rede utiliza WPA3 ou no mínimo WPA2 com senha forte. Evitar WEP ou redes abertas.'
        },
        {
          description: `Teste de Força da Senha - ${networkName}`,
          severity: ssid?.includes('123') || ssid?.includes('admin') ? 'high' : 'low',
          scanner: 'wifi_password_tester',
          asset_id: 1,
          details: `Teste de resistência da senha da rede ${networkName}. Verificação contra dicionários comuns e padrões fracos.`,
          recommendation: ssid?.includes('123') ? 'CRÍTICO: Senha aparenta ser fraca. Use senhas com pelo menos 12 caracteres, misturando letras, números e símbolos.' : 'Senha aparenta ter boa complexidade. Continue usando senhas fortes.'
        },
        {
          description: `Configuração de Protocolo - ${networkName}`,
          severity: 'info',
          scanner: 'wifi_protocol_analyzer',
          asset_id: 1,
          details: `Análise do protocolo de segurança usado pela rede ${networkName}. Verificação de compatibilidade e segurança.`,
          recommendation: 'Se possível, migre para WPA3 para melhor segurança. Desabilite WPS se não estiver em uso.'
        }
      ];

      for (const finding of mockFindings) {
        await this.findingRepository.save(finding);
      }

      // Atualizar status da tarefa
      const task = this.tasks.find(t => t.id === taskId);
      if (task) {
        task.status = 'completed';
      }

      console.log(`✅ Teste WiFi ${taskId} concluído - ${mockFindings.length} findings gerados para ${networkName}`);
    } catch (error) {
      console.error('Erro ao simular findings WiFi:', error);
    }
  }

  // Exemplo de agendamento de tarefa
  scheduleTask(name: string): Task {
    const task = { id: this.nextId++, name, status: 'scheduled' };
    this.tasks.push(task);
    return task;
  }
}
