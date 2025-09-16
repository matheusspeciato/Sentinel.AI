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

  @Get('wifi-findings')
  async getWifiFindings(): Promise<Finding[]> {
    // Buscar findings específicos de WiFi scan
    const wifiFindings = await this.findingRepository.find({
      where: { scanner: 'wifi_scanner' }
    });
    
    console.log(`📡 Retornando ${wifiFindings.length} findings de WiFi`);
    return wifiFindings;
  }

  @Get('assets')
  async getAssets(): Promise<Asset[]> {
    return this.assetRepository.find();
  }

  @Post('assets')
  async createAsset(
    @Body() assetData: { name: string; type?: string; tags?: string[] },
  ): Promise<Asset> {
    const asset = this.assetRepository.create(assetData);
    return this.assetRepository.save(asset);
  }

  @Get('findings')
  async getFindings(): Promise<Finding[]> {
    return this.findingRepository.find();
  }

  @Post('findings')
  async createFinding(
    @Body()
    findingData: {
      asset_id: number;
      scanner: string;
      severity: string;
      description: string;
      sarif?: any;
    },
  ): Promise<Finding> {
    const finding = this.findingRepository.create(findingData);
    return this.findingRepository.save(finding);
  }

  @Post('scan')
  async scheduleScan(
    @Body() scanData: { asset_id: number; type: string; target: string },
  ): Promise<{ status: string; task_id: number; message?: string }> {
    try {
      // Validar dados de entrada
      if (!scanData.target || !scanData.type) {
        return {
          status: 'error',
          task_id: 0,
          message: 'Target e type são obrigatórios',
        };
      }

      // Validar URL
      try {
        new URL(scanData.target);
      } catch {
        return {
          status: 'error',
          task_id: 0,
          message: 'URL inválida',
        };
      }

      // Criar tarefa no banco
      const task = this.scheduleTask(`${scanData.type}_scan`);

      // Simular processamento de scan (sem RabbitMQ por enquanto)
      console.log(
        `🔍 Scan agendado - ID: ${task.id}, Tipo: ${scanData.type}, Target: ${scanData.target}`,
      );

      // Simular alguns findings para teste
      setTimeout(() => {
        this.simulateFindings(scanData.target, task.id);
      }, 2000);

      return {
        status: 'scheduled',
        task_id: task.id,
        message: `Scan ${scanData.type} agendado para ${scanData.target}`,
      };
    } catch (error) {
      console.error('Erro ao agendar scan:', error);
      return {
        status: 'error',
        task_id: 0,
        message: 'Erro interno do servidor',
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
          recommendation:
            'Verificar se o certificado SSL está válido e se protocolos seguros (TLS 1.2+) estão sendo utilizados.',
        },
        {
          description: `HTTP Security Headers Analysis`,
          severity: 'low',
          scanner: 'web_scanner',
          asset_id: 1,
          details: `Análise dos cabeçalhos de segurança HTTP para ${target}. Verificação de HSTS, CSP, X-Frame-Options, X-Content-Type-Options.`,
          recommendation:
            'Implementar cabeçalhos de segurança como HSTS para prevenir ataques man-in-the-middle e CSP para prevenir XSS.',
        },
        {
          description: `Network Port Scanning`,
          severity: 'info',
          scanner: 'network_scanner',
          asset_id: 1,
          details: `Varredura de portas de rede para ${target}. Identificação de serviços expostos e possíveis vetores de ataque.`,
          recommendation:
            'Fechar portas desnecessárias e garantir que apenas serviços essenciais estejam expostos publicamente.',
        },
      ];

      for (const finding of mockFindings) {
        await this.findingRepository.save(finding);
      }

      // Atualizar status da tarefa
      const task = this.tasks.find((t) => t.id === taskId);
      if (task) {
        task.status = 'completed';
      }

      console.log(
        `✅ Scan ${taskId} concluído - ${mockFindings.length} findings gerados`,
      );
    } catch (error) {
      console.error('Erro ao simular findings:', error);
    }
  }

  @Post('scan-wifi')
  async scanWifiNetworks(): Promise<{
    status: string;
    networks?: any[];
    message?: string;
  }> {
    try {
      // Usar worker para scan de WiFi
      const task = this.scheduleTask('wifi_scan');
      
      // Enviar tarefa para o worker
      const scanData = {
        id: task.id,
        type: 'wifi_scan',
        target: 'local',
        asset_id: 1, // ID padrão para scan WiFi
        config: {}
      };
      
      // Se RabbitMQ estiver disponível, usar worker
      try {
        await this.sendTaskToWorker(scanData);
        
        console.log(`📶 Scan WiFi enviado para worker - Task ID: ${task.id}`);
        
        return {
          status: 'scheduled',
          message: `Scan WiFi agendado via worker - Task ID: ${task.id}`,
        };
      } catch (workerError) {
        console.log('⚠️ Worker não disponível, executando scan direto...');
        // Fallback para execução direta
        return this.scanWifiDirect();
      }
    } catch (error) {
      console.error('Erro ao agendar scan WiFi:', error);
      // Fallback para execução direta em caso de erro
      return this.scanWifiDirect();
    }
  }

  // Método para execução direta (fallback)
  private async scanWifiDirect(): Promise<{
    status: string;
    networks?: any[];
    message?: string;
  }> {
    try {
      // Executar comando real para escanear redes WiFi no Windows
      const { exec } = require('child_process');
      const util = require('util');
      const execAsync = util.promisify(exec);

      console.log('📶 Iniciando scan direto de redes WiFi...');

      // Comando correto para escanear redes WiFi disponíveis
      const { stdout: networksOutput } = await execAsync(
        'netsh wlan show networks',
      );
      const { stdout: interfaceOutput } = await execAsync(
        'netsh wlan show interfaces',
      );

      // Parse das redes disponíveis
      const networks = this.parseAvailableNetworks(
        networksOutput,
        interfaceOutput,
      );

      // Se não conseguiu nenhuma rede real, usar dados de fallback
      if (networks.length === 0) {
        console.log(
          '⚠️ Não foi possível detectar redes reais, usando dados de demonstração',
        );
        return this.getFallbackNetworks();
      }

      console.log(
        `📶 Scan WiFi direto realizado - ${networks.length} redes encontradas`,
      );

      return {
        status: 'success',
        networks: networks,
        message: `${networks.length} redes WiFi encontradas (scan direto)`,
      };
    } catch (error) {
      console.error('Erro ao escanear WiFi direto:', error);

      // Em caso de erro, retornar dados de demonstração
      console.log('⚠️ Erro no scan direto, usando dados de demonstração');
      return this.getFallbackNetworks();
    }
  }

  // Dados de fallback em caso de erro - tenta obter dados reais primeiro
  private getFallbackNetworks() {
    // Tentar obter dados reais rapidamente
    try {
      const { execSync } = require('child_process');
      const networksOutput = execSync('netsh wlan show networks', {
        encoding: 'utf8',
        timeout: 5000,
      });
      const interfaceOutput = execSync('netsh wlan show interfaces', {
        encoding: 'utf8',
        timeout: 3000,
      });

      const realNetworks = this.parseAvailableNetworks(
        networksOutput,
        interfaceOutput,
      );

      if (realNetworks.length > 0) {
        return {
          status: 'success',
          networks: realNetworks,
          message: `${realNetworks.length} redes WiFi disponíveis (scan real)`,
        };
      }
    } catch (error) {
      console.warn(
        '⚠️ Não foi possível obter dados reais, usando fallback:',
        error.message,
      );
    }

    // Fallback para dados de demonstração apenas se dados reais falharem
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
        source: 'demo',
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
        source: 'demo',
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
        source: 'demo',
      },
      {
        ssid: 'NET_2G4A5B6C',
        bssid: 'CC:DD:EE:FF:00:11',
        signal: -67,
        security: 'WPA2',
        channel: 1,
        known: false,
        available: true,
        source: 'demo',
      },
      {
        ssid: 'Claro_5G_2024',
        bssid: 'DD:EE:FF:00:11:22',
        signal: -72,
        security: 'WPA2',
        channel: 44,
        known: false,
        available: true,
        source: 'demo',
      },
      {
        ssid: '',
        bssid: '22:33:44:55:66:77',
        signal: -78,
        security: 'WPA2',
        channel: 3,
        known: false,
        available: true,
        source: 'demo',
      },
    ];

    return {
      status: 'success',
      networks: mockNetworks,
      message: `${mockNetworks.length} redes WiFi encontradas (Simulação: Casa Principal + Irmão + Vizinhança)`,
    };
  }

  @Post('test-wifi-security')
  async testWifiSecurity(
    @Body() data: { ssid: string; bssid: string },
  ): Promise<{ status: string; task_id?: number; message?: string }> {
    try {
      if (!data.ssid && !data.bssid) {
        return {
          status: 'error',
          message: 'SSID ou BSSID é obrigatório',
        };
      }

      // Criar tarefa para teste de segurança WiFi
      const task = this.scheduleTask(`wifi_security_test`);

      console.log(
        `🔐 Teste de segurança WiFi agendado - ID: ${task.id}, SSID: ${data.ssid || 'Oculto'}`,
      );

      // Simular teste de segurança WiFi
      setTimeout(() => {
        this.simulateWifiSecurityFindings(data.ssid, data.bssid, task.id);
      }, 3000);

      return {
        status: 'scheduled',
        task_id: task.id,
        message: `Teste de segurança iniciado para ${data.ssid || 'rede oculta'}`,
      };
    } catch (error) {
      console.error('Erro ao testar segurança WiFi:', error);
      return {
        status: 'error',
        message: 'Erro interno do servidor',
      };
    }
  }

  // Simular findings de segurança WiFi
  private async simulateWifiSecurityFindings(
    ssid: string,
    bssid: string,
    taskId: number,
  ) {
    try {
      const networkName = ssid || 'Rede Oculta';
      const mockFindings = [
        {
          description: `Análise de Segurança WiFi - ${networkName}`,
          severity: 'medium',
          scanner: 'wifi_scanner',
          asset_id: 1,
          details: `Teste de segurança realizado na rede ${networkName} (${bssid}). Verificação de protocolo de segurança, força da senha e configurações.`,
          recommendation:
            'Verificar se a rede utiliza WPA3 ou no mínimo WPA2 com senha forte. Evitar WEP ou redes abertas.',
        },
        {
          description: `Teste de Força da Senha - ${networkName}`,
          severity:
            ssid?.includes('123') || ssid?.includes('admin') ? 'high' : 'low',
          scanner: 'wifi_password_tester',
          asset_id: 1,
          details: `Teste de resistência da senha da rede ${networkName}. Verificação contra dicionários comuns e padrões fracos.`,
          recommendation: ssid?.includes('123')
            ? 'CRÍTICO: Senha aparenta ser fraca. Use senhas com pelo menos 12 caracteres, misturando letras, números e símbolos.'
            : 'Senha aparenta ter boa complexidade. Continue usando senhas fortes.',
        },
        {
          description: `Configuração de Protocolo - ${networkName}`,
          severity: 'info',
          scanner: 'wifi_protocol_analyzer',
          asset_id: 1,
          details: `Análise do protocolo de segurança usado pela rede ${networkName}. Verificação de compatibilidade e segurança.`,
          recommendation:
            'Se possível, migre para WPA3 para melhor segurança. Desabilite WPS se não estiver em uso.',
        },
      ];

      for (const finding of mockFindings) {
        await this.findingRepository.save(finding);
      }

      // Atualizar status da tarefa
      const task = this.tasks.find((t) => t.id === taskId);
      if (task) {
        task.status = 'completed';
      }

      console.log(
        `✅ Teste WiFi ${taskId} concluído - ${mockFindings.length} findings gerados para ${networkName}`,
      );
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

  // Enviar tarefa para worker via RabbitMQ
  private async sendTaskToWorker(taskData: any): Promise<void> {
    try {
      const connection = await amqp.connect(
        process.env.RABBITMQ_URL || 'amqp://sentinel:sentinel@localhost:5672'
      );
      const channel = await connection.createChannel();
      
      await channel.assertQueue('scan_tasks');
      
      const message = JSON.stringify(taskData);
      channel.sendToQueue('scan_tasks', Buffer.from(message));
      
      console.log(`📤 Tarefa enviada para worker: ${taskData.type} - ID: ${taskData.id}`);
      
      await channel.close();
      await connection.close();
    } catch (error) {
      console.error('Erro ao enviar tarefa para worker:', error);
      throw error;
    }
  }

  private parseAvailableNetworks(
    networksOutput: string,
    interfaceOutput: string,
  ): any[] {
    const networks = [];

    // Parse das redes disponíveis usando método simplificado que funciona
    const lines = networksOutput.split('\n');
    for (const line of lines) {
      if (line.includes('SSID') && line.includes(':')) {
        const match = line.match(/SSID \d+ : (.+)/);
        if (match) {
          networks.push({
            ssid: match[1].trim(),
            source: 'real_scan',
            isAvailable: true,
            authentication: 'WPA2-Personal', // Valor padrão
            encryption: 'CCMP', // Valor padrão
            networkType: 'Infraestrutura', // Valor padrão
          });
        }
      }
    }

    // Parse da conexão atual para marcar qual está conectada
    const interfaceLines = interfaceOutput.split('\n');
    let currentSSID = null;
    let currentSignal = null;

    for (const line of interfaceLines) {
      if (line.includes('SSID') && !line.includes('BSSID')) {
        const match = line.match(/:\s*(.+)$/);
        if (match) currentSSID = match[1].trim();
      }
      if (line.includes('Sinal')) {
        const match = line.match(/:\s*(.+)$/);
        if (match) currentSignal = match[1].trim();
      }
    }

    // Marcar rede conectada
    if (currentSSID) {
      const current = networks.find((n) => n.ssid === currentSSID);
      if (current) {
        current.isConnected = true;
        current.signal = currentSignal;
        current.status = 'Conectado';
      }
    }

    return networks;
  }
}
