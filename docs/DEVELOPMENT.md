# Guia de Desenvolvimento - Sentinel.AI

## Arquitetura Implementada

O projeto agora possui uma arquitetura funcional com os seguintes componentes:

### 🏗️ Orchestrator (NestJS)
- API REST com endpoints para assets, findings, tasks
- Integração com PostgreSQL via TypeORM
- Comunicação com workers via RabbitMQ
- Risk Engine para cálculo de risco
- AI Advisor para análise de achados

### 🔧 Workers (Python)
- Scanner de headers HTTP funcional
- Integração com RabbitMQ para receber tarefas
- Processamento assíncrono de scans
- Geração de achados em formato estruturado

### 🌐 Webapp (React)
- Dashboard com métricas em tempo real
- Interface para agendar scans
- Visualização de achados e ativos
- Design responsivo com Tailwind CSS

### 📊 Banco de Dados (PostgreSQL)
- Entidades: Asset, Finding
- Relacionamentos bem definidos
- Suporte a JSONB para dados SARIF

### 📨 Mensageria (RabbitMQ)
- Fila `scan_tasks` para comunicação
- Processamento assíncrono confiável
- Interface de management disponível

## 🚀 Como Usar

### 1. Iniciar Ambiente
```powershell
docker-compose up -d
```

### 2. Testar Integração
```powershell
.\scripts\test-integration.ps1
```

### 3. Acessar Interfaces
- **API**: http://localhost:3000
- **Webapp**: http://localhost:8080
- **RabbitMQ**: http://localhost:15672 (sentinel/sentinel)

## 📋 Endpoints da API

### Assets
- `GET /assets` - Listar ativos
- `POST /assets` - Criar ativo

### Findings  
- `GET /findings` - Listar achados
- `POST /findings` - Criar achado

### Scans
- `POST /scan` - Agendar scan

### Status
- `GET /health` - Status da API
- `GET /tasks` - Listar tarefas

## 🧪 Funcionalidades Testadas

✅ **Infraestrutura**: Docker, PostgreSQL, RabbitMQ
✅ **API**: Endpoints funcionais, banco integrado
✅ **Workers**: Scanner HTTP, processamento de tarefas
✅ **Frontend**: Dashboard, integração com API
✅ **Risk Engine**: Cálculo de risco, normalização SARIF
✅ **AI Advisor**: Análise de achados, relatórios

## 🔧 Desenvolvimento

### Adicionar Novo Scanner
1. Implementar classe no `workers/`
2. Registrar tipo de scan no worker principal
3. Adicionar endpoint no orchestrator se necessário

### Expandir Risk Engine
1. Editar `orchestrator/src/risk-engine.service.ts`
2. Adicionar novas regras de cálculo
3. Incluir fatores contextuais

### Melhorar AI Advisor
1. Integrar com Ollama para análise mais sofisticada
2. Adicionar templates de relatórios
3. Implementar geração de tickets

## 🎯 Próximos Passos

- [ ] Integrar Ollama para IA real
- [ ] Adicionar mais scanners (Nmap, Semgrep)
- [ ] Implementar autenticação
- [ ] Criar testes automatizados
- [ ] Adicionar métricas e monitoring
- [ ] Implementar compliance mapping

O projeto está **funcional e pronto para uso básico**! 🎉