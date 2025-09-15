# Scripts

Automação, utilitários e ferramentas auxiliares para o projeto Sentinel.AI.

## 📋 Scripts Disponíveis

### 🚀 setup.ps1
**Setup inicial do ambiente de desenvolvimento**
```powershell
# Setup completo com dependências
.\setup.ps1 -Mode full

# Setup mínimo (apenas Docker)
.\setup.ps1 -Mode minimal

# Setup para desenvolvimento
.\setup.ps1 -Mode dev
```

**Funcionalidades:**
- Verifica e instala pré-requisitos (Docker, Node.js, Python)
- Configura variáveis de ambiente para dev/staging/prod
- Instala dependências dos módulos
- Inicializa banco de dados
- Valida configuração completa

### 📦 deploy.ps1
**Deploy automatizado com rollback**
```powershell
# Deploy para produção
.\deploy.ps1 -Environment prod -Action deploy

# Rollback para versão anterior
.\deploy.ps1 -Environment prod -Action rollback

# Verificar status do deployment
.\deploy.ps1 -Environment prod -Action status
```

**Funcionalidades:**
- Backup automático antes do deploy
- Health checks de todos os serviços
- Rollback automático em caso de falha
- Logs detalhados de deployment
- Configuração por ambiente

### 📊 monitor.ps1
**Monitoramento em tempo real**
```powershell
# Dashboard interativo
.\monitor.ps1 -Mode dashboard

# Sistema de alertas
.\monitor.ps1 -Mode alerts

# Monitoramento de logs
.\monitor.ps1 -Mode logs

# Métricas de performance
.\monitor.ps1 -Mode metrics
```

**Funcionalidades:**
- Dashboard em tempo real com status dos serviços
- Alertas automáticos por CPU/Memory/Health
- Monitoramento de filas RabbitMQ
- Métricas de disco, rede e database
- Logs centralizados

### 🧪 test-integration.ps1
**Testes de integração end-to-end**
```powershell
# Teste completo da plataforma
.\test-integration.ps1
```

**Funcionalidades:**
- Verifica pré-requisitos
- Sobe ambiente Docker
- Testa conectividade entre serviços
- Executa cenários de teste
- Valida fluxo completo de scan

## 🔧 Configuração

### Variáveis de Ambiente
Os scripts utilizam arquivos de configuração em `config/environments/`:
- `dev.env` - Desenvolvimento
- `staging.env` - Homologação
- `prod.env` - Produção

### Logs
Todos os scripts geram logs em `logs/`:
- `deploy-YYYYMMDD-HHMMSS.log`
- `setup.log`
- `monitor.log`

### Backups
Backups automáticos em `backups/`:
- Database dumps
- Configurações
- Tags de imagens Docker

## 🚨 Troubleshooting

### Docker não encontrado
```powershell
# Instalar Docker Desktop
winget install Docker.DockerDesktop
```

### Serviços não respondem
```powershell
# Verificar logs
docker-compose logs

# Restart específico
docker-compose restart <service>

# Health check manual
.\monitor.ps1 -Mode dashboard
```

### Falha no deploy
```powershell
# Rollback automático
.\deploy.ps1 -Environment <env> -Action rollback

# Verificar backup mais recente
ls backups\ | Sort-Object LastWriteTime -Descending
```

## 📈 Uso Recomendado

### Desenvolvimento
1. `.\setup.ps1 -Mode dev`
2. `.\test-integration.ps1`
3. `.\monitor.ps1 -Mode dashboard`

### Produção
1. `.\deploy.ps1 -Environment prod -Action deploy`
2. `.\monitor.ps1 -Mode alerts` (background)
3. Logs em `logs/deploy-*.log`

### Manutenção
- **Diário**: `.\monitor.ps1 -Mode metrics`
- **Semanal**: Verificar `backups/`
- **Mensal**: Limpeza de logs antigos