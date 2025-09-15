# 🛡️ Sentinel.AI

**Plataforma de Testes de Segurança Automatizados**

Sentinel.AI é uma solução completa para execução de testes de segurança automatizados em aplicações web, redes, código e infraestrutura cloud. A plataforma consolida achados, prioriza riscos via IA e gera relatórios mapeados para frameworks como OWASP ASVS, Top 10, CIS Benchmarks e NIST.

## 🏗️ Arquitetura

```
┌─────────────┐    ┌──────────────┐    ┌─────────────┐
│   Webapp    │───▶│ Orchestrator │───▶│   Workers   │
│   (React)   │    │   (NestJS)   │    │  (Python)   │
└─────────────┘    └──────────────┘    └─────────────┘
                           │                    │
                           ▼                    ▼
                   ┌──────────────┐    ┌─────────────┐
                   │ PostgreSQL   │    │  RabbitMQ   │
                   │  Database    │    │ Message Bus │
                   └──────────────┘    └─────────────┘
```

## 🚀 Quick Start

### Pré-requisitos
- Docker & Docker Compose
- Git

### Instalação
```bash
# Clonar repositório
git clone <repo-url>
cd Sentinel.AI

# Subir ambiente completo
docker-compose up -d

# Aguardar serviços ficarem prontos (30s)

# Testar integração
./scripts/test-integration.ps1
```

### Acesso
- **Web Interface**: http://localhost:8080
- **API REST**: http://localhost:3000
- **RabbitMQ Management**: http://localhost:15672 (sentinel/sentinel)
- **PostgreSQL**: localhost:5432 (sentinel/sentinel)

## 🔍 Funcionalidades

### Scanners Integrados
- **🌐 Web Security**: Headers HTTP, SSL/TLS, Cookies, OWASP checks
- **🌍 Network Discovery**: Nmap port scanning, service detection, banners
- **💻 Code Analysis**: Semgrep SAST, dependency vulnerabilities
- **☁️ Cloud Posture**: AWS security configuration (S3, SG, IAM, CloudTrail)

### Risk Engine
- **Cálculo automatizado** de risco baseado em CVSS + contexto
- **Normalização SARIF** para interoperabilidade
- **Priorização inteligente** de achados

### IA Advisor
- **Análise contextual** de vulnerabilidades
- **Sugestões de remediação** específicas
- **Geração de relatórios** automática

## 📋 API Endpoints

### Assets
```bash
GET /assets         # Listar ativos
POST /assets        # Criar ativo
```

### Scans
```bash
POST /scan          # Agendar scan
GET /tasks          # Listar tarefas
```

### Findings
```bash
GET /findings       # Listar achados
POST /findings      # Criar achado
```

### Status
```bash
GET /health         # Status da API
```

## 🔧 Exemplo de Uso

### 1. Criar Ativo
```bash
curl -X POST http://localhost:3000/assets \
  -H "Content-Type: application/json" \
  -d '{
    "name": "my-webapp",
    "type": "web",
    "tags": ["production", "critical"]
  }'
```

### 2. Agendar Scan Web
```bash
curl -X POST http://localhost:3000/scan \
  -H "Content-Type: application/json" \
  -d '{
    "asset_id": 1,
    "type": "web_scan",
    "target": "https://example.com"
  }'
```

### 3. Verificar Achados
```bash
curl http://localhost:3000/findings
```

## 🛠️ Desenvolvimento

### Estrutura do Projeto
```
├── orchestrator/      # API NestJS
├── workers/          # Scanners Python
├── webapp/           # Frontend React
├── db/              # Migrações PostgreSQL
├── docs/            # Documentação
├── scripts/         # Utilitários
└── docker-compose.yml
```

### Adicionar Novo Scanner
1. Criar classe em `workers/scanners/`
2. Implementar interface padrão
3. Registrar no worker manager
4. Adicionar testes

## 🔒 Guardrails de Segurança

- **Rate limiting** automático
- **Escopo controlado** de testes
- **Perfis seguros** por padrão
- **No-exploit policy**
- **Consent management**

## 📊 Compliance

Mapeamento automático para:
- **OWASP ASVS** - Application Security Verification Standard
- **OWASP Top 10** - Web Application Security Risks  
- **CIS Benchmarks** - Center for Internet Security
- **NIST Cybersecurity Framework**
- **ISO 27001** - Information Security Management

## 🤝 Contribuição

1. Fork o projeto
2. Crie uma branch (`git checkout -b feature/AmazingFeature`)
3. Commit suas mudanças (`git commit -m 'Add AmazingFeature'`)
4. Push para a branch (`git push origin feature/AmazingFeature`)
5. Abra um Pull Request

## 📝 Licença

Distribuído sob a licença MIT. Veja `LICENSE` para mais informações.

## 🆘 Suporte

- **Documentação**: [./docs/](./docs/)
- **Issues**: GitHub Issues
- **Email**: security@sentinel.ai

---

**Sentinel.AI - Protegendo seu código, suas redes, suas aplicações.** 🛡️