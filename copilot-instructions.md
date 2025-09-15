# Sentinel.AI (ou AegisSec) - Copilot Instructions

## Visão Geral
Sentinel.AI é uma plataforma modular para testes de segurança automatizados em web, rede, sistemas, código e cloud, consolidando achados, priorizando riscos via IA, e gerando relatórios mapeados a frameworks como OWASP ASVS, Top 10, CIS Benchmarks e NIST.

## Arquitetura de Módulos

- **Orchestrator (core):** Agenda, paraleliza e controla tarefas; aplica rate limiting e escopo.
- **Asset Inventory:** Gerencia URLs, domínios, ranges, hosts, repositórios, clouds (com tags e janela de teste).
- **Scanners plugináveis:**
  - Web: ZAP (baseline), header/cookie/SSL checks, varredura passiva/ativa segura.
  - Rede: Nmap perfis “safe” (syn/light), detecção de serviços/versões; banners.
  - Sistemas: Checagens CIS (Linux/Windows) por agente leve (read-only onde possível).
  - Código (SAST): Semgrep; Dependencies: OWASP Dependency-Check/Snyk (quando disponível).
  - Cloud posture (CSPM lite): Regras básicas (S3 público, SG abertos, chaves sem rotação).
  - Logs/Tráfego (anomaly): Ingest de logs/pcaps e detecção de anomalia (ML clássico).
- **Risk Engine:** Normaliza achados (SARIF), correlaciona, calcula risco (CVSS base + contexto do ativo + exposição).
- **IA Advisor:** Explica achados, mostra impacto real, sugere fixes específicos, gera tickets (Jira/GitHub) com checklist e diffs sugeridos.
- **Compliance Mapper:** Mapeia findings a OWASP ASVS, ISO 27001, CIS, NIST.
- **Relatórios & Evidence Vault:** PDF/HTML, SARIF, export CSV/JSON; guarda proofs (headers, respostas, versões).
- **Guardrails legais:** Escopo, consentimento, no-DoS, no-exploit por padrão; safe throttle e “kill switch”.

## Stack Sugerida
- **/orchestrator:** NestJS (API/Control plane)
- **/workers:** Python (scanners) + Go (opcional)
- **/webapp:** React + Tailwind + PrimeReact
- **/db:** Migrations Postgres
- **Infra:** Docker, RabbitMQ, Ollama

## Recomendações para Copilot
- Seguir arquitetura modular e separação de responsabilidades.
- Priorizar segurança, escopo e consentimento em todos os módulos.
- Utilizar padrões abertos (SARIF, CVSS, OWASP, CIS, NIST).
- Facilitar extensibilidade via plugins para scanners e integrações.
- Gerar relatórios claros, exportáveis e com evidências.
- Implementar guardrails para evitar DoS/exploit e garantir compliance.

## Próximos Passos
1. Criar estrutura inicial dos diretórios e módulos conforme arquitetura.
2. Implementar Orchestrator (NestJS) e Asset Inventory.
3. Integrar scanners plugináveis (Python/Go).
4. Desenvolver Risk Engine e IA Advisor.
5. Criar Compliance Mapper e Evidence Vault.
6. Construir webapp (React) para visualização e controle.
7. Configurar banco de dados (Postgres) e mensageria (RabbitMQ).
8. Garantir documentação e testes automatizados.
