import { Injectable } from '@nestjs/common';

interface Finding {
  scanner: string;
  severity: string;
  description: string;
  rule_id?: string;
}

interface AIAdvice {
  explanation: string;
  impact: string;
  remediation: string[];
  priority: number;
}

@Injectable()
export class AIAdvisor {
  async analyzeFindings(findings: Finding[]): Promise<AIAdvice[]> {
    const advice = [];

    for (const finding of findings) {
      advice.push(await this.analyzeFinding(finding));
    }

    return advice;
  }

  private async analyzeFinding(finding: Finding): Promise<AIAdvice> {
    // Por enquanto, usar regras simples ao invés de Ollama para testes
    // TODO: Integrar com Ollama quando disponível

    if (finding.rule_id === 'missing-x-frame-options') {
      return {
        explanation:
          'O cabeçalho X-Frame-Options está ausente, permitindo que a página seja carregada em frames/iframes de outros domínios.',
        impact:
          'Risco de ataques de clickjacking onde atacantes podem sobrepor elementos invisíveis para enganar usuários.',
        remediation: [
          'Adicionar o cabeçalho X-Frame-Options: DENY ou SAMEORIGIN',
          'Implementar Content Security Policy com frame-ancestors',
          'Revisar necessidade real de embedding da página',
        ],
        priority: 6,
      };
    }

    if (finding.rule_id === 'missing-x-content-type-options') {
      return {
        explanation:
          'O cabeçalho X-Content-Type-Options: nosniff está ausente, permitindo que navegadores "adivinhem" o tipo de conteúdo.',
        impact:
          'Navegadores podem interpretar arquivos de forma incorreta, potencialmente executando código malicioso.',
        remediation: [
          'Adicionar o cabeçalho X-Content-Type-Options: nosniff',
          'Definir Content-Type correto para todos os recursos',
          'Validar upload de arquivos adequadamente',
        ],
        priority: 4,
      };
    }

    // Análise genérica para outros achados
    return {
      explanation: `Achado de segurança identificado pelo scanner ${finding.scanner}: ${finding.description}`,
      impact: `Severidade ${finding.severity} requer atenção para manter postura de segurança adequada.`,
      remediation: [
        'Revisar documentação específica do achado',
        'Implementar correção conforme melhores práticas',
        'Testar correção em ambiente não-produtivo',
      ],
      priority: this.calculatePriority(finding.severity),
    };
  }

  private calculatePriority(severity: string): number {
    const priorities = {
      critical: 10,
      high: 8,
      medium: 5,
      low: 2,
    };
    return priorities[severity] || 1;
  }

  async generateReport(
    findings: Finding[],
    advice: AIAdvice[],
  ): Promise<string> {
    let report = '# Relatório de Análise de Segurança\n\n';

    report += `## Resumo\n`;
    report += `Total de achados: ${findings.length}\n\n`;

    const severityCounts = findings.reduce((acc, f) => {
      acc[f.severity] = (acc[f.severity] || 0) + 1;
      return acc;
    }, {});

    for (const [severity, count] of Object.entries(severityCounts)) {
      report += `- ${severity}: ${count}\n`;
    }

    report += '\n## Achados Detalhados\n\n';

    for (let i = 0; i < findings.length; i++) {
      const finding = findings[i];
      const findingAdvice = advice[i];

      report += `### ${finding.description}\n`;
      report += `**Severidade:** ${finding.severity}\n`;
      report += `**Scanner:** ${finding.scanner}\n\n`;
      report += `**Explicação:** ${findingAdvice.explanation}\n\n`;
      report += `**Impacto:** ${findingAdvice.impact}\n\n`;
      report += `**Remediação:**\n`;
      for (const step of findingAdvice.remediation) {
        report += `- ${step}\n`;
      }
      report += '\n---\n\n';
    }

    return report;
  }
}
