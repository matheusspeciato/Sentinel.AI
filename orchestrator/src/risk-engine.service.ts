import { Injectable } from '@nestjs/common';

interface Finding {
  id?: number;
  scanner: string;
  severity: string;
  description: string;
  rule_id?: string;
  cvss_base?: number;
}

interface RiskAssessment {
  risk_score: number;
  risk_level: 'low' | 'medium' | 'high' | 'critical';
  factors: string[];
}

@Injectable()
export class RiskEngine {
  private severityScores = {
    low: 2,
    medium: 5,
    high: 8,
    critical: 10,
  };

  calculateRisk(finding: Finding, context?: any): RiskAssessment {
    let risk_score = this.severityScores[finding.severity] || 1;
    const factors = [];

    // Fator base da severidade
    factors.push(`Severidade: ${finding.severity}`);

    // Ajustes contextuais
    if (context?.asset_exposure === 'internet') {
      risk_score += 2;
      factors.push('Ativo exposto à internet');
    }

    if (context?.asset_criticality === 'high') {
      risk_score += 3;
      factors.push('Ativo crítico');
    }

    // Headers HTTP têm risco menor que vulnerabilidades de código
    if (finding.scanner === 'web_headers') {
      risk_score = Math.max(1, risk_score - 1);
      factors.push('Scanner de headers (risco reduzido)');
    }

    // Normalizar para 0-10
    risk_score = Math.min(10, Math.max(0, risk_score));

    // Determinar nível de risco
    let risk_level: 'low' | 'medium' | 'high' | 'critical';
    if (risk_score >= 9) risk_level = 'critical';
    else if (risk_score >= 7) risk_level = 'high';
    else if (risk_score >= 4) risk_level = 'medium';
    else risk_level = 'low';

    return {
      risk_score,
      risk_level,
      factors,
    };
  }

  normalizeSARIF(finding: Finding, risk: RiskAssessment): any {
    return {
      version: '2.1.0',
      runs: [
        {
          tool: {
            driver: {
              name: finding.scanner,
              version: '1.0.0',
            },
          },
          results: [
            {
              ruleId: finding.rule_id || 'unknown',
              message: {
                text: finding.description,
              },
              level: this.mapSeverityToSARIF(finding.severity),
              properties: {
                risk_score: risk.risk_score,
                risk_level: risk.risk_level,
                risk_factors: risk.factors,
              },
            },
          ],
        },
      ],
    };
  }

  private mapSeverityToSARIF(severity: string): string {
    const mapping = {
      low: 'note',
      medium: 'warning',
      high: 'error',
      critical: 'error',
    };
    return mapping[severity] || 'note';
  }
}
