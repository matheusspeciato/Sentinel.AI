# Compliance Module

Mapeamento de findings para frameworks de compliance.

## Frameworks Suportados

- **OWASP ASVS** - Application Security Verification Standard
- **OWASP Top 10** - Web Application Security Risks
- **CIS Benchmarks** - Center for Internet Security
- **NIST Cybersecurity Framework**
- **ISO 27001** - Information Security Management

## Estrutura

```json
{
  "finding_id": "CVE-2023-1234",
  "mappings": {
    "owasp_asvs": ["V1.1.1", "V2.3.2"],
    "owasp_top10": ["A01:2021"],
    "cis": ["CIS-3.4.1"],
    "nist": ["PR.AC-1"]
  }
}
```