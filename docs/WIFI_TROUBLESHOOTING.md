# WiFi Scanning - Troubleshooting Guide

## 🔧 Problema Comum: Serviço WiFi Não Disponível

### Sintomas
- Comando `netsh wlan show profile` retorna: "O Serviço de Configuração Automática sem Fio (wlansvc) não está em execução"
- Não aparecem redes WiFi reais no scan
- Sistema usa automaticamente dados de demonstração

### Causas
1. **Computador Desktop sem WiFi**: Muitos PCs desktop não têm adaptador WiFi
2. **Serviço wlansvc desabilitado**: O serviço Windows pode estar parado
3. **Adaptador WiFi desabilitado**: Hardware pode estar desligado
4. **Privilégios insuficientes**: Alguns comandos precisam de admin

### Soluções

#### 1. Verificar se há adaptador WiFi
```powershell
# Listar adaptadores de rede
Get-NetAdapter | Where-Object {$_.Name -like "*Wi-Fi*" -or $_.Name -like "*Wireless*"}
```

#### 2. Iniciar serviço WiFi (como Administrador)
```powershell
# Iniciar serviço de configuração sem fio
net start wlansvc

# Ou via Services
services.msc
# Procurar "WLAN AutoConfig" e iniciar
```

#### 3. Habilitar adaptador WiFi
```powershell
# Via Device Manager
devmgmt.msc
# Network adapters > WiFi > Enable
```

#### 4. Executar como Administrador
- Abrir PowerShell/CMD como Administrador
- Executar comandos netsh com privilégios elevados

### Modo de Demonstração

Quando o sistema real não está disponível, o Sentinel.AI automaticamente usa dados de demonstração que incluem:

#### 🏠 Redes Simuladas
- **Casa_Principal_5G** (WPA3) - Sinal forte (-45dBm) ✅ Senha: MinhaSenh@123
- **Casa_Principal_2.4G** (WPA3) - Sinal forte (-38dBm) ✅ Senha: MinhaSenh@123  
- **Rede_Irmao_WiFi** (WPA2) - Sinal médio (-55dBm) ✅ Senha: IrmaoWiFi2024
- **NET_2G4A5B6C** (WPA2) - Sinal fraco (-67dBm) ❌ Não conhecida
- **Claro_5G_2024** (WPA2) - Sinal fraco (-72dBm) ❌ Não conhecida
- **[Rede Oculta]** (WPA2) - Sinal muito fraco (-78dBm) ❌ Não conhecida

### Funcionalidades no Modo Demo

✅ **Funciona Normalmente:**
- Visualização de redes com sinais
- Indicadores de segurança (WPA2/WPA3/WEP/Open)
- Exibição de senhas para redes "conhecidas"
- Barras de força do sinal
- Análise de segurança
- Interface completa

❌ **Limitações:**
- Dados não são reais do sistema
- Senhas são simuladas
- Não detecta redes reais próximas

### Testando Funcionalidade Real

Para testar com dados reais:

1. **Certificar que tem WiFi**:
   ```powershell
   netsh wlan show drivers
   ```

2. **Verificar perfis salvos**:
   ```powershell
   netsh wlan show profile
   ```

3. **Escanear redes disponíveis**:
   ```powershell
   netsh wlan show wlan
   ```

4. **Ver senha de rede específica**:
   ```powershell
   netsh wlan show profile name="NOME_DA_REDE" key=clear
   ```

### Modo Híbrido

O sistema detecta automaticamente:
- Se conseguiu dados reais → Exibe "scan real"
- Se falhou → Exibe "dados de demonstração"
- Mensagem clara sobre o tipo de dados na interface

## 🔒 Considerações de Segurança

- Senhas são extraídas apenas de perfis já salvos no Windows
- Usuário já tem acesso a essas senhas via sistema
- Informações sensíveis são destacadas com avisos visuais
- Recomendações de segurança são fornecidas

## 📞 Suporte

Se após seguir este guia ainda não conseguir scan real:
1. Verificar hardware WiFi disponível
2. Confirmar serviços Windows rodando
3. Executar como administrador
4. Usar modo demonstração para avaliar funcionalidades