# TrellixConnDoctor

*[Read in English](README.md)*

**Diagnóstico nativo e sem dependências de comunicação do agente Trellix/McAfee ePO SaaS.**

Roda local na máquina afetada — sem instalar nada, um único comando, Windows ou Linux — e responde a pergunta que mais importa quando um endpoint "sumiu" do console: **é falha de sistema operacional, ou é bloqueio de rede real?** E, indo além de qualquer ferramenta disponível hoje: **o agente está realmente trocando pacote com o destino certo, agora, ou só parece estar?**

---

## A história por trás

Isso nasceu de um incidente real: 108 servidores de um cliente (ambiente governamental) pararam de reportar telemetria EDR de uma hora pra outra, sem nenhum erro óbvio. A primeira pergunta de qualquer SOC nessa hora é "é rede ou é o agente?" — e a resposta oficial da Trellix pra essa pergunta é só uma lista de portas e URLs num artigo de KB (000010077) e num doc de allow-list (EDRF). Não existe ferramenta nenhuma, de nenhum vendor de EDR, que realmente testa essa lista a partir do endpoint e confirma comunicação de verdade.

Então construímos uma. E no meio do processo, analisando uma captura de pacote real (`tshark`, filtrando por SNI de TLS) de um agente saudável, descobrimos que **duas das portas/hosts documentados oficialmente não eram usados pelo agente real** — o canal de verdade (`<tenant>-hx-agent-1.hex01.apps.xdr.trellix.com`, roteado via SNI `agentMSG.` e `sfServer.`) e um endpoint de reputação de arquivo sob demanda (`amcore-ens.rest.gti.trellix.com`) não estão em nenhum documento oficial da Trellix. Isso explicava por que testes de conectividade "por documentação" vinham dando falso-positivo de saúde mesmo quando o canal real estava mudo.

O projeto foi construído e testado em campo por uma dupla de engenheiros testando em paralelo Windows e Linux — cada bug achado (nomes de serviço diferentes do documentado, DXL sem processo próprio, falso-negativo de privilégio no Linux) veio de teste real em máquina real, não de suposição. Internamente, durante o desenvolvimento, o projeto foi carinhosamente apelidado de **TrellPCMix** em homenagem a essa dupla — mantemos isso registrado aqui como parte da história, mesmo com o nome público sendo mais descritivo.

Publicamos isso em código aberto porque achamos que qualquer cliente Trellix do mundo — e a própria engenharia/suporte da Trellix, pra triagem mais rápida de chamados de conectividade — se beneficia de uma ferramenta que prova comunicação real em vez de inferir a partir de sintomas.

## O que faz

1. **Componentes locais** (Agente/ePO, EDR/HX, DXL Client): presença via serviço, processo OU arquivo instalado (vários desses componentes rodam sem serviço/processo próprio — DXL é um plugin carregado dentro do processo principal do agente, por exemplo).
2. **Endpoints de nuvem**: DNS, TCP e validação REAL de cadeia de certificado TLS (não aceita qualquer certificado — isso mascararia um MITM/proxy de inspeção real) para todos os endpoints documentados oficialmente (KB 000010077 + EDRF) **mais** os dois endpoints não-documentados descobertos via análise de pacote.
3. **Validação de comunicação REAL** (ligada por padrão): acha o processo real de cada componente, correlaciona com as conexões de rede ativas dele ao longo de uma janela de tempo, e só declara falha confirmada se a janela for maior que o intervalo de check-in típico daquele módulo — evitando falso alarme por teste curto demais. Força check-in imediato do Agente/ePO via `cmdagent` pra não depender do ciclo natural (até 60min por padrão de fábrica).
4. **Detecção automática de tenant**: sem lista pré-cadastrada de clientes — lê o código de tenant Trellix SaaS (padrão `hex` + 6 caracteres) direto dos arquivos do agente já instalado. Funciona em qualquer tenant do mundo, inclusive em máquina de teste fora de domínio.
5. **Captura de pacote (pcap)** automática em qualquer endpoint que falhar, pra evidência auditável no Wireshark.

## Requisitos

- **Windows**: PowerShell, executado **como Administrador** (necessário para captura de pacote via `pktmon`).
- **Linux**: bash, `root` ou `sudo` sem senha configurado (necessário para `tcpdump` e para correlação real de PID↔socket via `ss -tnp`, que no Linux não enxerga processos de outro usuário sem privilégio elevado).

Rodar sem privilégio elevado é bloqueado de propósito — preferimos parar com instrução clara a dar um resultado parcial que pareça completo.

## Uso

### Windows
```powershell
.\TrellixConnDoctor.ps1                                          # comando principal - auto-detecta tudo, ~60s
.\TrellixConnDoctor.ps1 -TenantCode hexabc123                     # força tenant específico
.\TrellixConnDoctor.ps1 -Region eu001 -SocRegion eu-central-1     # força região (Frankfurt neste exemplo)
.\TrellixConnDoctor.ps1 -CaptureSeconds 300                       # monitora comunicação real por mais tempo
.\TrellixConnDoctor.ps1 -SkipValidateComm                         # pula a validação de comunicação, mais rápido
```

### Linux
```bash
sudo ./trellixconndoctor.sh                                   # comando principal - auto-detecta tudo, ~60s
sudo TENANT_CODE=hexabc123 ./trellixconndoctor.sh              # força tenant específico
sudo ./trellixconndoctor.sh <hx_host> 443 eu001 eu-central-1   # força host/porta/região manualmente
sudo CAPTURE_SECONDS=300 ./trellixconndoctor.sh                # monitora comunicação real por mais tempo
sudo SKIP_VALIDATE=true ./trellixconndoctor.sh                 # pula a validação de comunicação, mais rápido
```

Saída: console colorido + JSON estruturado (`C:\ProgramData\trellix_diag\` no Windows, `/var/log/trellix_diag/` ou `/tmp/trellix_diag/` no Linux).

## Para engenheiros de suporte/triagem

Se você atende chamados de conectividade Trellix/McAfee (seja no lado do cliente ou dentro da própria Trellix), pedir pro usuário rodar este script e colar o JSON de saída dá, numa única execução: estado de todos os 3 componentes locais, estado de todos os endpoints de nuvem com validação real de TLS, e prova (ou refutação) de comunicação real — sem ida-e-volta de pedir pra rodar `telnet`/`Test-NetConnection` endpoint por endpoint.

## Limitações conhecidas

- A correlação de comunicação real depende do processo do agente estar com nome/PID reconhecível pelo SO no momento da execução.
- O endpoint de mensageria HX (`hx_agent_msg`) foi confirmado por engenharia reversa de tráfego real, não por documentação oficial — pode variar entre versões futuras do agente Trellix. Reporte via issue se parar de bater.
- Requer execução privilegiada (ver Requisitos) — por design, não por limitação de implementação.

## Licença

MIT — ver [LICENSE](LICENSE).

## Aviso

Projeto independente, não afiliado nem endossado pela Trellix/Musarubra. Construído a partir de documentação pública oficial (KB 000010077, EDRF) e engenharia reversa de tráfego de rede real para fins de diagnóstico.
