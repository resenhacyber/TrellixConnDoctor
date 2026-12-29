# TrellixConnDoctor

*[Read in English](README.md)*

Diagnóstico nativo do agente Trellix/McAfee ePO SaaS. Roda direto na máquina afetada, sem instalar nada, um comando só, Windows ou Linux. Responde a pergunta chata de todo SOC quando um endpoint some do console: é problema de sistema, ou é rede bloqueando mesmo? E tenta ir além disso: o agente está trocando pacote de verdade com o destino certo agora, ou só parece que está?

---

## Por que isso existe

A gente passou por um caso de campo em que vários servidores pararam de reportar telemetria EDR do nada, sem erro visível em lugar nenhum. A pergunta óbvia é "é rede ou é o agente" - e a resposta que a Trellix dá pra isso é uma lista de porta e URL dentro de um artigo de KB (000010077) e um doc de allow-list (EDRF). Nenhuma ferramenta de nenhum vendor de EDR realmente testa essa lista a partir do endpoint pra confirmar comunicação de verdade, então ficamos sem saber se era bloqueio de rede ou coisa do próprio agente.

Resolvemos construir isso. Analisando uma captura de pacote real de um agente saudável (tshark, filtrando por SNI de TLS), apareceu algo estranho: duas portas/hosts da lista oficial não eram o que o agente de verdade usava. O canal real (`<tenant>-hx-agent-1.hex01.apps.xdr.trellix.com`, roteado via SNI `agentMSG.` e `sfServer.`) e um endpoint de reputação de arquivo sob demanda (`amcore-ens.rest.gti.trellix.com`) não aparecem em nenhum documento oficial. Isso explicava porque teste de conectividade "pela cartilha" dava tudo verde mesmo com o canal real mudo.

Com apoio de Chrystian Lopes ("Crico") e Rodrigo Leite ("Milk"), que testaram em campo em paralelo, Windows e Linux, quase todo bug achado veio de teste real em máquina real - nome de serviço diferente do documentado, DXL sem processo próprio, um falso-negativo de privilégio no Linux que só apareceu comparando execução com e sem sudo. Durante o desenvolvimento o projeto ganhou o apelido de TrellPCMix, em homenagem aos dois - fica registrado aqui.

Abrimos o código porque achamos que qualquer cliente Trellix se beneficia de uma ferramenta que prova comunicação real em vez de adivinhar pelo sintoma - e a própria Trellix também, pra agilizar triagem de chamado de conectividade.

## O que faz

1. **Componentes locais** (Agente/ePO, EDR/HX, DXL Client): checa presença via serviço, processo ou arquivo instalado. Vários desses componentes não têm serviço/processo próprio - DXL, por exemplo, é um plugin carregado dentro do processo principal do agente.
2. **Endpoints de nuvem**: DNS (consulta A e AAAA explicitamente - alguns resolvedores escondem silenciosamente um IPv4 que funciona quando tem um IPv6 "configurado" sem rota), TCP com classificação explícita de RST/timeout/sem rota, conexão preferindo IPv4 com timeout real (sem travar num caminho IPv6 morto), e validação real de cadeia de certificado TLS com rastreamento de até onde o handshake chegou (nenhuma resposta, recebeu certificado, cadeia validou) pra todos os endpoints documentados (KB 000010077 + EDRF) mais os dois endpoints não-documentados achados via análise de pacote.
3. **Detecção de MITM/inspeção SSL**: sinaliza quando o emissor do certificado bate com um produto de inspeção conhecido, ou não bate com nenhuma CA pública reconhecida - uma cadeia pode validar (porque uma CA corporativa está confiável localmente) mesmo sem ser o servidor Trellix de verdade.
4. **Atribuição explícita por falha**: sintetiza DNS/categoria de falha TCP/profundidade do handshake num veredito direto - rede do cliente, lado da Trellix, ou indeterminado - mais traceroute e captura de pacote automáticos em qualquer endpoint que falhar.
5. **Validação de comunicação real** (ligada por padrão): tira uma linha de base *antes* de forçar o check-in, depois amostra as conexões reais de cada componente num cronograma adaptativo (denso logo após o disparo, normal depois) pra não perder uma conexão de vida curta entre amostras. Só declara falha confirmada se a janela passar do intervalo típico com folga real - pra não dar alarme falso por teste curto demais. Também roda uma varredura sem viés de qualquer processo contra qualquer IP conhecido da Trellix, re-resolvendo DNS periodicamente durante a janela - esses endpoints ficam atrás de balanceador com múltiplos IPs em round-robin, e a resolução DNS do próprio agente pode cair num IP diferente do nosso.
6. **Força check-in imediato do Agente/ePO** via `cmdagent`, sem depender do ciclo natural (até 60min por padrão) - e monitora a saída real do comando (não só o exit code) pra pegar um switch errado silenciosamente em vez de assumir sucesso.
7. **Identidade/saúde do agente**: versões dos produtos instalados, presença do GUID (um GUID ausente pode deixar o agente invisível pro lado da nuvem mesmo com rede perfeita - isso já aconteceu num incidente real), validade dos certificados locais, atividade mais recente do log local.
8. **Detecção de tenant e região automática**: sem lista de cliente cadastrado - lê o código de tenant Trellix SaaS e a região do Agent Handler (`usw001`, `eu001`, etc) direto dos arquivos do agente já instalado. Achado em teste de campo real: a região real de um tenant era diferente do nosso default fixo - são pools de IP genuinamente diferentes, não round-robin da mesma região, então usar a região errada testa infraestrutura irrelevante pro tenant. Funciona em qualquer tenant, inclusive máquina de teste fora de domínio.
9. **Resumo em linguagem simples** no fim do relatório - OK/falha/inconclusivo por módulo com a causa provável, pra quem dá suporte não precisar ler o relatório técnico inteiro pra saber se tem algo errado.
10. **Detecção de sistema operacional + arquitetura real de cada serviço**: identifica distro/versão/kernel (Linux) ou versão/build do Windows, e explicita como cada componente roda de verdade - nomes de serviço confirmados via documentação oficial Trellix (`mcafee.ma.service`/`macmnsvc` pro Agente, `xagt.service` pro EDR/HX), e o caso não-óbvio do DXL: no Linux pode ser client (plugin dentro do processo do Agente, sem serviço próprio) ou broker (serviço `dxlbroker` dedicado) - no Windows é sempre plugin DLL dentro do `mfemms`. Sem isso, "serviço não encontrado" parece erro quando na verdade é esse componente nunca tendo serviço próprio pra começo de conversa.

## Requisitos

- **Windows**: PowerShell como Administrador (precisa pra captura de pacote via `pktmon`).
- **Linux**: bash, root ou sudo sem senha (precisa pro `tcpdump` e pra correlação real de PID↔socket via `ss -tnp`, que sem privilégio não enxerga processo de outro usuário).

Rodar sem privilégio é bloqueado de propósito. Preferimos parar com instrução clara do que devolver resultado parcial que parece completo.

### Compatibilidade Linux

O objetivo é rodar em qualquer lugar que o Agente Trellix/McAfee seja oficialmente suportado, seguindo a própria documentação de plataforma da Trellix - não em toda variante possível de Linux. Na prática:

- **Funciona**: qualquer distro mainstream com systemd + glibc - RHEL/CentOS/Rocky/AlmaLinux, Ubuntu, Debian, SUSE, Amazon Linux, Oracle Linux. Isso cobre praticamente toda instalação real do Agente Trellix pra Linux.
- **Precisa de**: bash 4+ (arrays associativos, `/dev/tcp`), glibc (`getent ahostsv4`/`ahostsv6`), systemd (`systemctl` pra detecção de serviço).
- **`traceroute`/`mtr`** são opcionais - o script usa o que estiver instalado e pula essa etapa de boa se nenhum dos dois existir.
- **Não funciona**: Alpine/musl libc, sistemas só com BusyBox, init sem systemd (OpenRC, SysV), bash mais antigo que 4. Nenhuma dessas é plataforma que o próprio Agente Trellix mira pra deploy de servidor, então não é lacuna prioritária - mas se você esbarrar nisso, abre uma issue.

## Uso

### Windows
```powershell
.\TrellixConnDoctor.ps1                                          # auto-detecta tudo, ~60s
.\TrellixConnDoctor.ps1 -TenantCode hexabc123                     # força tenant específico
.\TrellixConnDoctor.ps1 -Region eu001 -SocRegion eu-central-1     # força região (Frankfurt no exemplo)
.\TrellixConnDoctor.ps1 -CaptureSeconds 300                       # monitora por mais tempo
.\TrellixConnDoctor.ps1 -SkipValidateComm                         # pula a validação, mais rápido
```

### Linux
```bash
sudo ./trellixconndoctor.sh                                   # auto-detecta tudo, ~60s
sudo TENANT_CODE=hexabc123 ./trellixconndoctor.sh              # força tenant específico
sudo ./trellixconndoctor.sh <hx_host> 443 eu001 eu-central-1   # força host/porta/região manualmente
sudo CAPTURE_SECONDS=300 ./trellixconndoctor.sh                # monitora por mais tempo
sudo SKIP_VALIDATE=true ./trellixconndoctor.sh                 # pula a validação, mais rápido
```

Saída: console colorido + JSON (`C:\ProgramData\trellix_diag\` no Windows, `/var/log/trellix_diag/` ou `/tmp/trellix_diag/` no Linux).

## Pra quem faz suporte/triagem

Se você atende chamado de conectividade Trellix/McAfee, de qualquer lado da mesa, pedir pro usuário rodar isso e colar o JSON já dá numa execução só: estado dos 3 componentes locais, estado de todos os endpoints com validação real de TLS, e prova (ou não) de comunicação real. Sem precisar ficar pedindo `telnet`/`Test-NetConnection` endpoint por endpoint.

## Limitações

- A correlação de comunicação real depende do processo do agente ter nome/PID que o SO reconheça na hora de rodar.
- O endpoint de mensageria HX (`hx_agent_msg`) foi achado por engenharia reversa de tráfego, não documentação oficial - pode mudar em versão futura do agente. Abre uma issue se parar de bater.
- Precisa de execução privilegiada (ver Requisitos) - por decisão de projeto, não limitação técnica.

## Créditos

- **Claudio Silva** - Dev, Especialista em Cibersegurança ([LinkedIn](https://www.linkedin.com/in/claudiosilvagd/))
- **Chrystian Lopes** ("Crico") - Analista de Segurança Sênior, apoio e testes de campo no Linux ([LinkedIn](https://www.linkedin.com/in/chrystianlopes-ctl/))
- **Rodrigo Leite** ("Milk") - Analista de Segurança Sênior, apoio e testes de campo no Windows ([LinkedIn](https://www.linkedin.com/in/rodrigo-leite-60b71149))

## Licença

MIT - ver [LICENSE](LICENSE).

## Aviso

Projeto independente, não afiliado nem endossado pela Trellix/Musarubra. Construído a partir de documentação pública oficial (KB 000010077, EDRF) e engenharia reversa de tráfego de rede real pra fins de diagnóstico.
