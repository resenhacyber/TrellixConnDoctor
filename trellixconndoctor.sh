#!/bin/bash
# trellixconndoctor.sh
#
# Diagnostico de comunicacao do agente Trellix/McAfee ePO SaaS - roda LOCAL na
# maquina afetada (Linux), sem instalar nada, sem precisar de root para o
# nucleo da checagem.
#
# Cobre os 3 componentes locais tipicos de um endpoint Trellix (Agente/ePO,
# EDR/HX, DXL Client) e os endpoints de nuvem documentados oficialmente:
#   - KB 000010077 "Ports and URLs needed for Trellix ePolicy Orchestrator -
#     SaaS communication through firewalls"
#   - EDRF "Network ports and URL allow list"
#
# Separa falha de SISTEMA OPERACIONAL (servico parado, disco cheio) de falha
# de REDE (DNS, TCP, TLS, proxy) - por componente e por endpoint. Depois vai
# um passo alem: valida COMUNICACAO REAL, correlacionando o processo de cada
# componente com suas conexoes de rede ATIVAS ao longo de uma janela de
# tempo, em vez de so testar se a porta abre.
#
# Inclui dois endpoints que NAO estao em nenhuma documentacao oficial da
# Trellix, descobertos de forma empirica analisando captura de pacote real
# de um agente saudavel (tshark, filtrando por SNI de TLS): o canal real de
# mensageria do agente HX (host "<tenant>-hx-agent-1.hex01.apps.xdr.trellix.com",
# SNI "agentMSG.<...>" e "sfServer.<...>") e o endpoint de reputacao de
# arquivo sob demanda AMCore/GTI ("amcore-ens.rest.gti.trellix.com"). O
# primeiro usa certificado de PKI propria da Trellix/FireEye (nao fecha
# cadeia com CA publica por design - tratado como OK, nao como falha de
# rede); o segundo usa certificado publico normal.
#
# Deteccao automatica de tenant: le arquivos de config/log do proprio agente
# ja instalado (funciona mesmo em maquina de teste fora do dominio, contanto
# que o sensor esteja instalado) procurando o padrao de codigo de tenant
# Trellix SaaS ("hex" + 6 caracteres alfanumericos - ex: hexabc123). Nao
# depende de nenhuma lista pre-cadastrada de clientes - funciona em qualquer
# tenant Trellix do mundo.
#
# Uso:
#   ./trellixconndoctor.sh                        (auto-detecta tudo)
#   ./trellixconndoctor.sh [hx_host] [hx_port] [epo_region] [soc_region]
#   TENANT_CODE=hexabc123 ./trellixconndoctor.sh  (forca um tenant especifico)
#
#   epo_region : pod ePO SaaS - usw001 (EUA, padrao), sgp001, eu001, au001, ind001, ca001
#   soc_region : regiao workspace EDR/SOC (onde o xagt envia telemetria via
#                api.soc.<regiao>.trellix.com/cloudproxy/databus/produce) -
#                vazio = US-West (padrao), ou: us-east-1, eu-central-1, ap-southeast-2,
#                ca-central-1, ap-south-1
#   Para descobrir a regiao real: clique com botao direito no icone do agente -> About.
#
# Validacao de comunicacao real (LIGADA POR PADRAO) - via variaveis de ambiente pra
# nao interferir nos argumentos posicionais de deteccao de tenant.
#   CAPTURE_SECONDS=300 ./trellixconndoctor.sh     (janela maior)
#   SKIP_VALIDATE=true ./trellixconndoctor.sh      (pula a validacao, mais rapido)
#
# Projeto: TrellixConnDoctor
# Autoria: Claudio Silva (dev), com apoio de Chrystian Lopes (Crico) e Rodrigo Leite (Milk) - https://github.com/resenhacyber
# Licenca: MIT - ver LICENSE

# ---------- EXIGE ROOT / SUDO ----------
# Sem root, a captura de pacotes (tcpdump) e principalmente a correlacao real
# PID<->socket (ss -tnp, usada na validacao de comunicacao) ficam parciais pra
# processos de outro usuario (ex: o agente Trellix, que tipicamente roda como
# root). Pra garantir resultado completo e sem ambiguidade em todo teste,
# exigimos root/sudo - sem isso o script para aqui com instrucao clara, em vez
# de rodar parcial e confundir o operador.
if [ "$(id -u)" != "0" ] && ! sudo -n true 2>/dev/null; then
    echo "ERRO: este script precisa rodar como root (ou com sudo sem senha configurado) para garantir resultado completo (captura de pacotes + correlacao real de comunicacao)." >&2
    echo "Rode de novo com: sudo ./trellixconndoctor.sh" >&2
    exit 1
fi

# ---------- 0. DETECCAO AUTOMATICA DE TENANT ----------
# O agente ja instalado PRECISA saber pra qual servidor se conectar - isso
# fica gravado em arquivo local de config/log, mesmo numa maquina de teste
# isolada (sem dominio). Em vez de depender de uma lista fixa de clientes
# conhecidos, procuramos o PADRAO generico de codigo de tenant Trellix SaaS:
# "hex" seguido de 6 caracteres alfanumericos (ex: hexabc123) logo antes de "-hx-" -
# esse padrao e consistente em qualquer tenant Trellix SaaS do mundo.

# inclui o "-hx-" literal no match (grep -E nao suporta lookahead) - achado em teste de
# campo real que o padrao solto "hex"+6 chars sem esse contexto pega falso-positivo em
# hash/GUID aleatorio que por coincidencia comeca com "hex" em log/config.
# chaves SEM escape (grep -E/-oE e regex estendido - "\{6\}" so vale pra regex basico,
# com -E isso nunca casava nada e a deteccao automatica no Linux nunca funcionava de verdade)
TENANT_CODE_PATTERN='hex[a-zA-Z0-9]{6}-hx-'

detect_tenant_code() {
    local root code
    # /var/McAfee confirmado em teste de campo real como local legitimo de config/log/cert
    # do agente (certstore, logs/macmnsvc_*.log) - faltava na lista original de busca
    for root in /opt/fireeye /opt/Trellix /opt/trellix /opt/McAfee /opt/mcafee /etc/fireeye /etc/Trellix /etc/McAfee /var/log/fireeye /var/log/xagt /var/McAfee /var/Trellix /var/trellix; do
        [ -d "$root" ] || continue
        code=$(grep -rlioE "$TENANT_CODE_PATTERN" "$root" 2>/dev/null | head -1 | xargs -r grep -oiE "$TENANT_CODE_PATTERN" 2>/dev/null | head -1)
        code="${code%-hx-}"
        if [ -n "$code" ]; then echo "$code" | tr '[:upper:]' '[:lower:]'; return; fi
    done
}

# achado em teste de campo real (pcap real no Linux): a regiao real do Agent Handler usado
# pelo agente era "usw005", nao "usw001" (nosso default fixo) - sao pools de IP totalmente
# diferentes, nao round-robin da mesma regiao. Sem isso, boa parte dos endpoints "gerais"
# seria testada contra a regiao ERRADA pro tenant. Mesma tecnica de busca que o tenant code.
REGION_PATTERN='(usw|eu|sgp|au|ind|ca)[0-9]{3}\.manage\.trellix\.com'
detect_region() {
    local root code
    for root in /opt/fireeye /opt/Trellix /opt/trellix /opt/McAfee /opt/mcafee /etc/fireeye /etc/Trellix /etc/McAfee /var/log/fireeye /var/log/xagt /var/McAfee /var/Trellix /var/trellix; do
        [ -d "$root" ] || continue
        code=$(grep -rhoE "$REGION_PATTERN" "$root" 2>/dev/null | head -1)
        code="${code%.manage.trellix.com}"
        if [ -n "$code" ]; then echo "$code" | tr '[:upper:]' '[:lower:]'; return; fi
    done
}

if [ $# -eq 0 ]; then
    TENANT_CODE="${TENANT_CODE:-$(detect_tenant_code)}"
    if [ -n "$TENANT_CODE" ]; then
        HX_HOST="${TENANT_CODE}-hx-webui-1.hex01.apps.xdr.trellix.com"
        HX_AGENT_HOST="${TENANT_CODE}-hx-agent-1.hex01.apps.xdr.trellix.com"
        echo "Tenant detectado: $TENANT_CODE"
    else
        echo "Tenant NAO detectado automaticamente (nenhum agente Trellix/McAfee/FireEye reconhecido nesta maquina)."
        echo "Passe TENANT_CODE=<codigo> ou hx_host manualmente para testar os endpoints por-tenant (HX/agentMSG)."
        echo "Os endpoints GERAIS (IAM, Agent Handler, Repository, DXL Broker, etc) sao testados normalmente mesmo sem tenant."
        HX_HOST=""
        HX_AGENT_HOST=""
    fi
    HX_PORT=443
    # respeita EPO_REGION se ja vier setado via env var (igual TENANT_CODE); senao
    # detecta automaticamente; senao cai no default usw001
    if [ -z "$EPO_REGION" ]; then
        EPO_REGION=$(detect_region)
        if [ -n "$EPO_REGION" ]; then
            echo "Regiao detectada: $EPO_REGION (via config local)"
        else
            EPO_REGION="usw001"
        fi
    fi
    SOC_REGION=""
else
    HX_HOST="${1:-}"
    HX_PORT="${2:-443}"
    EPO_REGION="${3:-usw001}"
    SOC_REGION="${4:-}"
    # derivado por substituicao do sufixo "-hx-webui-1" -> "-hx-agent-1" (mesmo padrao
    # de nomenclatura por tenant usado por qualquer tenant Trellix SaaS)
    if [ -n "$HX_HOST" ]; then
        HX_AGENT_HOST="${HX_HOST/-hx-webui-1/-hx-agent-1}"
    else
        HX_AGENT_HOST=""
    fi
fi

case "$EPO_REGION" in
    usw*) D2C_REGION="us-west-2" ;;
    eu*)  D2C_REGION="eu-central-1" ;;
    sgp*) D2C_REGION="ap-southeast-1" ;;
    *)    D2C_REGION="us-west-2" ;;
esac
SOC_SUFFIX=""
[ -n "$SOC_REGION" ] && SOC_SUFFIX=".$SOC_REGION"

CAPTURE_SECONDS="${CAPTURE_SECONDS:-60}"
SKIP_VALIDATE="${SKIP_VALIDATE:-false}"

OUTDIR="/var/log/trellix_diag"
if ! mkdir -p "$OUTDIR" 2>/dev/null || [ ! -w "$OUTDIR" ]; then
    OUTDIR="/tmp/trellix_diag"
    mkdir -p "$OUTDIR" 2>/dev/null
fi
OUTFILE="$OUTDIR/trellix_diag_$(hostname)_$(date -u +%Y%m%d_%H%M%S).json"

echo "=============================================="
echo "=== trellixconndoctor.sh ==="
echo "HOST: $(hostname)"
echo "=============================================="

# ---------- 0c. DETECCAO DE SISTEMA OPERACIONAL ----------
# Nome/versao de distro influencia direto como os 3 componentes rodam (unit systemd
# vs SysV, nomes de pacote rpm vs deb) - sem isso o operador nao sabe se um "servico
# nao encontrado" e porque o agente nao esta instalado, ou porque essa distro usa um
# nome/mecanismo diferente do esperado.
OS_NAME="desconhecido"; OS_VERSION=""
if [ -f /etc/os-release ]; then
    OS_NAME=$(. /etc/os-release && echo "$NAME")
    OS_VERSION=$(. /etc/os-release && echo "$VERSION")
fi
KERNEL_VERSION=$(uname -r)
INIT_SYSTEM="nao-systemd"
if command -v systemctl >/dev/null 2>&1 && systemctl --version >/dev/null 2>&1; then
    INIT_SYSTEM="systemd"
fi
echo ""
echo "-- SISTEMA OPERACIONAL --"
echo "  distro: $OS_NAME $OS_VERSION"
echo "  kernel: $KERNEL_VERSION"
echo "  init: $INIT_SYSTEM"
if [ "$INIT_SYSTEM" != "systemd" ]; then
    echo "  AVISO: deteccao de servico (systemctl) nao funciona sem systemd - componentes locais"
    echo "  abaixo serao reportados so por processo/arquivo em disco, nunca por servico."
fi

# lista de pacotes instalados consultada UMA VEZ aqui (nao requisitada de novo mais pra
# frente, mesmo padrao do Windows com Win32_Product) e reusada tanto no fallback de
# presenca do DXL abaixo quanto na secao de identidade/saude mais adiante - evita
# bater duas vezes no gerenciador de pacotes e, mais importante, evita o fallback do
# DXL usar um regex mais estreito do que a lista que o operador ve no relatorio.
INSTALLED_PKGS=""
if command -v rpm >/dev/null 2>&1; then
    INSTALLED_PKGS=$(rpm -qa 2>/dev/null | grep -iE 'mcafee|trellix|fireeye')
elif command -v dpkg >/dev/null 2>&1; then
    INSTALLED_PKGS=$(dpkg -l 2>/dev/null | grep -iE 'mcafee|trellix|fireeye' | awk '{print $2" "$3}')
fi

# ---------- 1. COMPONENTES LOCAIS ----------

check_component() {
    local label="$1"; shift
    local svc_candidates=("$@")
    local found="false" status="not_found" name=""
    for svc in "${svc_candidates[@]}"; do
        if systemctl list-unit-files 2>/dev/null | grep -q "^${svc}\.service"; then
            found="true"
            status=$(systemctl is-active "$svc" 2>/dev/null)
            name="$svc"
            break
        fi
    done
    echo "$found|$status|$name"
}

echo ""
echo "-- COMPONENTES LOCAIS --"

# nomes de servico/processo abaixo confirmados via documentacao oficial Trellix
# (docs.trellix.com/support.trellix.com): unit systemd real = mcafee.ma.service,
# processo real = macmnsvc. "cma"/"masvc" mantidos como fallback de versao antiga,
# nao confirmados em toda release.
AGENT_RESULT=$(check_component "Agente/ePO" mcafee.ma macmnsvc cma masvc)
AGENT_FOUND=$(echo "$AGENT_RESULT" | cut -d'|' -f1)
AGENT_STATUS=$(echo "$AGENT_RESULT" | cut -d'|' -f2)
AGENT_NAME=$(echo "$AGENT_RESULT" | cut -d'|' -f3)
AGENT_PROC="false"
for p in macmnsvc cma masvc; do
    pgrep -x "$p" >/dev/null 2>&1 && { AGENT_PROC="true"; break; }
done
echo "  Agente/ePO: servico=$AGENT_FOUND ($AGENT_NAME) status=$AGENT_STATUS processo=$AGENT_PROC"
echo "    (arquitetura: unit systemd mcafee.ma.service, processo macmnsvc - confirmado via doc oficial Trellix)"

# "xagt" confirmado via doc oficial (unit systemd xagt.service, binario /opt/fireeye/bin/xagt
# -M DAEMON). Demais nomes mantidos como fallback de nomenclatura antiga/renomeada, nao
# confirmados.
HX_RESULT=$(check_component "EDR/HX" xagt mvedr mfemvedr fe_xagt trellix-agent)
HX_FOUND=$(echo "$HX_RESULT" | cut -d'|' -f1)
HX_STATUS=$(echo "$HX_RESULT" | cut -d'|' -f2)
HX_NAME=$(echo "$HX_RESULT" | cut -d'|' -f3)
HX_PROC="false"
for p in xagt xclient xclientppl mvedr mfemvedr; do
    pgrep -x "$p" >/dev/null 2>&1 && { HX_PROC="true"; break; }
done
echo "  EDR/HX (XClient): servico=$HX_FOUND ($HX_NAME) status=$HX_STATUS processo=$HX_PROC"
echo "    (arquitetura: unit systemd xagt.service, binario /opt/fireeye/bin/xagt -M DAEMON - confirmado via doc oficial Trellix)"

# DXL no Linux tem DUAS arquiteturas possiveis, confirmadas via doc oficial:
#  1) papel de BROKER (minoria das maquinas, tipico so em servidor dedicado/ePO) - tem
#     servico systemd proprio real "dxlbroker", logs em /var/McAfee/dxlbroker/logs/.
#  2) papel de CLIENT (maioria dos endpoints comuns) - SEM servico/processo proprio,
#     roda como plugin carregado dentro do proprio processo do Agente (mesmo padrao
#     confirmado no Windows: dxlserviceplugin.dll dentro do mfemms). Nesse caso o
#     unico sinal possivel e arquivo em disco ou pacote instalado.
DXL_RESULT=$(check_component "DXL" dxlbroker dxlclient McAfeeDXLClient TrellixDXLClient)
DXL_FOUND=$(echo "$DXL_RESULT" | cut -d'|' -f1)
DXL_STATUS=$(echo "$DXL_RESULT" | cut -d'|' -f2)
DXL_NAME=$(echo "$DXL_RESULT" | cut -d'|' -f3)
DXL_ROLE="client (plugin dentro do processo do Agente, sem servico proprio)"
DXL_PROC="false"; pgrep -x dxlclient >/dev/null 2>&1 && DXL_PROC="true"
if [ "$DXL_FOUND" = "true" ] && [ "$DXL_NAME" = "dxlbroker" ]; then
    DXL_ROLE="broker (servico systemd dedicado dxlbroker - maquina atua como broker DXL, nao so client)"
fi
DXL_FILE=""
for f in /var/McAfee/dxlbroker /opt/McAfee/dxlbroker /opt/McAfee/Data_Exchange_Layer /opt/Trellix/dxl /opt/Trellix/Data_Exchange_Layer /opt/mcafee/dxlbroker /opt/mcafee/Data_Exchange_Layer /var/McAfee/agent/dxl /var/Trellix/agent/dxl /var/McAfee/dxl; do
    if [ -d "$f" ]; then DXL_FILE="$f"; break; fi
done
[ -n "$DXL_FILE" ] && DXL_PROC="true"
# fallback: gerenciador de pacotes como 3o sinal de presenca - achado em teste real que
# o pacote "mfedx" (nome real do DXL no Linux, confirmado empiricamente) estava instalado
# de verdade mas nem servico, nem processo, nem os caminhos de arquivo conhecidos bateram.
# Regex alargado pra cobrir qualquer variante de nome com "dxl" ou "data exchange layer"
# dentro de QUALQUER pacote mcafee/trellix/fireeye ja instalado (lista capturada 1x no
# topo do script) - nao so os 3 nomes exatos conhecidos. Um pacote pode legitimamente
# estar instalado com um nome que nenhuma lista fixa previu.
if [ "$DXL_PROC" != "true" ] && [ -n "$INSTALLED_PKGS" ]; then
    dxl_pkg_match=$(echo "$INSTALLED_PKGS" | grep -iE 'mfedx|dxlclient|datachannel|dxlbroker|dxl|data.?exchange.?layer' | head -1)
    if [ -n "$dxl_pkg_match" ]; then
        DXL_PROC="true"; DXL_FILE="(pacote instalado: $dxl_pkg_match)"
    fi
fi
echo "  DXL Client: servico=$DXL_FOUND ($DXL_NAME) status=$DXL_STATUS processo=$DXL_PROC arquivo=$DXL_FILE"
echo "    (arquitetura: $DXL_ROLE)"

# disco cheio trava qualquer agente silenciosamente - checagem unica
DISK_FREE_PCT=$(df -P / | awk 'NR==2 {gsub("%","",$5); print 100-$5}')
echo ""
echo "[SO] disco / livre: ${DISK_FREE_PCT}%"
DISK_LOW="false"
if [ "${DISK_FREE_PCT:-100}" -lt 10 ] 2>/dev/null; then DISK_LOW="true"; fi

echo "[SO] sincronizacao de horario:"
timedatectl status 2>/dev/null | grep -iE 'synchronized|ntp'

echo "[SO] erros recentes (journalctl, 48h, qualquer componente Trellix/McAfee):"
# timeout explicito - achado em teste real num servidor com journal grande/ocupado que
# "journalctl --since" sem filtro de unidade/prioridade pode demorar 15s+ so pra escanear,
# sem nenhum aviso. Timeout aceita resultado parcial em vez de travar o script inteiro.
timeout 8 journalctl --since "48 hours ago" 2>/dev/null | grep -iE 'xagt|fireeye|trellix|mcafee|macmnsvc|dxlclient' | grep -iE 'error|fail|denied' | tail -10

# ---------- 1c. IDENTIDADE E SAUDE DO PROPRIO AGENTE (nao so rede) ----------
# Achado real num incidente de campo (MTE, host vplzbx01): rede 100% saudavel, mas o
# log local do agente mostrava "Agent GUID is N/A" (componente agent_info_client) -
# agente ficava invisivel pro lado da nuvem mesmo com conectividade perfeita. So
# testar rede nao pega esse tipo de falha.
echo ""
echo "-- IDENTIDADE E SAUDE DO AGENTE --"

# versao instalada - primeira pergunta de qualquer time de suporte. Reusa $INSTALLED_PKGS
# ja capturado no topo do script (mesmo dado usado no fallback do DXL) em vez de consultar
# o gerenciador de pacotes de novo.
if [ -n "$INSTALLED_PKGS" ]; then
    echo "$INSTALLED_PKGS" | while read -r pkg; do echo "  pacote instalado: $pkg"; done
fi

# GUID do agente - formato de erro CONFIRMADO empiricamente (incidente MTE real,
# log syslog visto ao vivo): "ERROR agent_info_client [pid] Agent GUID is N/A"
# timeout explicito - mesmo motivo da checagem de erros acima (journal grande/ocupado
# pode levar 15s+ sem nenhum aviso); aceita resultado parcial em vez de travar
guid_check=$(timeout 8 journalctl --since "7 days ago" 2>/dev/null | grep -i "agent_info_client\|Agent GUID" | tail -5)
if [ -n "$guid_check" ]; then
    if echo "$guid_check" | grep -qiE "GUID is N/A|GUID.*null|GUID.*empty"; then
        echo "  ALERTA: GUID do agente aparece como N/A/vazio no log recente - agente pode estar"
        echo "  invisivel pro lado da nuvem mesmo com rede 100% saudavel (mesmo padrao de um"
        echo "  incidente real ja confirmado):"
        echo "$guid_check" | sed 's/^/    /'
    else
        echo "  GUID do agente: log recente menciona agent_info_client mas sem erro de GUID ausente"
    fi
else
    echo "  GUID do agente: nenhuma mencao a 'agent_info_client'/'Agent GUID' no log recente (7 dias) - nao verificavel por esse metodo nesta maquina"
fi

# certificados locais do agente - informativo. Caminhos confirmados em producao via
# log real (/opt/McAfee/agent, /var/McAfee/agent) tem prioridade; demais candidatos
# ainda nao verificados empiricamente, mas incluidos defensivamente
for cert_root in /opt/McAfee/agent /var/McAfee/agent /opt/Trellix/agent /etc/McAfee /etc/Trellix; do
    [ -d "$cert_root" ] || continue
    find "$cert_root" -maxdepth 4 \( -name "*.pem" -o -name "*.crt" -o -name "*.cer" \) 2>/dev/null | head -10 | while read -r certfile; do
        if command -v openssl >/dev/null 2>&1; then
            not_after=$(openssl x509 -enddate -noout -in "$certfile" 2>/dev/null | sed 's/notAfter=//')
            [ -n "$not_after" ] && echo "  certificado local: $certfile (expira: $not_after)"
        fi
    done
done

# ultima atividade registrada nos proprios logs do agente - complementa a amostragem
# ao vivo da validacao de comunicacao com o historico que o agente ja guarda sozinho
for log_root in /var/log/mcafee /var/log/trellix /var/McAfee/agent/logs /opt/McAfee/agent/logs; do
    [ -d "$log_root" ] || continue
    most_recent=$(find "$log_root" -name "*.log" -printf '%T@ %p\n' 2>/dev/null | sort -rn | head -1 | cut -d' ' -f2-)
    if [ -n "$most_recent" ]; then
        mtime=$(date -r "$most_recent" '+%Y-%m-%d %H:%M:%S' 2>/dev/null)
        echo "  log mais recente do agente: $most_recent (modificado: $mtime)"
    fi
done

# ---------- 1b. CAPTURA DE PACOTES (so quando um endpoint falha - evidencia p/ Wireshark) ----------

SUDO_OK="false"
if sudo -n true 2>/dev/null; then SUDO_OK="true"; fi
TCPDUMP_OK="false"
command -v tcpdump >/dev/null 2>&1 && TCPDUMP_OK="true"

# caminho alternativo ao sudo: se alguem ja rodou
#   sudo setcap cap_net_raw,cap_net_admin+eip $(command -v tcpdump)
# o binario captura pacote raw sem precisar de sudo/root nenhum a partir dai -
# equivalente ao usuario comum poder usar o tcpdump como se fosse admin, so que
# escopado so pra esse binario (sem dar privilegio elevado pra conta inteira).
# Sem isso, caimos na mesma limitacao de SO que o pktmon tem no Windows.
CAP_OK="false"
if [ "$TCPDUMP_OK" = "true" ] && command -v getcap >/dev/null 2>&1; then
    tcpdump_caps=$(getcap "$(command -v tcpdump)" 2>/dev/null)
    if echo "$tcpdump_caps" | grep -q "cap_net_raw" && echo "$tcpdump_caps" | grep -q "cap_net_admin"; then
        CAP_OK="true"
    fi
fi

# prefixo de execucao: sudo sem senha tem prioridade (cobre tambem a leitura do
# arquivo gerado); sem sudo mas com capability no binario, roda direto sem prefixo
SUDO_PREFIX=""
[ "$SUDO_OK" = "true" ] && SUDO_PREFIX="sudo -n"

capture_failure() {
    local host="$1" port="$2" label="$3" ips="$4"
    if [ "$TCPDUMP_OK" != "true" ]; then
        echo "nao_realizada|tcpdump nao disponivel nesta maquina"
        return
    fi
    if [ "$SUDO_OK" != "true" ] && [ "$CAP_OK" != "true" ]; then
        echo "nao_realizada|requer sudo sem senha, rodar como root, ou tcpdump com setcap cap_net_raw,cap_net_admin (sudo setcap cap_net_raw,cap_net_admin+eip \$(command -v tcpdump)) para captura de pacotes"
        return
    fi
    local ts pcap filter host_clause
    ts=$(date -u +%Y%m%d_%H%M%S)
    pcap="$OUTDIR/tcpdump_${label}_${ts}.pcap"
    if [ -n "$ips" ]; then
        # DNS resolveu - filtra por TODOS os IPs retornados (hosts com DNS round-robin
        # podem responder IP diferente a cada resolucao - filtrar so o 1o IP perde trafego real)
        host_clause=$(echo "$ips" | tr ',' '\n' | awk '{printf "%shost %s", (NR>1?" or ":""), $0}')
        filter="($host_clause) and port $port"
    else
        # DNS nao resolveu - nao da pra filtrar por host; captura consulta DNS (porta 53) p/ provar se a query saiu da maquina
        filter="port 53"
    fi
    $SUDO_PREFIX timeout 8 tcpdump -U -i any -w "$pcap" "$filter" >/dev/null 2>&1 &
    local tcpdump_pid=$!
    sleep 1.5
    # gera trafego real durante a janela de captura (reproduz a falha)
    for i in 1 2 3; do
        timeout 2 bash -c "echo > /dev/tcp/$host/$port" 2>/dev/null
        getent hosts "$host" >/dev/null 2>&1
        sleep 1
    done
    # garante que o processo `timeout 8 tcpdump` ja encerrou e descarregou o arquivo
    # antes de inspecionar - nao confia so no `wait` (PID de sudo/timeout pode variar)
    sleep 3
    wait "$tcpdump_pid" 2>/dev/null

    local pkt_count=0
    if [ -f "$pcap" ]; then
        pkt_count=$($SUDO_PREFIX tcpdump -r "$pcap" -nn 2>/dev/null | wc -l)
    fi
    if [ "$pkt_count" -gt 0 ] 2>/dev/null; then
        echo "ok|$pcap ($pkt_count pacotes)"
    else
        echo "nao_realizada|nenhum pacote capturado (filtro: $filter) - trafego pode ter sido bloqueado antes mesmo de sair da maquina, ou timing da captura nao coincidiu"
    fi
}

# ---------- 2. ENDPOINTS DE NUVEM TRELLIX (KB 000010077 + EDRF URL allow list) ----------

echo ""
echo "-- ENDPOINTS DE NUVEM --"

# formato: chave|rotulo|host|porta[|sni]
EP_DEFS=(
    "iam|Trellix IAM (Common Services)|iam.cloud.trellix.com|443"
    "iam_rs|IAM Registration Service|iam-rs.cloud.trellix.com|443"
    "content|Content Endpoint (CCS)|content.endpoint.ccs-trellix.com|443"
    "epo|ePO SaaS REST API|api.manage.trellix.com|443"
    "d2c|Direct2Cloud|d2c-${D2C_REGION}.manage.trellix.com|443"
    "ah|Agent Handler (TA->Agent Handler) - CRITICO|ah-${EPO_REGION}.manage.trellix.com|443"
    "cdn|Repository/CDN (TA->Repository, policy/DAT)|cdn-${EPO_REGION}.manage.trellix.com|443"
    "dxl|DXL Broker (HTTPS)|dxl-${EPO_REGION}.manage.trellix.com|443"
    "dxl_mqtt|DXL Broker (MQTT)|dxl-${EPO_REGION}.manage.trellix.com|8883"
    "cds|Cloud Directory Service (AD Connector)|cds-${EPO_REGION}.manage.trellix.com|443"
    "xdr|XDR Trellix Console|xdr.trellix.com|443"
    "edr_ui|EDR Workspace UI|ui.soc${SOC_SUFFIX}.trellix.com|443"
    "edr_api|EDR Workspace API (databus/produce) - CRITICO - upload de trace/snapshot do xagt|api.soc${SOC_SUFFIX}.trellix.com|443"
    "amcore_gti|AMCore/GTI (reputacao de arquivo sob demanda) - nao documentado oficialmente, confirmado via captura de pacotes|amcore-ens.rest.gti.trellix.com|443"
)
if [ -n "$HX_HOST" ]; then
    EP_DEFS+=("hx|HX do tenant (EDR, console por tenant)|${HX_HOST}|${HX_PORT}")
fi
if [ -n "$HX_AGENT_HOST" ]; then
    EP_DEFS+=("hx_agent_msg|HX Agent Message Bus (agentMSG) - CRITICO - nao documentado oficialmente, canal real confirmado via captura de pacotes|${HX_AGENT_HOST}|443|agentMSG.${HX_AGENT_HOST}")
fi

# "getent hosts" sozinho pode SUPRIMIR IPv4 que existe de verdade - achado em teste real
# (systemd-resolved/glibc decide por conta propria qual familia devolver quando ha IPv6
# "configurado" na interface, mesmo sem rota de verdade pra ele). "getent ahostsv4"/
# "ahostsv6" forcam a familia explicitamente, sem essa ambiguidade - sempre usar os dois
# juntos em vez de confiar no "hosts" generico.
#
# SO consulta AAAA se a maquina realmente tiver rota IPv6 utilizavel - achado em teste
# real (servidor sem rota IPv6 nenhuma) que cada consulta AAAA demorava perto do teto do
# timeout antes de desistir, e com 15 endpoints x 2 consultas isso sozinho explicava ~60s
# de atraso. Checagem e barata (ms) e feita uma unica vez no inicio do script.
HAS_IPV6="false"
if ip -6 route show default 2>/dev/null | grep -q .; then HAS_IPV6="true"; fi

resolve_all_ips() {
    # timeout explicito - sem isso, uma consulta DNS que trava (comum em AAAA quando a
    # rede/resolvedor hesita) prende o script inteiro sem aviso. Achado em teste real:
    # a re-resolucao periodica (a cada 5s, varias vezes) multiplicava o risco de travar.
    if [ "$HAS_IPV6" = "true" ]; then
        { timeout 1.5 getent ahostsv4 "$1" 2>/dev/null | awk '{print $1}'; timeout 1.5 getent ahostsv6 "$1" 2>/dev/null | awk '{print $1}'; } | sort -u | tr '\n' ',' | sed 's/,$//'
    else
        timeout 1.5 getent ahostsv4 "$1" 2>/dev/null | awk '{print $1}' | sort -u | tr '\n' ',' | sed 's/,$//'
    fi
}

# IPv6 "ligado mas sem rota de verdade" (comum atras de firewall corporativo que derruba
# pacote v6 sem responder) pode fazer o teste gastar todo o timeout tentando o endereco
# errado e nunca chegar a testar o IPv4 que funcionaria - dando falso "REDE - falha" num
# endpoint saudavel. Resolvemos os IPs e preferimos conectar pelo IPv4 explicitamente em
# vez de deixar o resolver do SO escolher a familia sozinho.
get_preferred_ip() {
    # $1 = lista de IPs separada por virgula (dns_ips). Primeiro IPv4 encontrado, ou o
    # primeiro IP da lista se nao tiver IPv4 nenhum.
    local ips="$1" ip
    IFS=',' read -ra _ip_list <<< "$ips"
    for ip in "${_ip_list[@]}"; do
        case "$ip" in
            *.*.*.*) [[ "$ip" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] && { echo "$ip"; return; } ;;
        esac
    done
    echo "${_ip_list[0]:-}"
}

# classifica o tipo de falha TCP, nao so "conectou ou nao": timeout (sem resposta -
# bloqueio silencioso/blackhole, tipico de firewall dropando pacote) e bem diferente
# de RST (alguem respondeu ativamente recusando) e de unreachable (sem rota) - cada
# um aponta pra uma causa raiz diferente. exit code 124 = o "timeout" matou o processo
# (nunca completou = blackhole); outro exit code + "refused" no stderr = RST real.
classify_tcp_connect() {
    local host="$1" port="$2" timeout_s="${3:-5}" err_out rc
    err_out=$(timeout "$timeout_s" bash -c "exec 3<>/dev/tcp/$host/$port" 2>&1)
    rc=$?
    if [ $rc -eq 0 ]; then
        echo "ok|"
    elif [ $rc -eq 124 ]; then
        echo "timeout|sem resposta em ${timeout_s}s (bloqueio silencioso/blackhole, tipico de firewall dropando pacote sem avisar)"
    elif echo "$err_out" | grep -qi "refused"; then
        echo "rst|porta recusou conexao ativamente (RST - alguem respondeu dizendo nao, nao e silencio)"
    elif echo "$err_out" | grep -qi "unreachable\|no route"; then
        echo "unreachable|sem rota de rede pro destino"
    else
        echo "other|$err_out"
    fi
}

# PTR reverso - a maioria dos provedores de nuvem legitimos (AWS, GCP, Azure, etc) tem
# PTR configurado; ausencia total e sinal fraco (nao prova nada sozinho, mas soma
# evidencia) de IP suspeito/sequestro de DNS quando combinado com outros sinais
get_reverse_dns() {
    getent hosts "$1" 2>/dev/null | awk '{for(i=2;i<=NF;i++) print $i}' | head -1
}

# heuristica de deteccao de MITM/SSL-inspection: o emissor (CA) de um certificado que
# fecha cadeia valida pode nao ser quem deveria - um proxy corporativo com CA interna
# instalada como confiavel passa na validacao de cadeia silenciosamente. Em vez de
# fixar o emissor exato esperado por endpoint (nao validamos empiricamente pra todos),
# sinalizamos: (a) emissor bate com produto de inspecao SSL conhecido, ou (b) emissor
# nao bate com nenhuma CA publica grande conhecida - os dois sao motivo de olhar mais
# de perto, nao prova definitiva.
check_cert_issuer() {
    # arrays de verdade, NAO string separada por espaco - "for sig in $string_sem_aspas"
    # quebra frases de 2+ palavras ("palo alto", "web gateway") em palavras soltas, e
    # palavras curtas genericas como "ca" batem ate em CA legitima ("AuthentiCAtion CA")
    local issuer_line="$1" issuer_lower sig
    issuer_lower=$(echo "$issuer_line" | tr '[:upper:]' '[:lower:]')
    local proxy_sigs=("zscaler" "palo alto" "fortinet" "forcepoint" "blue coat" "bluecoat"
        "netskope" "menlo security" "cisco umbrella" "websense" "sonicwall" "barracuda"
        "sophos" "ssl inspection" "web gateway" "proxy ca")
    local ca_sigs=("digicert" "sectigo" "globalsign" "let's encrypt" "isrg" "amazon"
        "google trust" "microsoft" "godaddy" "entrust" "identrust" "comodo" "starfield"
        "usertrust" "baltimore" "verisign" "thawte" "geotrust")
    for sig in "${proxy_sigs[@]}"; do
        case "$issuer_lower" in
            *"$sig"*) echo "SUSPEITO - emissor do certificado bate com produto de inspecao SSL conhecido ($sig) - possivel MITM/proxy corporativo interceptando este endpoint"; return ;;
        esac
    done
    for sig in "${ca_sigs[@]}"; do
        case "$issuer_lower" in
            *"$sig"*) return ;;
        esac
    done
    [ -n "$issuer_line" ] && echo "ATENCAO - emissor do certificado nao bate com nenhuma CA publica grande conhecida ($issuer_line) - verificar manualmente se nao e inspecao SSL"
}

declare -A EP_STATUS EP_DNS EP_TCP EP_TLS EP_CAPPATH EP_IPS EP_HOST

for def in "${EP_DEFS[@]}"; do
    IFS='|' read -r key label host port sni <<< "$def"
    # SNI pode divergir do host DNS real (ex: hx_agent_msg - "agentMSG." e so roteamento
    # TLS, nao existe como subdominio DNS proprio - confirmado via nslookup)
    sni="${sni:-$host}"

    dns_ips=$(resolve_all_ips "$host")
    dns_resolved="false"; [ -n "$dns_ips" ] && dns_resolved="true"

    # conecta pelo IP preferido (IPv4 primeiro) em vez do hostname - evita o resolver
    # escolher sozinho uma familia sem rota de verdade
    connect_target="$host"
    [ "$dns_resolved" = "true" ] && connect_target=$(get_preferred_ip "$dns_ips")
    [ -z "$connect_target" ] && connect_target="$host"

    reverse_dns=""
    [ "$dns_resolved" = "true" ] && reverse_dns=$(get_reverse_dns "$connect_target")

    tcp_connected="false"; tcp_fail_category=""; tcp_fail_msg=""
    if [ "$dns_resolved" = "true" ]; then
        tcp_result=$(classify_tcp_connect "$connect_target" "$port" 5)
        tcp_fail_category=$(echo "$tcp_result" | cut -d'|' -f1)
        if [ "$tcp_fail_category" = "ok" ]; then
            tcp_connected="true"
        else
            tcp_fail_msg=$(echo "$tcp_result" | cut -d'|' -f2-)
        fi
    fi

    tls_ok="false"; tls_err=""; cert_issuer=""
    handshake_stage="nenhuma_resposta_tls"; tls_cipher=""
    if [ "$tcp_connected" = "true" ] && command -v openssl >/dev/null 2>&1; then
        tls_out=$(echo | timeout 8 openssl s_client -connect "${connect_target}:${port}" -servername "$sni" 2>&1)
        cert_issuer=$(echo "$tls_out" | grep -o 'issuer=.*' | head -1 | sed 's/^issuer=//')
        # ate onde o handshake chegou - "subject=" so aparece se um certificado real foi
        # recebido do outro lado, ou seja, alguem respondeu de verdade ao ClientHello
        if echo "$tls_out" | grep -q '^subject='; then
            handshake_stage="certificado_recebido_mas_nao_validado"
        fi
        tls_cipher=$(echo "$tls_out" | grep -oE 'Cipher *: *[A-Za-z0-9_-]+' | head -1)
        if echo "$tls_out" | grep -q "Verify return code: 0"; then
            tls_ok="true"
            handshake_stage="completo"
        else
            tls_err=$(echo "$tls_out" | grep -iE 'error|verify return code' | tail -3 | tr '\n' ';')
        fi
    fi

    # DXL Broker e o HX Agent Message Bus usam PKI propria/interna da Trellix/FireEye
    # (DXL: certificado tipico CN=localhost; hx_agent_msg: certificado O=FIREEYE,
    # CN=<id>-sfs.crt.uid, confirmado via openssl s_client com "Verify return code: 21
    # unable to verify the first certificate") - falha de cadeia nesses endpoints
    # especificamente NAO e bloqueio de rede, e esperado por design
    is_pinned_pki="false"
    { [ "$key" = "dxl" ] || [ "$key" = "dxl_mqtt" ] || [ "$key" = "hx_agent_msg" ]; } && is_pinned_pki="true"

    if [ "$dns_resolved" = "false" ]; then
        status="REDE - DNS nao resolve"
    elif [ "$tcp_connected" = "false" ]; then
        status="REDE - $tcp_fail_msg"
    elif [ "$tls_ok" = "false" ] && [ "$is_pinned_pki" = "true" ]; then
        status="OK (TLS nao validado por CA publica - esperado para este endpoint, que usa PKI propria da Trellix/FireEye; TCP conecta normalmente)"
    elif [ "$tls_ok" = "false" ]; then
        status="REDE - TLS falha: $tls_err"
    else
        status="OK"
    fi
    EP_STATUS[$key]="$status"
    EP_DNS[$key]="$dns_resolved"
    EP_TCP[$key]="$tcp_connected"
    EP_TLS[$key]="$tls_ok"
    EP_IPS[$key]="$dns_ips"
    EP_HOST[$key]="$host"

    # emissor do certificado nao bate com o esperado -> possivel MITM/SSL-inspection,
    # mesmo com a cadeia validando (CA interna corporativa instalada como confiavel)
    mitm_warning=""
    if [ "$tls_ok" = "true" ] && [ "$is_pinned_pki" = "false" ]; then
        mitm_warning=$(check_cert_issuer "$cert_issuer")
    fi

    # ATRIBUICAO: sintetiza os sinais ja coletados (DNS, categoria de falha TCP, ate onde
    # o handshake TLS chegou) num veredito explicito de ONDE o problema provavelmente esta -
    # rede do cliente, lado Trellix, ou indeterminado. Isso e o que realmente prova pro time
    # de rede do cliente se o bloqueio e deles ou nao, em vez de so "nao conectou".
    attribution=""
    if [[ "$status" != OK* ]]; then
        if [ "$dns_resolved" = "false" ]; then
            attribution="REDE DO CLIENTE (provavel) - resolucao de DNS nunca funcionou, a tentativa de conexao nem comecou. Verificar servidor DNS configurado na maquina/rede."
        elif [ "$tcp_fail_category" = "timeout" ]; then
            attribution="REDE DO CLIENTE (provavel) - pacote SYN nao teve NENHUMA resposta (nem aceite nem recusa) - sinal classico de firewall/proxy derrubando o pacote silenciosamente antes de alcancar a Trellix. Confirmar com o traceroute/pcap anexado onde o pacote para de responder."
        elif [ "$tcp_fail_category" = "rst" ]; then
            attribution="INDETERMINADO - alguem respondeu ATIVAMENTE recusando a conexao (RST). Pode ser firewall do cliente bloqueando com regra explicita, OU o proprio servidor Trellix recusando por sobrecarga/manutencao. O traceroute anexado ajuda a ver se o RST veio de dentro da rede do cliente ou ja veio de longe (lado Trellix)."
        elif [ "$tcp_fail_category" = "unreachable" ]; then
            attribution="REDE DO CLIENTE (provavel) - sem rota de rede nenhuma pro destino. Verificar tabela de rotas/gateway padrao da maquina."
        elif [ "$handshake_stage" = "nenhuma_resposta_tls" ]; then
            attribution="INDETERMINADO/REDE DO CLIENTE (provavel) - TCP conectou (handshake de rede OK) mas o handshake TLS nunca trocou nem o certificado - sinal de proxy/inspecao SSL interceptando no meio do caminho (rede do cliente) ou firewall de camada de aplicacao bloqueando especificamente HTTPS/TLS pra este destino."
        elif [ "$handshake_stage" = "certificado_recebido_mas_nao_validado" ]; then
            attribution="ALCANCAMOS UM SERVIDOR (confirmado - recebemos certificado real e trocamos handshake TLS), mas a cadeia nao validou. Isso prova que a rede ATE AQUI funciona - o problema e de confianca/certificado, que pode ser: (a) o servidor que respondeu NAO e a Trellix de verdade (MITM/proxy no meio - ver aviso de emissor acima), ou (b) skew de relogio na maquina. Nao e bloqueio de rede classico."
        else
            attribution="INDETERMINADO - revisar detalhes manualmente (pcap/traceroute anexados)."
        fi
    fi

    echo "  $label ($host): DNS=$dns_resolved TCP=$tcp_connected TLS=$tls_ok  =>  $status"
    [ -n "$reverse_dns" ] && echo "    PTR reverso: $reverse_dns"
    [ -n "$mitm_warning" ] && echo "    $mitm_warning"
    [ -n "$tls_cipher" ] && echo "    $tls_cipher"
    [ -n "$attribution" ] && echo "    ATRIBUICAO: $attribution"

    cap_path=""
    if [[ "$status" != OK* ]]; then
        # traceroute automatico quando falha - localiza ONDE no caminho trava (rede
        # local, borda do provedor, ou nuvem Trellix), nao so "nao conectou"
        if command -v traceroute >/dev/null 2>&1; then
            tr_out=$(timeout 15 traceroute -n -w 1 -q 1 -m 15 "$connect_target" 2>/dev/null | tail -n +2 | awk '{print $2}' | grep -v '^\*$' | tr '\n' ' ')
            [ -n "$tr_out" ] && echo "    traceroute: $tr_out"
        elif command -v mtr >/dev/null 2>&1; then
            tr_out=$(timeout 15 mtr -n -r -c 2 "$connect_target" 2>/dev/null | tail -n +3 | awk '{print $2}' | tr '\n' ' ')
            [ -n "$tr_out" ] && echo "    traceroute (mtr): $tr_out"
        fi
        cap_result=$(capture_failure "$connect_target" "$port" "$key" "$dns_ips")
        cap_status=$(echo "$cap_result" | cut -d'|' -f1)
        cap_path=$(echo "$cap_result" | cut -d'|' -f2-)
        if [ "$cap_status" = "ok" ]; then
            echo "    >> captura de pacotes salva: $cap_path (abrir no Wireshark)"
        else
            echo "    >> captura de pacotes nao realizada: $cap_path"
        fi
    fi
    EP_CAPPATH[$key]="$cap_path"
done

echo ""
echo "-- GTI (resolucao DNS, sem conexao persistente) --"
for gh in tie.gti.trellix.com tieserver.rest.gti.trellix.com; do
    gti_ips=$(resolve_all_ips "$gh")
    gti_resolved="false"; [ -n "$gti_ips" ] && gti_resolved="true"
    echo "  $gh : resolve=$gti_resolved"
done

echo ""
echo "[REDE] proxy env: http_proxy=$http_proxy https_proxy=$https_proxy"
if [ -f /etc/environment ]; then
    grep -i proxy /etc/environment 2>/dev/null
fi
# GNOME pode usar PAC (autoconfig-url) em vez de proxy fixo - so informativo aqui,
# NAO avaliamos o script PAC por dominio (precisaria de motor JS, fora de escopo do
# bash); no Windows isso e avaliado por dominio via GetSystemWebProxy().GetProxy()
if command -v gsettings >/dev/null 2>&1; then
    pac_mode=$(gsettings get org.gnome.system.proxy mode 2>/dev/null)
    if [ "$pac_mode" = "'auto'" ]; then
        pac_url=$(gsettings get org.gnome.system.proxy autoconfig-url 2>/dev/null)
        echo "  PAC (autoconfig) detectado: $pac_url - NAO avaliado por dominio, so informativo"
    fi
fi

echo "[REDE] regras de firewall local relevantes:"
if [ "$SUDO_OK" = "true" ]; then
    if command -v iptables >/dev/null 2>&1; then
        sudo -n iptables -L OUTPUT -n 2>/dev/null | grep -iE 'drop|reject' | head -5
    fi
    if command -v firewall-cmd >/dev/null 2>&1; then
        sudo -n firewall-cmd --list-all 2>/dev/null | grep -iE 'drop|reject'
    fi
else
    echo "  (nao verificado - requer sudo, usuario atual nao tem privilegio elevado)"
fi

# ---------- 3. VEREDITO POR COMPONENTE ----------

verdict_for() {
    # alguns componentes (ex: Agente/ePO, XClient) rodam como processo lancado por
    # outro servico, sem unit systemd propria - processo rodando ja basta pra
    # considerar o componente presente e funcional, mesmo sem $found=true.
    # $5+ = uma ou mais chaves de endpoint relacionadas - falha em qualquer uma ja reprova
    local found="$1" proc="$2" status="$3" name="$4"; shift 4
    if [ "$found" = "false" ] && [ "$proc" = "false" ]; then
        echo "SISTEMA_OPERACIONAL - nem servico, processo ou arquivo instalado encontrados nesta maquina"
        return
    fi
    if [ "$found" = "true" ] && [ "$status" != "active" ]; then
        echo "SISTEMA_OPERACIONAL - servico $name nao esta ativo (status: $status)"
        return
    fi
    if [ "$DISK_LOW" = "true" ]; then
        echo "SISTEMA_OPERACIONAL - disco cheio (${DISK_FREE_PCT}% livre)"
        return
    fi
    for epkey in "$@"; do
        [ -z "${EP_STATUS[$epkey]:-}" ] && continue
        if [[ "${EP_STATUS[$epkey]}" != OK* ]]; then
            echo "${EP_STATUS[$epkey]}"
            return
        fi
    done
    echo "OK"
}

AGENT_VERDICT=$(verdict_for "$AGENT_FOUND" "$AGENT_PROC" "$AGENT_STATUS" "$AGENT_NAME" ah)
HX_VERDICT=$(verdict_for "$HX_FOUND" "$HX_PROC" "$HX_STATUS" "$HX_NAME" hx edr_api)
DXL_VERDICT=$(verdict_for "$DXL_FOUND" "$DXL_PROC" "$DXL_STATUS" "$DXL_NAME" dxl)

echo ""
echo "=============================================="
echo "VEREDITO POR COMPONENTE:"
echo "  Agente/ePO: $AGENT_VERDICT"
echo "  EDR/HX:     $HX_VERDICT"
echo "  DXL:        $DXL_VERDICT"
echo "=============================================="

if [ "$AGENT_VERDICT" = "OK" ] && [ "$HX_VERDICT" = "OK" ] && [ "$DXL_VERDICT" = "OK" ]; then
    VERDICT="TODOS OS COMPONENTES OK"
else
    VERDICT="UM OU MAIS COMPONENTES COM FALHA - ver detalhe acima"
fi
echo "VEREDITO GERAL: $VERDICT"
echo "=============================================="

# ---------- 4. VALIDACAO DE COMUNICACAO REAL POR MODULO (LIGADA POR PADRAO) ----------
# Mesma logica do script Windows: acha o processo real de cada componente presente,
# monitora conexoes de rede (qualquer estado, nao so ESTABLISHED - conexao curta de
# check-in periodico pode nunca ficar "established" exatamente no instante da
# amostra) repetidamente ao longo de CAPTURE_SECONDS, e so declara FALHA confirmada
# se a janela observada for maior que o intervalo de check-in TIPICO daquele modulo
# - senao marca INCONCLUSIVO em vez de alarme falso. Nao precisa de root/sudo para
# AMOSTRAR, mas sem root/sudo a correlacao PID<->socket de processos de outro
# usuario fica limitada (ver aviso abaixo).

COMM_VALIDATION_JSON=""
if [ "$SKIP_VALIDATE" != "true" ]; then
    echo ""
    echo "-- VALIDACAO DE COMUNICACAO REAL POR MODULO --"

    declare -A COMP_PIDS COMP_KNOWN_IPS COMP_EXPECTED_INTERVAL
    COMP_EXPECTED_INTERVAL[agent_epo]=3600
    COMP_EXPECTED_INTERVAL[edr_hx]=300
    COMP_EXPECTED_INTERVAL[dxl]=60

    get_pids() {
        local pids="" p found
        for p in "$@"; do
            found=$(pgrep -x "$p" 2>/dev/null | tr '\n' ' ')
            [ -n "$found" ] && pids="${pids}${found}"
        done
        # remove espacos extras sem usar xargs (xargs sem -r roda mesmo com entrada
        # vazia e devolve um espaco fantasma em vez de string realmente vazia)
        echo "${pids}" | sed -E 's/^[[:space:]]+//; s/[[:space:]]+$//; s/[[:space:]]+/ /g'
    }

    # mfemms/mcafee.ma incluidos tambem aqui como HIPOTESE DE TESTE (mesma suspeita
    # confirmada precisar de teste no Windows): achado em campo real que o Agente/ePO
    # da "zero hits" mesmo com GUID OK, endpoints OK, e cmdagent -c confirmando execucao
    # de verdade. Suspeita: a comunicacao real do Agente pode passar pelo processo host
    # compartilhado, nao diretamente pelo processo macmnsvc/cma/masvc - mesmo padrao ja
    # confirmado pro DXL. O match por IP conhecido do agent_epo evita contaminacao cruzada.
    AGENT_PIDS=$(get_pids macmnsvc cma masvc mfemms mcafee.ma)
    HX_PIDS=$(get_pids xclient xclientppl mvedr mfemvedr xagt)
    # BUG real achado em teste de campo (TesteBricon-Linux): "mfemms" e nome de processo
    # SO DO WINDOWS (nao existe no Linux) e "mcafee.ma" e o nome da UNIT systemd, nao do
    # processo (pgrep -x nunca bate nisso) - DXL_PIDS ficava SEMPRE vazio, toda rodada
    # reportava "processo nao encontrado" mesmo com DXL saudavel. Diferente do Windows
    # (onde mfemms e um processo host separado de verdade), no Linux nao existe
    # controlador separado - macmnsvc E o processo que hospeda o plugin DXL (confirmado
    # via doc oficial Trellix + evidencia de campo: global_process_sightings so mostra
    # macmnsvc/masvc, nunca um processo DXL proprio). Usa os mesmos PIDs reais do Agente.
    DXL_PIDS=$(get_pids macmnsvc cma masvc)

    COMP_PIDS[agent_epo]="$AGENT_PIDS"
    COMP_PIDS[edr_hx]="$HX_PIDS"
    COMP_PIDS[dxl]="$DXL_PIDS"

    all_known_ips=""
    for k in "${!EP_IPS[@]}"; do all_known_ips="${all_known_ips},${EP_IPS[$k]}"; done

    # usa o pool COMPLETO de IPs conhecidos pra todos os componentes, nao so o subconjunto
    # "oficial" de cada um - achado em teste real (Windows E Linux, confirmado 2x
    # independente, com SNI real no pcap) que o processo do Agente/ePO legitimamente
    # conecta em IPs que resolvem pra OUTRO endpoint nominal (ex: api.soc.trellix.com,
    # que a gente mapeava so pro EDR/HX) - a infraestrutura da Trellix compartilha pool
    # de IP entre "endpoints" nominalmente diferentes. Isso e seguro porque o PID ja
    # garante que o processo certo foi identificado - so o IP aceito ficava restrito
    # demais antes, dando falso-negativo.
    COMP_KNOWN_IPS[agent_epo]="$all_known_ips"
    COMP_KNOWN_IPS[edr_hx]="$all_known_ips"
    COMP_KNOWN_IPS[dxl]="$all_known_ips"

    # ---- captura de pacotes (bonus, SO EXIGE root/sudo - sempre que possivel, roda em
    # paralelo com a amostragem abaixo pra nao dobrar o tempo de espera) - mesmo recurso
    # que ja existia no Windows via pktmon, faltava o equivalente aqui via tcpdump
    VALIDATE_PCAP=""
    if { [ "$SUDO_OK" = "true" ] || [ "$CAP_OK" = "true" ]; } && [ "$TCPDUMP_OK" = "true" ]; then
        ts_pcap=$(date -u +%Y%m%d_%H%M%S)
        VALIDATE_PCAP="$OUTDIR/tcpdump_validate_all_${ts_pcap}.pcap"
        $SUDO_PREFIX timeout "$CAPTURE_SECONDS" tcpdump -U -i any port 443 or port 8883 -w "$VALIDATE_PCAP" >/dev/null 2>&1 &
        VALIDATE_PCAP_PID=$!
        echo "  (privilegio detectado - captura de pacotes rodando em paralelo com a amostragem)"
    fi

    # ---- LINHA DE BASE: snapshot ANTES de disparar o cmdagent ----
    # Sem isso, uma conexao vista logo apos o comando e ambigua - pode ter sido causada
    # pelo comando, ou pode ja existir de algum ciclo anterior. Registrar o estado ANTES
    # prova com clareza o que mudou DEPOIS - "nao tinha nada, disparei o comando,
    # apareceu" e muito mais forte que so "apareceu".
    BASELINE_CONNS=""
    SS_BASELINE=$($SUDO_PREFIX ss -tnp 2>/dev/null)
    while IFS= read -r line; do
        [ -z "$line" ] && continue
        state=$(echo "$line" | awk '{print $1}')
        remote=$(echo "$line" | awk '{print $5}')
        [ -z "$remote" ] && continue
        case "$remote" in
            *:443|*:8883) : ;;
            *) continue ;;
        esac
        IFS=',' read -ra base_ip_list <<< "$all_known_ips"
        for ip in "${base_ip_list[@]}"; do
            [ -z "$ip" ] && continue
            if echo "$remote" | grep -qF "$ip"; then
                pidinfo=$(echo "$line" | grep -oE 'pid=[0-9]+' | head -1 | cut -d= -f2)
                procname=$(echo "$line" | grep -oE '\(\("[^"]+"' | head -1 | tr -d '(("' )
                BASELINE_CONNS="${BASELINE_CONNS}${procname:-pid-$pidinfo} -> ${remote} [${state}]; "
            fi
        done
    done <<< "$SS_BASELINE"
    if [ -n "$BASELINE_CONNS" ]; then
        echo "  linha de base (ANTES do cmdagent): conexao(oes) ja existente(s) pro Trellix:"
        echo "$BASELINE_CONNS" | tr ';' '\n' | sed '/^ *$/d' | sed 's/^/    /'
    else
        echo "  linha de base (ANTES do cmdagent): nenhuma conexao existente pro Trellix no momento"
    fi

    # ---- FORCA COMUNICACAO EM TEMPO REAL (Agente/ePO) ----
    # McAfee/Trellix Agent tem CLI nativa pra forcar ASC na hora (cmdagent), em vez
    # de esperar o ciclo natural (pode ser ate 60min por padrao de fabrica).
    AGENT_FORCED="false"
    AGENT_FORCE_CHECKIN_JSON='{"triggered": false, "reason": "cmdagent nao encontrado ou agente nao presente"}'
    if [ "$AGENT_FOUND" = "true" ] || [ -n "$AGENT_PIDS" ]; then
        CMDAGENT_PATH=""
        for p in /opt/McAfee/agent/bin/cmdagent /opt/McAfee/agent/cmdagent /opt/Trellix/agent/bin/cmdagent /opt/McAfee/cma/bin/cmdagent /opt/mcafee/agent/bin/cmdagent; do
            if [ -x "$p" ]; then CMDAGENT_PATH="$p"; break; fi
        done
        if [ -n "$CMDAGENT_PATH" ]; then
            # "-c" (hifen, minusculo) e a sintaxe correta no Linux/Mac, confirmado na doc
            # oficial (docs.trellix.com/docs/trellix-agent-command-line-options) - switches
            # sao case-sensitive; no Windows o equivalente e "/c" (barra, tambem minusculo -
            # "/C" maiusculo nao e reconhecido e so imprime a ajuda, bug corrigido la)
            echo "  Forcando comunicacao imediata do Agente/ePO via $CMDAGENT_PATH -c (nao precisa esperar o ciclo de ASC)..."
            # MONITORA a saida real (stdout/stderr), nao so o exit code - achamos em campo
            # real que o switch errado (/C maiusculo no Windows) rodava com exit code 0 mas
            # so imprimia texto de AJUDA, sem forcar nada de verdade. Captura aqui tambem
            # pra pegar esse mesmo padrao de bug se a sintaxe mudar de novo no futuro.
            cmdagent_ts=$(date -u +%Y%m%d_%H%M%S)
            cmdagent_out="$OUTDIR/cmdagent_stdout_${cmdagent_ts}.txt"
            if sudo -n "$CMDAGENT_PATH" -c >"$cmdagent_out" 2>&1 || "$CMDAGENT_PATH" -c >"$cmdagent_out" 2>&1; then
                AGENT_FORCED="true"
                echo "    cmdagent -c executado"
                cmdagent_output=$(cat "$cmdagent_out" 2>/dev/null)
                [ -n "$cmdagent_output" ] && echo "    saida: $cmdagent_output"
                looks_like_help="false"
                if echo "$cmdagent_output" | grep -qiE "usage|cmdagent +[/-][a-z] +[\"\\\\]|switch|help"; then
                    looks_like_help="true"
                    echo "    ALERTA: a saida parece texto de AJUDA/USO, nao confirmacao de comunicacao real -"
                    echo "    o switch pode nao ter sido reconhecido (mesmo padrao de bug ja encontrado uma vez)."
                    echo "    O check-in pode NAO ter sido forcado de verdade."
                fi
                cmdagent_output_json=$(echo "$cmdagent_output" | tr '\n' ' ' | sed 's/"/\\"/g')
                AGENT_FORCE_CHECKIN_JSON="{\"triggered\": true, \"path\": \"$CMDAGENT_PATH\", \"stdout\": \"$cmdagent_output_json\", \"looks_like_help\": $looks_like_help}"
                # SEM sleep aqui de proposito - dormir "pra dar tempo do handshake" ANTES
                # de comecar a amostrar jogava fora exatamente a janela mais critica (logo
                # apos o comando) que a amostragem densa (0.5s) deveria estar cobrindo.
            else
                echo "    cmdagent encontrado mas falhou ao executar (pode precisar de root)"
                AGENT_FORCE_CHECKIN_JSON="{\"triggered\": false, \"path\": \"$CMDAGENT_PATH\", \"reason\": \"falhou ao executar, pode precisar de root\"}"
            fi
        else
            echo "  cmdagent nao encontrado nesta maquina - Agente/ePO vai depender do ciclo natural de ASC (~60min)"
        fi
    fi

    # ---- amostragem de conexao real ao longo do tempo ----
    # "ss -tnp" SEM root/sudo so mostra a anotacao "users:(("proc",pid=X,...))"
    # pra sockets do PROPRIO usuario que roda o script - sockets de processos de
    # OUTRO usuario (ex: o agente Trellix, que tipicamente roda como root) ficam
    # sem essa anotacao, entao o grep "pid=$pid," nunca casa e da "0 hits" mesmo
    # com trafego real rolando. Isso e limitacao de privilegio, NAO prova de
    # falha de rede - sinalizamos isso explicitamente em vez de reportar FALHA.
    PID_CORRELATION_ELEVATED="false"
    { [ "$(id -u)" = "0" ] || [ "$SUDO_OK" = "true" ]; } && PID_CORRELATION_ELEVATED="true"
    if [ "$PID_CORRELATION_ELEVATED" != "true" ]; then
        echo "  AVISO: sem root/sudo - correlacao socket<->PID de processos de outro usuario"
        echo "  (ex: agente rodando como root) pode nao ser visivel. Resultados de comunicacao"
        echo "  em tempo real abaixo podem ficar INCONCLUSIVOS em vez de confirmados."
    fi

    # CRONOGRAMA ADAPTATIVO (nao mais intervalo fixo): bem denso (0.5s) nos primeiros
    # segundos - a janela mais provavel de atividade logo apos o cmdagent forcar o
    # check-in - depois volta pro ritmo normal (3s) pro resto da janela. Evita perder
    # conexao de vida curta que passaria despercebida entre duas amostras de 3 em 3s.
    DENSE_WINDOW_SECONDS=10
    DENSE_INTERVAL=0.5
    SAMPLE_INTERVAL=3
    SCHEDULE=()
    if [ "$CAPTURE_SECONDS" -le "$DENSE_WINDOW_SECONDS" ]; then
        dense_count=$(awk -v cs="$CAPTURE_SECONDS" -v di="$DENSE_INTERVAL" 'BEGIN{printf "%d", cs/di}')
        for ((j=0; j<dense_count; j++)); do SCHEDULE+=("$DENSE_INTERVAL"); done
    else
        dense_count=$(awk -v dw="$DENSE_WINDOW_SECONDS" -v di="$DENSE_INTERVAL" 'BEGIN{printf "%d", dw/di}')
        for ((j=0; j<dense_count; j++)); do SCHEDULE+=("$DENSE_INTERVAL"); done
        remaining=$(( CAPTURE_SECONDS - DENSE_WINDOW_SECONDS ))
        normal_count=$(( remaining / SAMPLE_INTERVAL ))
        for ((j=0; j<normal_count; j++)); do SCHEDULE+=("$SAMPLE_INTERVAL"); done
    fi
    [ "${#SCHEDULE[@]}" -eq 0 ] && SCHEDULE=("$CAPTURE_SECONDS")
    NUM_SAMPLES="${#SCHEDULE[@]}"
    echo "  Monitorando conexoes reais por ${CAPTURE_SECONDS}s (amostragem adaptativa: ${DENSE_INTERVAL}s nos primeiros ${DENSE_WINDOW_SECONDS}s, depois ${SAMPLE_INTERVAL}s - $NUM_SAMPLES amostras no total)..."

    declare -A HIT_COUNT SAMPLE_COUNT DISTINCT_ENDPOINTS SYNSENT_COUNT CV_VALIDATED CV_WINDOW_SUFFICIENT CV_PRESENT
    for comp in agent_epo edr_hx dxl; do
        HIT_COUNT[$comp]=0
        SAMPLE_COUNT[$comp]=0
        DISTINCT_ENDPOINTS[$comp]=""
        SYNSENT_COUNT[$comp]=0
    done

    # VARREDURA SEM VIES: em vez de so olhar os PIDs que NOS adivinhamos pertencer a cada
    # componente, tambem olha TODA conexao do sistema pra QUALQUER IP conhecido da Trellix
    # e guarda o processo real que fez a conexao - elimina a necessidade de acertar o PID
    # certo de antemao (achado em campo real: "Agente/ePO" deu zero hits mesmo com tudo
    # confirmado OK por outros meios - sem essa varredura nao da pra saber se o processo
    # monitorado e o errado ou se e falha de verdade).
    # ($all_known_ips ja foi calculado antes, pra linha de base - reaproveitado aqui)
    GLOBAL_SIGHTINGS=""

    # RE-RESOLUCAO PERIODICA DE DNS: achado em campo real (pcap de verdade, no teste do
    # Windows) que o Agente/ePO estava se comunicando perfeitamente, so que com um IP
    # diferente do que a NOSSA resolucao de DNS (feita uma vez so, no inicio) retornou -
    # esses endpoints ficam atras de balanceador de carga com VARIOS IPs em DNS
    # round-robin, e o agente real faz sua PROPRIA resolucao de forma independente,
    # podendo pegar um IP diferente do mesmo pool. Re-resolver repetidamente durante a
    # janela acumula mais IPs do pool, tornando a comparacao robusta contra isso.
    last_dns_refresh=$(date +%s)
    dns_refresh_interval=15
    refresh_known_ips() {
        local comp epkeys_var ep h fresh
        # so os hosts REALMENTE usados pelos 3 componentes monitorados (nao os 15
        # endpoints todos) - reduz a carga de DNS repetida e o risco de atraso/travamento
        local relevant_ep_keys=(ah epo cdn cds hx_agent_msg hx edr_api edr_ui dxl dxl_mqtt)
        local relevant_hosts=""
        for ep in "${relevant_ep_keys[@]}"; do
            [ -n "${EP_HOST[$ep]:-}" ] && relevant_hosts="${relevant_hosts}${EP_HOST[$ep]}"$'\n'
        done
        for h in $(printf '%s' "$relevant_hosts" | sort -u); do
            fresh=$(resolve_all_ips "$h")
            [ -z "$fresh" ] && continue
            for ep in "${relevant_ep_keys[@]}"; do
                [ "${EP_HOST[$ep]:-}" = "$h" ] || continue
                case "$ep" in
                    ah|epo|cdn|cds) comp="agent_epo" ;;
                    hx_agent_msg|hx|edr_api|edr_ui) comp="edr_hx" ;;
                    dxl|dxl_mqtt) comp="dxl" ;;
                    *) comp="" ;;
                esac
                [ -n "$comp" ] && COMP_KNOWN_IPS[$comp]="${COMP_KNOWN_IPS[$comp]},${fresh}"
            done
            all_known_ips="${all_known_ips},${fresh}"
        done
    }

    for (( i=0; i<NUM_SAMPLES; i++ )); do
        now=$(date +%s)
        if [ $(( now - last_dns_refresh )) -ge "$dns_refresh_interval" ]; then
            last_dns_refresh=$now
            refresh_known_ips
        fi
        SS_OUT=$($SUDO_PREFIX ss -tnp 2>/dev/null)

        # pre-filtra UMA VEZ por amostra pra porta 443/8883 - achado em teste real num
        # servidor com 100+ conexoes: o loop antigo (linha x IP x componente, cada
        # comparacao chamando grep/awk em subprocesso separado) virava dezenas de
        # milhares de forks por amostra, levando 4+ minutos pra uma janela de 20s.
        # Agora: 1 grep de pre-filtro + regex nativo do bash (sem fork) por linha
        # ja filtrada, e awk so roda nas poucas linhas que realmente batem.
        ss_443=$(echo "$SS_OUT" | grep -E ':(443|8883)[[:space:]]')

        # ---- varredura sem vies: uma passada so ----
        if [ -n "$all_known_ips" ] && [ -n "$ss_443" ]; then
            ip_regex=$(echo "$all_known_ips" | tr ',' '\n' | sed '/^$/d; s/\./\\./g' | paste -sd'|' -)
            if [ -n "$ip_regex" ]; then
                while IFS= read -r line; do
                    [ -z "$line" ] && continue
                    if [[ "$line" =~ ($ip_regex):(443|8883) ]]; then
                        state=$(awk '{print $1}' <<< "$line")
                        remote=$(awk '{print $5}' <<< "$line")
                        pidinfo=""; [[ "$line" =~ pid=([0-9]+) ]] && pidinfo="${BASH_REMATCH[1]}"
                        procname=""; [[ "$line" =~ \(\(\"([^\"]+)\" ]] && procname="${BASH_REMATCH[1]}"
                        sighting="${procname:-pid-$pidinfo} -> ${remote} [${state}]"
                        case "$GLOBAL_SIGHTINGS" in
                            *"$sighting"*) : ;;
                            *) GLOBAL_SIGHTINGS="${GLOBAL_SIGHTINGS}${sighting}; " ;;
                        esac
                    fi
                done <<< "$ss_443"
            fi
        fi

        # ---- por componente: uma passada so por componente, regex de PID combinado
        # em vez de um grep separado pra cada PID individual ----
        for comp in agent_epo edr_hx dxl; do
            pids="${COMP_PIDS[$comp]}"
            [ -z "$pids" ] && continue
            SAMPLE_COUNT[$comp]=$(( SAMPLE_COUNT[$comp] + 1 ))
            known_ips="${COMP_KNOWN_IPS[$comp]}"
            [ -z "$known_ips" ] || [ -z "$ss_443" ] && continue
            matched="false"; synsent_matched="false"
            pid_regex=$(echo "$pids" | tr ' ' '\n' | sed '/^$/d' | paste -sd'|' -)
            ip_regex=$(echo "$known_ips" | tr ',' '\n' | sed '/^$/d; s/\./\\./g' | paste -sd'|' -)
            [ -z "$pid_regex" ] && continue
            [ -z "$ip_regex" ] && continue
            while IFS= read -r line; do
                [ -z "$line" ] && continue
                if [[ "$line" =~ pid=($pid_regex), ]] && [[ "$line" =~ ($ip_regex):(443|8883) ]]; then
                    matched="true"
                    state=$(awk '{print $1}' <<< "$line")
                    remote=$(awk '{print $5}' <<< "$line")
                    # SynSent preso (nao so presente por 1 instante) e prova ESPECIFICA
                    # do processo real do agente de que o SYN saiu mas o SYN-ACK nunca
                    # voltou - aponta pro caminho de VOLTA especificamente (rota
                    # assimetrica), nao pro caminho de ida
                    [ "$state" = "SYN-SENT" ] && synsent_matched="true"
                    case "${DISTINCT_ENDPOINTS[$comp]}" in
                        *"$remote"*) : ;;
                        *) DISTINCT_ENDPOINTS[$comp]="${DISTINCT_ENDPOINTS[$comp]}${remote}; " ;;
                    esac
                fi
            done <<< "$ss_443"
            [ "$matched" = "true" ] && HIT_COUNT[$comp]=$(( HIT_COUNT[$comp] + 1 ))
            [ "$synsent_matched" = "true" ] && SYNSENT_COUNT[$comp]=$(( SYNSENT_COUNT[$comp] + 1 ))
        done
        [ $i -lt $(( NUM_SAMPLES - 1 )) ] && sleep "${SCHEDULE[$i]}"
    done

    echo ""
    echo "=============================================="
    echo "   RELATORIO DE VALIDACAO DE COMUNICACAO REAL"
    echo "=============================================="
    echo "Host: $(hostname)  |  Janela monitorada: ${CAPTURE_SECONDS} segundos  |  $(date '+%d/%m/%Y %H:%M:%S')"
    echo ""

    ANY_FAILURE="false"
    ANY_INCONCLUSIVE="false"
    ANY_PRESENT="false"
    declare -A COMM_LABEL
    COMM_LABEL[agent_epo]="Agente / ePO"
    COMM_LABEL[edr_hx]="EDR / HX (XClient)"
    COMM_LABEL[dxl]="DXL Client"
    first_cv="true"
    for comp in agent_epo edr_hx dxl; do
        label="${COMM_LABEL[$comp]}"
        pids="${COMP_PIDS[$comp]}"
        expected="${COMP_EXPECTED_INTERVAL[$comp]}"
        hits="${HIT_COUNT[$comp]:-0}"
        samples="${SAMPLE_COUNT[$comp]:-0}"
        validated="false"; [ "$hits" -gt 0 ] 2>/dev/null && validated="true"
        # exige folga de 1.5x (nao so >=) - janela EXATAMENTE igual ao intervalo esperado
        # pode nao estar alinhada em fase com o ciclo real de check-in e dar "zero hits"
        # por timing, nao por falha de verdade (mesmo fix aplicado no Windows)
        window_sufficient="false"
        expected_margin=$(( expected + expected / 2 ))
        [ "$CAPTURE_SECONDS" -ge "$expected_margin" ] 2>/dev/null && window_sufficient="true"
        [ "$comp" = "agent_epo" ] && [ "$AGENT_FORCED" = "true" ] && window_sufficient="true"

        # SynSent preso em 2+ amostras (6s+) e prova direta, do processo REAL do agente,
        # de que o SYN de ida saiu mas o SYN-ACK de volta nunca chegou - sinal especifico
        # de bloqueio no caminho de VOLTA (rota assimetrica), mais preciso que so "0 hits"
        synsent_count="${SYNSENT_COUNT[$comp]:-0}"
        return_path_suspect="false"
        [ "$synsent_count" -ge 2 ] 2>/dev/null && return_path_suspect="true"

        # persiste pro resumo final (linguagem simples) depois do loop - as variaveis
        # escalares acima ficam sobrescritas a cada iteracao, precisa de array por chave
        CV_VALIDATED[$comp]="$validated"
        CV_WINDOW_SUFFICIENT[$comp]="$window_sufficient"
        CV_PRESENT[$comp]="true"

        [ "$first_cv" = "false" ] && COMM_VALIDATION_JSON="${COMM_VALIDATION_JSON},"
        first_cv="false"

        if [ -z "$pids" ]; then
            CV_PRESENT[$comp]="false"
            printf "  [%-24s] N/A          - processo nao encontrado para validar conexoes\n" "$label"
            COMM_VALIDATION_JSON="${COMM_VALIDATION_JSON}
    \"$comp\": {\"validated\": false, \"reason\": \"processo nao encontrado\"}"
            continue
        fi
        ANY_PRESENT="true"

        if [ "$return_path_suspect" = "true" ]; then
            echo "  ALERTA: $label - SYN preso em SYN-SENT por $synsent_count amostras (~$(( synsent_count * SAMPLE_INTERVAL ))s) pro destino esperado. O agente MANDOU o pedido mas o SYN-ACK de volta nunca chegou - sinal especifico de bloqueio no CAMINHO DE VOLTA (rota assimetrica), diferente de bloqueio generico de saida."
        fi

        if [ "$validated" = "true" ]; then
            printf "  [%-24s] OK           - comunicando (%s/%s amostras) -> %s\n" "$label" "$hits" "$samples" "${DISTINCT_ENDPOINTS[$comp]}"
        elif [ "$PID_CORRELATION_ELEVATED" != "true" ]; then
            # sem root/sudo nao da pra confiar no "0 hits" (ver aviso acima) - nunca
            # reporta FALHA CONFIRMADA so com base nisso, mesmo se a janela for suficiente
            ANY_INCONCLUSIVE="true"
            printf "  [%-24s] INCONCLUSIVO - 0 em %ss, mas sem root/sudo pra confirmar (socket pode ser de outro usuario). Rode com sudo pra validar de verdade\n" "$label" "$CAPTURE_SECONDS"
        elif [ "$window_sufficient" = "true" ]; then
            ANY_FAILURE="true"
            forced_note=""
            [ "$comp" = "agent_epo" ] && [ "$AGENT_FORCED" = "true" ] && forced_note=" [check-in FORCADO via cmdagent - nao dependeu do ciclo natural]"
            printf "  [%-24s] FALHA        - 0 de %s amostras em %ss - CONFIRMADO%s\n" "$label" "$samples" "$CAPTURE_SECONDS" "$forced_note"
        else
            ANY_INCONCLUSIVE="true"
            printf "  [%-24s] INCONCLUSIVO - 0 em %ss, mas intervalo esperado e ~%ss. Rode com CAPTURE_SECONDS=%s\n" "$label" "$CAPTURE_SECONDS" "$expected" "$expected"
        fi

        COMM_VALIDATION_JSON="${COMM_VALIDATION_JSON}
    \"$comp\": {\"pids\": \"$pids\", \"hit_count\": $hits, \"sample_count\": $samples, \"expected_interval_sec\": $expected, \"window_sufficient\": $window_sufficient, \"pid_correlation_elevated\": $PID_CORRELATION_ELEVATED, \"synsent_sample_count\": $synsent_count, \"return_path_suspect\": $return_path_suspect, \"validated\": $validated}"
    done

    echo ""
    echo "----------------------------------------------"
    if [ "$ANY_FAILURE" = "true" ]; then
        echo "VEREDITO: FALHA DE REDE CONFIRMADA em um ou mais modulos acima."
        echo ""
        echo "Evidencia: o processo do modulo esta rodando normalmente (sistema operacional OK),"
        echo "mas NENHUMA conexao de rede foi observada para o destino Trellix esperado durante"
        echo "uma janela MAIOR que o intervalo de check-in tipico desse modulo. Isso e consistente"
        echo "com bloqueio de rede (firewall/proxy/SSL-inspection) especifico desse(s) modulo(s)."
    fi
    if [ "$ANY_INCONCLUSIVE" = "true" ]; then
        echo ""
        echo "ATENCAO: um ou mais modulos ficaram INCONCLUSIVOS - janela curta demais pro"
        echo "intervalo de check-in esperado, OU sem privilegio pra ver a conexao real (ver"
        echo "aviso de root/sudo acima). Rode de novo com CAPTURE_SECONDS maior e/ou com sudo"
        echo "antes de tirar conclusao sobre esse(s) modulo(s)."
    fi
    if [ "$ANY_FAILURE" = "false" ] && [ "$ANY_INCONCLUSIVE" = "false" ]; then
        if [ "$ANY_PRESENT" = "false" ]; then
            echo "VEREDITO: nenhum modulo presente para validar nesta maquina."
        else
            echo "VEREDITO: TODOS OS MODULOS PRESENTES ESTAO COMUNICANDO NORMALMENTE."
            echo "Confirmado por amostragem repetida de conexao real ao longo de ${CAPTURE_SECONDS}s,"
            echo "nao apenas um teste de porta isolado."
        fi
    fi

    # reporta a varredura sem vies - MUITO util quando um componente da zero hits pelo
    # metodo normal: mostra se ALGUM processo (mesmo um que a gente nao esperava) fez
    # conexao de verdade pra algum IP conhecido da Trellix durante a janela
    echo ""
    if [ -n "$GLOBAL_SIGHTINGS" ]; then
        echo "  -- varredura sem vies (qualquer processo -> qualquer IP conhecido da Trellix) --"
        echo "$GLOBAL_SIGHTINGS" | tr ';' '\n' | sed '/^ *$/d' | sed 's/^/    /'
    else
        echo "  -- varredura sem vies: NENHUM processo do sistema conectou a nenhum IP conhecido da Trellix durante a janela --"
    fi

    # finaliza a captura de pacotes (se estava rodando) depois que a amostragem terminou
    if [ -n "$VALIDATE_PCAP_PID" ]; then
        wait "$VALIDATE_PCAP_PID" 2>/dev/null
        if [ -s "$VALIDATE_PCAP" ]; then
            echo "  >> captura de pacotes (bonus) salva: $VALIDATE_PCAP"
        else
            rm -f "$VALIDATE_PCAP" 2>/dev/null
        fi
    fi
    echo "=============================================="
fi

# JSON de saida (coleta central depois) - endpoints montados dinamicamente a partir do EP_DEFS
ENDPOINTS_JSON=""
first_ep="true"
for def in "${EP_DEFS[@]}"; do
    # 5 campos (ultimo "sni" nao usado aqui) - usar menos variaveis que campos no "read"
    # jogaria o delimitador "|" + o valor do sni dentro de $port pra entradas de 5 campos
    IFS='|' read -r key label host port sni <<< "$def"
    [ "$first_ep" = "false" ] && ENDPOINTS_JSON="${ENDPOINTS_JSON},"
    first_ep="false"
    ENDPOINTS_JSON="${ENDPOINTS_JSON}
    \"$key\": {\"label\": \"$label\", \"host\": \"$host\", \"port\": $port, \"dns_resolved\": ${EP_DNS[$key]}, \"tcp_connected\": ${EP_TCP[$key]}, \"tls_handshake_ok\": ${EP_TLS[$key]}, \"status\": \"${EP_STATUS[$key]}\", \"packet_capture\": \"${EP_CAPPATH[$key]}\"}"
done

cat > "$OUTFILE" <<EOF
{
  "hostname": "$(hostname)",
  "timestamp_utc": "$(date -u +%Y-%m-%dT%H:%M:%SZ)",
  "tenant_code": "${TENANT_CODE:-}",
  "hx_host": "$HX_HOST",
  "epo_region": "$EPO_REGION",
  "soc_region": "$SOC_REGION",
  "os_info": {"name": "$OS_NAME", "version": "$OS_VERSION", "kernel": "$KERNEL_VERSION", "init_system": "$INIT_SYSTEM"},
  "components": {
    "agent_epo": {"service_found": $AGENT_FOUND, "service_name": "$AGENT_NAME", "service_status": "$AGENT_STATUS", "process_running": $AGENT_PROC, "verdict": "$AGENT_VERDICT", "architecture": "unit systemd mcafee.ma.service, processo macmnsvc"},
    "edr_hx":    {"service_found": $HX_FOUND, "service_name": "$HX_NAME", "service_status": "$HX_STATUS", "process_running": $HX_PROC, "verdict": "$HX_VERDICT", "architecture": "unit systemd xagt.service, binario /opt/fireeye/bin/xagt -M DAEMON"},
    "dxl":       {"service_found": $DXL_FOUND, "service_name": "$DXL_NAME", "service_status": "$DXL_STATUS", "process_running": $DXL_PROC, "verdict": "$DXL_VERDICT", "architecture": "$DXL_ROLE"}
  },
  "endpoints": {${ENDPOINTS_JSON}
  },
  "comm_validation": {${COMM_VALIDATION_JSON}
  },
  "agent_force_checkin": ${AGENT_FORCE_CHECKIN_JSON},
  "agent_force_checkin_baseline": "$(echo "${BASELINE_CONNS:-}" | sed 's/"/\\"/g')",
  "global_process_sightings": "$(echo "${GLOBAL_SIGHTINGS:-}" | sed 's/"/\\"/g')",
  "disk_free_pct": ${DISK_FREE_PCT:-null},
  "disk_low": $DISK_LOW,
  "verdict": "$VERDICT"
}
EOF
echo "Resultado salvo em: $OUTFILE"

# ---------- RESUMO FINAL (linguagem simples - pra quem so quer saber se esta OK) ----------
# Tudo que foi coletado acima e tecnico e detalhado de proposito (prova auditavel). Esse
# resumo sintetiza tudo isso numa leitura rapida: qualquer pessoa (suporte, operador, nao
# so quem escreveu o script) consegue olhar isso e saber na hora se esta tudo bem ou nao,
# sem precisar ler o relatorio inteiro.
echo ""
echo "=============================================="
echo "   RESUMO (leia isto primeiro)"
echo "=============================================="
ANY_REAL_FAILURE="false"
ANY_REAL_INCONCLUSIVE="false"
for comp in agent_epo edr_hx dxl; do
    case "$comp" in
        agent_epo) label="Agente / ePO"; so_verdict="$AGENT_VERDICT"; expected="${COMP_EXPECTED_INTERVAL[agent_epo]:-3600}" ;;
        edr_hx)    label="EDR / HX";     so_verdict="$HX_VERDICT";    expected="${COMP_EXPECTED_INTERVAL[edr_hx]:-300}" ;;
        dxl)       label="DXL Client";   so_verdict="$DXL_VERDICT";   expected="${COMP_EXPECTED_INTERVAL[dxl]:-60}" ;;
    esac
    present="${CV_PRESENT[$comp]:-}"
    validated="${CV_VALIDATED[$comp]:-}"
    window_ok="${CV_WINDOW_SUFFICIENT[$comp]:-}"

    if [ "$so_verdict" != "OK" ] && [ -n "$so_verdict" ]; then
        printf "  [FALHA]        %-14s - problema no SISTEMA: %s\n" "$label" "$so_verdict"
        ANY_REAL_FAILURE="true"
    elif [ "$present" = "false" ]; then
        printf "  [N/A]          %-14s - nao instalado nesta maquina\n" "$label"
    elif [ "$validated" = "true" ]; then
        printf "  [OK]           %-14s - comunicando normalmente com a nuvem Trellix (confirmado agora, nao so configuracao)\n" "$label"
    elif [ "$present" = "true" ] && [ "$window_ok" = "true" ]; then
        ANY_REAL_FAILURE="true"
        printf "  [FALHA]        %-14s - SEM comunicacao real confirmada em %ss\n" "$label" "$CAPTURE_SECONDS"
    elif [ "$present" = "true" ]; then
        ANY_REAL_INCONCLUSIVE="true"
        printf "  [INCOMPLETO]   %-14s - janela de teste curta demais, rode de novo com CAPTURE_SECONDS=%s\n" "$label" "$expected"
    else
        printf "  [?]            %-14s - nao avaliado (validacao de comunicacao desligada ou pulada)\n" "$label"
    fi
done
echo ""
if [ "$ANY_REAL_FAILURE" = "true" ]; then
    echo "VEREDITO FINAL: PROBLEMA CONFIRMADO em um ou mais modulos acima. Isso NAO e suposicao -"
    echo "e baseado em amostragem real de conexao, nao so teste de porta. Ver os detalhes tecnicos"
    echo "no relatorio completo acima (pcap/traceroute anexados quando disponivel)."
elif [ "$ANY_REAL_INCONCLUSIVE" = "true" ]; then
    echo "VEREDITO FINAL: TESTE INCOMPLETO - um ou mais modulos precisam de janela maior antes de"
    echo "dar veredito definitivo. Rode de novo com CAPTURE_SECONDS maior conforme sugerido acima."
else
    echo "VEREDITO FINAL: TUDO OK. Nenhuma acao necessaria."
fi
echo "=============================================="
