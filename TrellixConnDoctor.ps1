<#
.SYNOPSIS
Diagnostico de comunicacao do agente Trellix/McAfee ePO SaaS (Agente, EDR/HX, DXL)
- roda local na maquina afetada, sem instalar nada, sem precisar de admin para o
nucleo da checagem.

.DESCRIPTION
Cobre os 3 componentes locais tipicos de um endpoint Trellix (Agente/ePO, EDR/HX,
DXL Client) e os endpoints de nuvem documentados oficialmente pela Trellix:
- KB 000010077 "Ports and URLs needed for Trellix ePolicy Orchestrator - SaaS
  communication through firewalls"
- EDRF "Network ports and URL allow list" (Endpoint Detection and Response with
  Forensics)

Separa falha de SISTEMA OPERACIONAL (servico parado, disco cheio, bloqueio local)
de falha de REDE (DNS, TCP, TLS, proxy) - por componente e por endpoint. Depois
vai um passo alem: valida COMUNICACAO REAL, correlacionando o processo de cada
componente com suas conexoes de rede ATIVAS ao longo de uma janela de tempo, em
vez de so testar se a porta abre. Isso cobre o cenario mais comum e mais dificil
de provar: o agente esta instalado, o servico esta rodando, a porta/TLS respondem
- mas o canal especifico de telemetria nunca efetivamente comunica (bloqueio de
rede seletivo, proxy/SSL-inspection interceptando so aquele destino, etc).

Inclui dois endpoints que NAO estao em nenhuma documentacao oficial da Trellix,
descobertos de forma empirica analisando captura de pacote real de um agente
saudavel (tshark, filtrando por SNI de TLS): o canal real de mensageria do agente
HX (host "<tenant>-hx-agent-1.hex01.apps.xdr.trellix.com", SNI "agentMSG.<...>" e
"sfServer.<...>") e o endpoint de reputacao de arquivo sob demanda AMCore/GTI
("amcore-ens.rest.gti.trellix.com"). O primeiro usa certificado de PKI propria da
Trellix/FireEye (nao fecha cadeia com CA publica por design - tratado como OK, nao
como falha de rede); o segundo usa certificado publico normal.

Deteccao automatica de tenant: le arquivos de config/log do proprio agente ja
instalado (funciona mesmo em maquina de teste fora do dominio, contanto que o
sensor esteja instalado) procurando o padrao de codigo de tenant Trellix SaaS
("hex" + 6 caracteres alfanumericos - ex: hexabc123). Nao depende de nenhuma
lista pre-cadastrada de clientes - funciona em qualquer tenant Trellix do mundo.
Se nao achar nada, passe -TenantCode ou -HXHost manualmente.

Validacao de comunicacao REAL por modulo (ligada por padrao, nao precisa de
parametro nenhum): acha o processo de cada componente presente, monitora as
conexoes de rede ativas dele por -CaptureSeconds (padrao 60s, amostragem
repetida pra pegar o check-in periodico de verdade - nao precisa de admin) e
gera um relatorio final claro OK/FALHA/INCONCLUSIVO por modulo, calibrado pelo
intervalo de check-in tipico de cada um (Agente/ePO ~60min por padrao de fabrica,
EDR mais frequente, DXL quase continuo) para nao gerar falso alarme por janela
curta. Com Administrador, soma captura de pacotes (pcap) como bonus.

.PARAMETER TenantCode
Codigo do tenant Trellix SaaS (ex: hexabc123). Se nao passado, o script tenta
detectar automaticamente a partir dos arquivos do agente ja instalado.

.PARAMETER HXHost
Forca o host do console HX do tenant manualmente (sobrepõe deteccao automatica
e -TenantCode).

.EXAMPLE
.\TrellixConnDoctor.ps1
Comando principal - auto-detecta o tenant, valida tudo, ~60s.

.EXAMPLE
.\TrellixConnDoctor.ps1 -TenantCode hexabc123
Forca um tenant especifico quando a deteccao automatica nao achar nada.

.EXAMPLE
.\TrellixConnDoctor.ps1 -Region eu001 -SocRegion eu-central-1
Forca regiao Frankfurt (regioes: usw001 EUA-padrao, sgp001 Singapura, eu001
Frankfurt, au001 Sydney, ind001 India, ca001 Canada; SocRegion: "" US-West
padrao, ou us-east-1, eu-central-1, ap-southeast-2, ca-central-1, ap-south-1 -
descubra a sua clicando com botao direito no icone do agente -> About).

.EXAMPLE
.\TrellixConnDoctor.ps1 -CaptureSeconds 300
Monitora comunicacao real por mais tempo (util para o modulo Agente/ePO, que
por padrao de fabrica so faz check-in a cada ~60min).

.EXAMPLE
.\TrellixConnDoctor.ps1 -SkipValidateComm
Pula a validacao de comunicacao real, roda so o basico (SO + endpoints), mais
rapido.

.NOTES
Projeto: TrellixConnDoctor
Autoria: Claudio Silva (dev), com apoio de Chrystian Lopes (Crico) e Rodrigo Leite (Milk) - https://github.com/resenhacyber
Licenca: MIT - ver LICENSE
Saida: console + JSON em $OutDir (padrao C:\ProgramData\trellix_diag\).
#>

param(
    [string]$TenantCode,
    [string]$HXHost,
    [int]$HXPort = 443,
    [string]$Region = "usw001",
    [string]$SocRegion = "",
    [string]$OutDir = "C:\ProgramData\trellix_diag",
    [bool]$ValidateComm = $true,   # ligado por padrao - roda sozinho sem precisar de parametro
    [int]$CaptureSeconds = 60,
    [switch]$SkipValidateComm      # use isso se quiser rodar SEM a validacao (mais rapido)
)
if ($SkipValidateComm) { $ValidateComm = $false }

# ---------- EXIGE ADMINISTRADOR ----------
# Sem Administrador, a validacao de comunicacao real fica parcial (Get-NetTCPConnection
# funciona sem admin, mas a captura de pacotes via pktmon nao). Pra garantir resultado
# completo e sem ambiguidade em todo teste, exigimos Administrador - sem isso o script
# para aqui com instrucao clara, em vez de rodar parcial e confundir o operador.
$script:IsAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

# SO consulta AAAA se a maquina realmente tiver rota IPv6 padrao utilizavel - achado em
# teste real no Linux (servidor sem rota IPv6 nenhuma) que cada consulta AAAA demorava
# perto do teto do timeout antes de desistir, e com 15 endpoints x 2 consultas isso
# sozinho explicava ~60s de atraso. Mesma defesa aplicada aqui preventivamente.
$script:HasIPv6 = [bool](Get-NetRoute -DestinationPrefix "::/0" -ErrorAction SilentlyContinue)
if (-not $script:IsAdmin) {
    Write-Host "ERRO: este script precisa rodar como Administrador para garantir resultado completo (captura de pacotes via pktmon)." -ForegroundColor Red
    Write-Host "Abra o PowerShell como Administrador e rode de novo." -ForegroundColor Red
    exit 1
}

# ---------- 0. DETECCAO AUTOMATICA DE TENANT ----------
# O agente ja instalado PRECISA saber pra qual servidor se conectar - isso fica
# gravado em arquivo local de config/log, mesmo numa maquina de teste isolada
# (sem dominio). Em vez de depender de uma lista fixa de clientes conhecidos,
# procuramos o PADRAO generico de codigo de tenant Trellix SaaS: "hex" seguido
# de 6 caracteres alfanumericos (ex: hexabc123, hexxyz789, hexabc123...) - esse
# padrao e consistente em qualquer tenant Trellix SaaS do mundo, nao so nos
# ambientes que a gente ja viu.

$detectMethod = $null
# ancorado em "-hx-" logo depois do codigo (ex: "hexkfc402-hx-webui-1") - achado em
# teste de campo real que o padrao solto "hex"+6 chars sem esse contexto pega falso-
# positivo em hash/GUID aleatorio que por coincidencia comeca com "hex" em log/config
$TENANT_CODE_PATTERN = 'hex[a-z0-9]{6}(?=-hx-)'

if (-not $TenantCode) {
    $agentSearchRoots = @(
        "C:\Program Files\FireEye", "C:\Program Files (x86)\FireEye",
        "C:\Program Files\Trellix", "C:\Program Files (x86)\Trellix",
        "C:\Program Files\McAfee", "C:\Program Files (x86)\McAfee",
        "C:\ProgramData\FireEye", "C:\ProgramData\Trellix", "C:\ProgramData\McAfee"
    ) | Where-Object { Test-Path $_ }

    foreach ($root in $agentSearchRoots) {
        $files = Get-ChildItem -Path $root -Recurse -File -ErrorAction SilentlyContinue -Include *.conf,*.cfg,*.xml,*.yaml,*.yml,*.ini,*.json,*.log,*.txt |
            Select-Object -First 500
        foreach ($f in $files) {
            $content = Get-Content -Path $f.FullName -Raw -ErrorAction SilentlyContinue
            if (-not $content) { continue }
            $m = [regex]::Match($content, $TENANT_CODE_PATTERN, 'IgnoreCase')
            if ($m.Success) {
                $TenantCode = $m.Value.ToLower()
                $detectMethod = "config local ($($f.FullName))"
                break
            }
        }
        if ($TenantCode) { break }
    }
}

if ($TenantCode) {
    if (-not $detectMethod) { $detectMethod = "parametro -TenantCode" }
    Write-Host "Tenant detectado: $TenantCode (via $detectMethod)"
    if (-not $HXHost) { $HXHost = "$TenantCode-hx-webui-1.hex01.apps.xdr.trellix.com" }
    $HXAgentHost = "$TenantCode-hx-agent-1.hex01.apps.xdr.trellix.com"
} else {
    Write-Host "Tenant NAO detectado automaticamente (nenhum agente Trellix/McAfee/FireEye reconhecido nesta maquina)."
    Write-Host "Passe -TenantCode <codigo> ou -HXHost <host> manualmente para testar os endpoints por-tenant (HX/agentMSG)."
    Write-Host "Os endpoints GERAIS (IAM, Agent Handler, Repository, DXL Broker, etc) sao testados normalmente mesmo sem tenant."
    $HXAgentHost = $null
}

# ---------- 0b. DETECCAO AUTOMATICA DE REGIAO ----------
# Achado em teste de campo real (pcap real no Linux): a regiao real do Agent Handler
# usado pelo agente era "usw005", nao "usw001" (nosso default fixo) - sao pools de IP
# totalmente diferentes, nao round-robin da mesma regiao. Sem isso, boa parte dos
# endpoints "gerais" seria testada contra a regiao ERRADA pro tenant. So detecta se o
# operador nao passou -Region explicitamente (PSBoundParameters distingue isso do
# valor padrao do parametro).
if (-not $PSBoundParameters.ContainsKey('Region')) {
    $REGION_PATTERN = '(usw|eu|sgp|au|ind|ca)[0-9]{3}\.manage\.trellix\.com'
    $regionSearchRoots = @(
        "C:\Program Files\FireEye", "C:\Program Files (x86)\FireEye",
        "C:\Program Files\Trellix", "C:\Program Files (x86)\Trellix",
        "C:\Program Files\McAfee", "C:\Program Files (x86)\McAfee",
        "C:\ProgramData\FireEye", "C:\ProgramData\Trellix", "C:\ProgramData\McAfee"
    ) | Where-Object { Test-Path $_ }
    $regionFound = $false
    foreach ($root in $regionSearchRoots) {
        $files = Get-ChildItem -Path $root -Recurse -File -ErrorAction SilentlyContinue -Include *.conf,*.cfg,*.xml,*.yaml,*.yml,*.ini,*.json,*.log,*.txt |
            Select-Object -First 500
        foreach ($f in $files) {
            $content = Get-Content -Path $f.FullName -Raw -ErrorAction SilentlyContinue
            if (-not $content) { continue }
            $m = [regex]::Match($content, $REGION_PATTERN, 'IgnoreCase')
            if ($m.Success) {
                $Region = ($m.Value -replace '\.manage\.trellix\.com$', '').ToLower()
                Write-Host "Regiao detectada: $Region (via config local: $($f.FullName))"
                $regionFound = $true
                break
            }
        }
        if ($regionFound) { break }
    }
}

# Direct2Cloud usa nomenclatura AWS separada da dos demais componentes (so 3 regioes)
$D2CRegionMap = @{ usw = "us-west-2"; eu = "eu-central-1"; sgp = "ap-southeast-1" }
$regionPrefix = ($Region -replace '\d+$', '')
$d2cRegion = if ($D2CRegionMap.ContainsKey($regionPrefix)) { $D2CRegionMap[$regionPrefix] } else { "us-west-2" }

# EDR/SOC workspace - dominio muda conforme a regiao (vazio = US-West, sem sufixo)
$socSuffix = if ($SocRegion) { ".$SocRegion" } else { "" }

Write-Host "=== TrellixConnDoctor.ps1 ===" -ForegroundColor Cyan

$ErrorActionPreference = "SilentlyContinue"

try {
    New-Item -ItemType Directory -Path $OutDir -Force -ErrorAction Stop | Out-Null
} catch {
    $OutDir = Join-Path $env:TEMP "trellix_diag"
    New-Item -ItemType Directory -Path $OutDir -Force | Out-Null
}

# ---------- DETECCAO DE SISTEMA OPERACIONAL ----------
# Versao/build do Windows influencia direto como os 3 componentes rodam (nome de
# servico, disponibilidade do pktmon) - sem isso o operador nao sabe se um servico
# "nao encontrado" e porque o agente nao esta instalado, ou porque essa versao usa
# nomenclatura diferente da esperada.
$osInfo = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction SilentlyContinue
$script:OsCaption = if ($osInfo) { $osInfo.Caption } else { "desconhecido" }
$script:OsVersion = if ($osInfo) { $osInfo.Version } else { "" }
$script:OsBuild   = if ($osInfo) { $osInfo.BuildNumber } else { "" }
$script:PsVersion = $PSVersionTable.PSVersion.ToString()

$result = [ordered]@{
    hostname      = $env:COMPUTERNAME
    timestamp_utc = (Get-Date).ToUniversalTime().ToString("o")
    tenant_code   = $TenantCode
    hx_host       = $HXHost
    os_info       = [ordered]@{ caption = $script:OsCaption; version = $script:OsVersion; build = $script:OsBuild; powershell_version = $script:PsVersion }
    components    = [ordered]@{}
    endpoints     = [ordered]@{}
    verdict       = ""
}

# ---------- 1. COMPONENTES LOCAIS (servico/processo por produto Trellix) ----------

$COMPONENTES = @(
    @{ key = "agent_epo"; label = "Agente / ePO";  svc = @("McAfeeFramework","masvc","macmnsvc","mfemms"); proc = @("macmnsvc","masvc"); files = @() }
    @{ key = "edr_hx";    label = "EDR / HX (XClient)"; svc = @("mfemvedr","xagt","FireEye Endpoint Agent","Trellix Endpoint Agent","TrellixAgent","FEXAgt"); proc = @("xclient","xclientppl","mfemvedr","xagt","xagt_proxy"); files = @() }
    # DXL nao roda como processo/servico proprio - e um plugin DLL carregado dentro do mfemms
    # (Trellix Service Controller). Deteccao e por arquivo instalado em disco.
    @{ key = "dxl";       label = "DXL Client";       svc = @("dxlclient","McAfeeDXLClient","TrellixDXLClient"); proc = @("dxlclient"); files = @(
        "C:\Program Files\McAfee\Data_Exchange_Layer",
        "C:\Program Files (x86)\McAfee\Data_Exchange_Layer",
        "C:\Program Files\Trellix\Data Exchange Layer",
        "C:\Program Files (x86)\Trellix\Data Exchange Layer"
    ) }
)

foreach ($c in $COMPONENTES) {
    $svc = $null
    foreach ($n in $c.svc) {
        $s = Get-Service -Name $n -ErrorAction SilentlyContinue
        if ($s) { $svc = $s; break }
    }
    $procRunning = $false
    $procNameFound = $null
    foreach ($p in $c.proc) {
        if (Get-Process -Name $p -ErrorAction SilentlyContinue) { $procRunning = $true; $procNameFound = $p; break }
    }
    $fileFound = $null
    foreach ($f in $c.files) {
        if (Test-Path $f) { $fileFound = $f; break }
    }
    # alguns componentes (ex: XClient/EDR) rodam como processo lancado por outro servico
    # (mfemms), sem registro proprio no Service Manager do Windows - processo rodando
    # ja basta para considerar o componente presente e funcional.
    # outros (ex: DXL) sao plugin DLL carregado dentro do mfemms, sem processo/servico
    # proprio nenhum - arquivo instalado em disco e a unica evidencia possivel.
    $comp = [ordered]@{
        label            = $c.label
        service_found    = [bool]$svc
        service_name     = if ($svc) { $svc.Name } else { $null }
        service_status   = if ($svc) { $svc.Status.ToString() } else { $null }
        service_starttype = if ($svc) { $svc.StartType.ToString() } else { $null }
        process_running  = $procRunning
        process_name     = $procNameFound
        file_found       = $fileFound
        present           = ([bool]$svc) -or $procRunning -or ([bool]$fileFound)
    }
    $result.components[$c.key] = $comp
}

# disco cheio trava qualquer agente silenciosamente - checagem unica, vale pra todos componentes
$sysDrive = $env:SystemDrive.TrimEnd(':')
$drv = Get-PSDrive -Name $sysDrive -ErrorAction SilentlyContinue
if ($drv) {
    $freePct = [math]::Round(($drv.Free / ($drv.Free + $drv.Used)) * 100, 1)
    $result.disk_free_pct = $freePct
    $result.disk_low      = ($freePct -lt 10)
}

# skew de relogio quebra validacao TLS silenciosamente para qualquer componente
$w32tm = (w32tm /query /status 2>$null)
$result.time_sync_raw = ($w32tm -join " | ")

# eventos de erro recentes (48h) de qualquer componente Trellix/McAfee/FireEye
$since = (Get-Date).AddHours(-48)
$evts = Get-WinEvent -FilterHashtable @{LogName='Application'; StartTime=$since} -ErrorAction SilentlyContinue |
    Where-Object { $_.ProviderName -match 'xagt|FireEye|Trellix|McAfee|masvc|macmnsvc' -and $_.LevelDisplayName -in @('Error','Critical') }
$result.recent_agent_errors = @($evts | Select-Object -First 15 | ForEach-Object {
    [ordered]@{
        time     = $_.TimeCreated.ToString("o")
        provider = $_.ProviderName
        id       = $_.Id
        message  = $_.Message.Substring(0, [Math]::Min(200, $_.Message.Length))
    }
})

# ---------- 1c. IDENTIDADE E SAUDE DO PROPRIO AGENTE (nao so rede) ----------
# Achado real num incidente de campo (MTE): rede 100% saudavel, mas o log local do
# agente mostrava "Agent GUID is N/A" - agente ficava invisivel pro lado da nuvem
# mesmo com conectividade perfeita. So testar rede nao pega esse tipo de falha.
$result.agent_identity = [ordered]@{}

# versao instalada - primeira pergunta de qualquer time de suporte
try {
    $installed = Get-CimInstance Win32_Product -ErrorAction Stop | Where-Object { $_.Name -match 'Trellix|McAfee|FireEye' }
    $result.agent_identity.installed_products = @($installed | ForEach-Object { [ordered]@{ name = $_.Name; version = $_.Version; install_date = $_.InstallDate } })
} catch {
    $result.agent_identity.installed_products_error = $_.Exception.Message
}

# fallback: lista de produtos instalados como 3o sinal de presenca (alem de
# servico/processo/arquivo) - mesmo tipo de gap achado e corrigido no Linux, onde o
# pacote "mfedx" aparecia instalado mas nem servico, processo ou caminho de arquivo
# conhecido batia. Nao reconsultamos Win32_Product aqui (e lento) - reaproveita o
# resultado que acabamos de coletar acima.
if ($result.agent_identity.installed_products -and -not $result.components['dxl'].present) {
    # regex alargado (mesmo ajuste aplicado no Linux): "Data Exchange Layer" sozinho
    # perdia qualquer produto cujo nome de exibicao use so "DXL" (ex: "McAfee DXL Client").
    $dxlProduct = $result.agent_identity.installed_products | Where-Object { $_.name -match 'Data Exchange Layer|DXL' } | Select-Object -First 1
    if ($dxlProduct) {
        $result.components['dxl'].present = $true
        $result.components['dxl'].file_found = "(produto instalado: $($dxlProduct.name) $($dxlProduct.version))"
    }
}

# GUID do agente - caminhos de registro candidatos. AINDA NAO CONFIRMADO
# empiricamente em campo nesta versao/instalacao especifica (diferente do restante
# do script, que foi validado contra maquina real) - se nao achar em nenhum
# caminho, reporta honestamente "nao verificado", NUNCA assume que e falha.
$guidCandidates = @(
    "HKLM:\SOFTWARE\Network Associates\ePolicy Orchestrator\Agent",
    "HKLM:\SOFTWARE\WOW6432Node\Network Associates\ePolicy Orchestrator\Agent",
    "HKLM:\SOFTWARE\McAfee\Agent",
    "HKLM:\SOFTWARE\WOW6432Node\McAfee\Agent",
    "HKLM:\SOFTWARE\Trellix\Agent",
    "HKLM:\SOFTWARE\WOW6432Node\Trellix\Agent"
)
$agentGuid = $null
$guidSource = $null
foreach ($path in $guidCandidates) {
    if (Test-Path $path) {
        $props = Get-ItemProperty -Path $path -ErrorAction SilentlyContinue
        $guidProp = $props.PSObject.Properties | Where-Object { $_.Name -match 'GUID' -and $_.Value } | Select-Object -First 1
        if ($guidProp) {
            $agentGuid = $guidProp.Value
            $guidSource = "$path\$($guidProp.Name)"
            break
        }
    }
}
if ($agentGuid) {
    $result.agent_identity.guid        = $agentGuid
    $result.agent_identity.guid_source = $guidSource
    $result.agent_identity.guid_status = "OK - GUID encontrado"
} else {
    $result.agent_identity.guid_status = "NAO VERIFICADO - GUID nao encontrado nos caminhos de registro conhecidos (ainda nao confirmado empiricamente em campo pra esta versao/instalacao - NAO significa falha, so que nao sabemos o caminho certo nesta maquina)"
}

# certificados locais do agente - informativo. NAO confirmamos semanticamente qual
# certificado especifico e usado pra autenticacao mutua com a nuvem, so reportamos
# o que existe e sua validade, pra apoiar investigacao manual se precisar
$certSearchRoots = @("C:\ProgramData\McAfee\Agent", "C:\ProgramData\Trellix\Agent", "C:\Program Files\McAfee\Agent", "C:\Program Files\Trellix\Agent") | Where-Object { Test-Path $_ }
$foundCerts = @()
foreach ($root in $certSearchRoots) {
    $certFiles = Get-ChildItem -Path $root -Recurse -Include *.pem,*.crt,*.cer,*.p12,*.pfx -ErrorAction SilentlyContinue | Select-Object -First 10
    foreach ($cf in $certFiles) {
        try {
            $cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($cf.FullName)
            $foundCerts += [ordered]@{ path = $cf.FullName; subject = $cert.Subject; not_after = $cert.NotAfter.ToString("o"); expired = ($cert.NotAfter -lt (Get-Date)) }
        } catch {}
    }
}
if ($foundCerts) { $result.agent_identity.local_certs = $foundCerts }

# ultima atividade registrada nos proprios logs do agente - complementa a amostragem
# ao vivo de 60s (-ValidateComm) com o historico que o agente ja guarda sozinho
$logSearchRoots = @("C:\ProgramData\McAfee\Agent\logs", "C:\ProgramData\Trellix\Agent\logs") | Where-Object { Test-Path $_ }
$mostRecentLog = $null
foreach ($root in $logSearchRoots) {
    $f = Get-ChildItem -Path $root -Filter "*.log" -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 1
    if ($f -and (-not $mostRecentLog -or $f.LastWriteTime -gt $mostRecentLog.LastWriteTime)) { $mostRecentLog = $f }
}
if ($mostRecentLog) {
    $result.agent_identity.most_recent_log = [ordered]@{ path = $mostRecentLog.FullName; last_modified = $mostRecentLog.LastWriteTime.ToString("o") }
}

# ---------- 1b. CAPTURA DE PACOTES (so quando um endpoint falha - evidencia p/ Wireshark) ----------
# ($script:IsAdmin ja foi checado e exigido no topo do script)

$script:PktmonAvailable = [bool](Get-Command pktmon -ErrorAction SilentlyContinue)

function Invoke-FailureCapture {
    param([string]$TargetHost, [int]$TargetPort, [string]$Label, [string]$CaptureDir)

    if (-not $script:IsAdmin) {
        return @{ captured = $false; reason = "requer execucao como Administrador para captura de pacotes (pktmon)" }
    }
    if (-not $script:PktmonAvailable) {
        return @{ captured = $false; reason = "pktmon nao disponivel neste Windows (requer Win10 1809+ / Server 2019+)" }
    }

    $ts = Get-Date -Format yyyyMMdd_HHmmss
    $etl    = Join-Path $CaptureDir "pktmon_${Label}_$ts.etl"
    $pcapng = Join-Path $CaptureDir "pktmon_${Label}_$ts.pcapng"

    try {
        pktmon filter remove 2>&1 | Out-Null
        pktmon filter add -p $TargetPort 2>&1 | Out-Null
        # --pkt-size 0 = pacote completo sempre (doc oficial do pktmon). Achado em pcap
        # real (Leite): com o valor anterior (256), o ClientHello TLS pros IPs do pool
        # compartilhado vinha cortado antes da extensao SNI (pacote real de 1621 bytes,
        # so 256 capturados) - justamente a prova que mais importa pra esse projeto.
        # tcpdump no Linux ja captura completo por padrao; isso alinha os dois lados.
        pktmon start --capture --pkt-size 0 -f $etl 2>&1 | Out-Null
        Start-Sleep -Milliseconds 500
        # gera trafego real durante a janela de captura (reproduz a falha)
        1..3 | ForEach-Object {
            Test-NetConnection -ComputerName $TargetHost -Port $TargetPort -WarningAction SilentlyContinue | Out-Null
            Start-Sleep -Milliseconds 700
        }
        Start-Sleep -Seconds 2
        pktmon stop 2>&1 | Out-Null
        pktmon filter remove 2>&1 | Out-Null

        if (Test-Path $etl) {
            Remove-Item $pcapng -ErrorAction SilentlyContinue
            pktmon etl2pcap $etl -o $pcapng 2>&1 | Out-Null
            $captured = Test-Path $pcapng
            return @{ captured = $captured; pcapng_path = if ($captured) { $pcapng } else { $null }; etl_path = $etl }
        } else {
            return @{ captured = $false; reason = "arquivo .etl nao foi gerado" }
        }
    } catch {
        return @{ captured = $false; reason = $_.Exception.Message }
    }
}

# ---------- 2. ENDPOINTS DE NUVEM TRELLIX (KB 000010077 + EDRF URL allow list + HX do tenant) ----------

$ENDPOINTS = @(
    @{ key = "trellix_iam";      label = "Trellix IAM (Common Services)";                 host = "iam.cloud.trellix.com";             port = 443 }
    @{ key = "iam_registration"; label = "IAM Registration Service";                       host = "iam-rs.cloud.trellix.com";          port = 443 }
    @{ key = "content_endpoint"; label = "Content Endpoint (CCS)";                         host = "content.endpoint.ccs-trellix.com";  port = 443 }
    @{ key = "epo_saas";         label = "ePO SaaS REST API";                              host = "api.manage.trellix.com";            port = 443 }
    @{ key = "direct2cloud";     label = "Direct2Cloud";                                   host = "d2c-$d2cRegion.manage.trellix.com"; port = 443 }
    @{ key = "agent_handler";    label = "Agent Handler (TA->Agent Handler) - CRITICO";    host = "ah-$Region.manage.trellix.com";     port = 443 }
    @{ key = "repository";       label = "Repository/CDN (TA->Repository, policy/DAT)";   host = "cdn-$Region.manage.trellix.com";    port = 443 }
    @{ key = "dxl_broker";       label = "DXL Broker (HTTPS)";                             host = "dxl-$Region.manage.trellix.com";    port = 443 }
    @{ key = "dxl_broker_mqtt";  label = "DXL Broker (MQTT)";                              host = "dxl-$Region.manage.trellix.com";    port = 8883 }
    @{ key = "cds";              label = "Cloud Directory Service (AD Connector)";        host = "cds-$Region.manage.trellix.com";    port = 443 }
    @{ key = "xdr_console";      label = "XDR Trellix Console";                            host = "xdr.trellix.com";                   port = 443 }
    @{ key = "edr_workspace_ui"; label = "EDR Workspace UI";                               host = "ui.soc$socSuffix.trellix.com";      port = 443 }
    @{ key = "edr_workspace_api"; label = "EDR Workspace API (databus/produce) - CRITICO - upload de trace/snapshot do xagt"; host = "api.soc$socSuffix.trellix.com"; port = 443 }
    @{ key = "amcore_gti";       label = "AMCore/GTI (reputacao de arquivo sob demanda) - nao documentado oficialmente, confirmado via captura de pacotes"; host = "amcore-ens.rest.gti.trellix.com"; port = 443 }
)
if ($HXHost) {
    $ENDPOINTS += @{ key = "hx_tenant"; label = "HX do tenant (EDR, console por tenant)"; host = $HXHost; port = $HXPort }
}
if ($HXAgentHost) {
    $ENDPOINTS += @{ key = "hx_agent_msg"; label = "HX Agent Message Bus (agentMSG) - CRITICO - nao documentado oficialmente, canal real confirmado via captura de pacotes"; host = $HXAgentHost; port = 443; sni = "agentMSG.$HXAgentHost" }
}

# GTI (reputacao de arquivo/IP) - o Trellix Agent so faz resolucao DNS, nao mantem conexao
$GTI_HOSTS = @("tie.gti.trellix.com", "tieserver.rest.gti.trellix.com")
$result.gti_dns = [ordered]@{}
foreach ($gh in $GTI_HOSTS) {
    try {
        $d = Resolve-DnsName -Name $gh -ErrorAction Stop
        $result.gti_dns[$gh] = @{ resolved = $true; ips = @($d | Where-Object { $_.IPAddress } | Select-Object -ExpandProperty IPAddress) }
    } catch {
        $result.gti_dns[$gh] = @{ resolved = $false; error = $_.Exception.Message }
    }
}

# IPv6 "ligado mas sem rota de verdade" (comum em rede corporativa com firewall
# derrubando pacote v6 sem responder) trava conexao por muito mais tempo que o
# esperado antes de desistir - TcpClient.Connect(hostname, porta) nao tem fallback
# automatico tipo Happy Eyeballs (RFC 8305). Resolvemos o IP explicitamente, preferimos
# IPv4, e conectamos pelo IP direto (nao mais pelo hostname) - isso tira a ambiguidade
# de qual familia o SO tentaria primeiro. Timeout explicito curto e a segunda camada de
# protecao, pra qualquer bloqueio silencioso (blackhole) nao travar o script inteiro.
function Get-PreferredIP {
    param([string[]]$Ips)
    if (-not $Ips) { return $null }
    $v4 = $Ips | Where-Object { ([System.Net.IPAddress]::TryParse($_, [ref]$null)) -and ([System.Net.IPAddress]::Parse($_).AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork) } | Select-Object -First 1
    if ($v4) { return $v4 }
    return $Ips | Select-Object -First 1
}

function Connect-TcpWithTimeout {
    param([string]$IpOrHost, [int]$Port, [int]$TimeoutMs = 5000)
    # classifica o tipo de falha, nao so "conectou ou nao": timeout (pacote sumiu no
    # caminho - bloqueio silencioso/blackhole, tipico de firewall dropando sem avisar)
    # e bem diferente de RST (alguem respondeu ativamente recusando) e de unreachable
    # (sem rota pro destino) - cada um aponta pra uma causa raiz diferente
    $client = New-Object System.Net.Sockets.TcpClient
    try {
        $iar = $client.BeginConnect($IpOrHost, $Port, $null, $null)
        $completed = $iar.AsyncWaitHandle.WaitOne($TimeoutMs)
        if (-not $completed) {
            # genuino timeout - operacao ainda pendente apos esperar, ninguem respondeu
            $client.Close()
            return $null, "timeout apos ${TimeoutMs}ms conectando em ${IpOrHost}:${Port}", "timeout"
        }
        # completou dentro do prazo - pode ter sido sucesso OU falha rapida (ex: RST) -
        # SEMPRE chama EndConnect pra saber qual dos dois foi de verdade (achado em teste:
        # WaitOne retorna true pra conexao recusada rapido tambem, nao so pra sucesso -
        # sem chamar EndConnect aqui, RST era classificado errado como "timeout")
        $client.EndConnect($iar)
        return $client, $null, $null
    } catch {
        $client.Close()
        $category = "other"
        $inner = $_.Exception.InnerException
        if ($inner -is [System.Net.Sockets.SocketException]) {
            $category = switch ($inner.SocketErrorCode) {
                "ConnectionRefused" { "rst" }
                "HostUnreachable"   { "unreachable" }
                "NetworkUnreachable" { "unreachable" }
                "TimedOut"          { "timeout" }
                default             { "other" }
            }
        }
        return $null, $_.Exception.Message, $category
    }
}

# heuristica de deteccao de MITM/SSL-inspection: o emissor (CA) de um certificado que
# fecha cadeia valida pode nao ser quem deveria - um proxy corporativo com CA interna
# instalada como confiavel no Windows passa na validacao de cadeia silenciosamente.
# Em vez de tentar fixar o emissor exato esperado por endpoint (dado que a gente nao
# validou empiricamente pra todos), sinalizamos dois casos: (a) emissor bate com produto
# conhecido de inspecao SSL corporativa, ou (b) emissor nao bate com nenhuma CA publica
# grande conhecida - os dois sao motivo de olhar mais de perto, nao prova definitiva.
$KNOWN_INSPECTION_PROXY_SIGNATURES = @("zscaler", "palo alto", "fortinet", "forcepoint",
    "blue coat", "bluecoat", "netskope", "menlo security", "cisco umbrella", "websense",
    "sonicwall", "barracuda", "sophos", "ssl inspection", "web gateway", "proxy ca")
$KNOWN_PUBLIC_CA_SIGNATURES = @("digicert", "sectigo", "globalsign", "let's encrypt",
    "isrg", "amazon", "google trust", "microsoft", "godaddy", "entrust", "identrust",
    "comodo", "starfield", "usertrust", "baltimore", "verisign", "thawte", "geotrust")

function Test-CertIssuerTrust {
    param([string]$Issuer)
    if (-not $Issuer) { return $null }
    $issuerLower = $Issuer.ToLower()
    foreach ($sig in $KNOWN_INSPECTION_PROXY_SIGNATURES) {
        if ($issuerLower -match [regex]::Escape($sig)) {
            return "SUSPEITO - emissor do certificado bate com produto de inspecao SSL conhecido ($sig) - possivel MITM/proxy corporativo interceptando este endpoint"
        }
    }
    foreach ($sig in $KNOWN_PUBLIC_CA_SIGNATURES) {
        if ($issuerLower -match [regex]::Escape($sig)) {
            return $null
        }
    }
    return "ATENCAO - emissor do certificado nao bate com nenhuma CA publica grande conhecida ($Issuer) - verificar manualmente se nao e inspecao SSL"
}

# PTR reverso do IP - a maioria dos provedores de nuvem legitimos (AWS, GCP, Azure, etc)
# tem PTR configurado; ausencia total de PTR e sinal fraco (nao prova nada sozinho, mas
# soma evidencia) de IP suspeito/sequestro de DNS quando combinado com outros sinais
function Get-ReverseDns {
    param([string]$Ip)
    if (-not $Ip) { return $null }
    try {
        return ([System.Net.Dns]::GetHostEntry($Ip)).HostName
    } catch {
        return $null
    }
}

foreach ($ep in $ENDPOINTS) {
    $epResult = [ordered]@{ label = $ep.label; host = $ep.host; port = $ep.port }

    try {
        # consulta A e AAAA separados explicitamente (nao so "Resolve-DnsName" generico)
        # - achado em teste real no Linux que o resolvedor do SO (getent/systemd-resolved)
        # pode suprimir silenciosamente o IPv4 quando ha IPv6 "configurado" na interface,
        # mesmo sem rota de verdade. Mesmo sem confirmar esse bug especifico no Windows,
        # consultar os dois tipos de propósito e defesa barata contra o mesmo tipo de risco.
        $dnsA    = Resolve-DnsName -Name $ep.host -Type A -ErrorAction SilentlyContinue
        $dnsAAAA = if ($script:HasIPv6) { Resolve-DnsName -Name $ep.host -Type AAAA -ErrorAction SilentlyContinue } else { $null }
        $dns = @($dnsA) + @($dnsAAAA)
        if (-not $dns -or ($dns | Where-Object { $_.IPAddress }).Count -eq 0) {
            $dns = Resolve-DnsName -Name $ep.host -ErrorAction Stop
        }
        $epResult.dns_resolved = $true
        $epResult.dns_ips = @($dns | Where-Object { $_.IPAddress } | Select-Object -ExpandProperty IPAddress | Select-Object -Unique)
    } catch {
        $epResult.dns_resolved = $false
        $epResult.dns_error = $_.Exception.Message
    }

    # conecta pelo IP preferido (IPv4 primeiro) em vez do hostname - evita o SO decidir
    # sozinho a familia e potencialmente escolher um IPv6 sem rota de verdade
    $preferredIp = Get-PreferredIP -Ips $epResult.dns_ips
    $connectTarget = if ($preferredIp) { $preferredIp } else { $ep.host }

    # PTR reverso - informativo, nao e gate de falha sozinho (ver funcao acima)
    if ($preferredIp) { $epResult.reverse_dns = Get-ReverseDns -Ip $preferredIp }

    # proxy efetivo PARA ESTE URL especifico (nao so a config estatica global) - ambiente
    # corporativo real as vezes usa PAC script que decide por dominio, e a config estatica
    # (netsh winhttp show proxy) pode nao refletir o que realmente e usado pra Trellix
    try {
        $effectiveProxyUri = [System.Net.WebRequest]::GetSystemWebProxy().GetProxy("https://$($ep.host)")
        $epResult.effective_proxy = if ($effectiveProxyUri.Host -eq $ep.host) { "direto (sem proxy)" } else { $effectiveProxyUri.ToString() }
    } catch {}

    $tcpConnected = $false
    $tcpRemote = $null
    $tcpFailCategory = $null
    if ($epResult.dns_resolved) {
        $probeClient, $probeErr, $probeCategory = Connect-TcpWithTimeout -IpOrHost $connectTarget -Port $ep.port -TimeoutMs 5000
        if ($probeClient) {
            $tcpConnected = $true
            $tcpRemote = $connectTarget
            $probeClient.Close()
        } elseif ($probeErr) {
            $epResult.tcp_error = $probeErr
            $tcpFailCategory = $probeCategory
        }
    }
    $epResult.tcp_connected  = $tcpConnected
    $epResult.remote_address = "$tcpRemote"
    if ($tcpFailCategory) {
        # timeout = pacote sumiu no caminho sem resposta (bloqueio silencioso/blackhole);
        # rst = alguem respondeu ativamente recusando; unreachable = sem rota - cada um
        # aponta pra uma causa raiz diferente, nao da pra tratar os 3 como "nao conectou"
        $epResult.tcp_fail_category = $tcpFailCategory
    }

    $tlsOk = $false
    $tlsError = $null
    $script:lastSeenCert = $null
    $script:lastSeenPolicyErrors = $null
    if ($epResult.tcp_connected) {
        # validacao REAL de cadeia de certificado (equivalente ao "Verify return code"
        # do openssl no Linux) - rejeita se a cadeia nao fechar na raiz confiavel,
        # nao aceita qualquer certificado (isso mascararia problema real de MITM/proxy)
        $validationCallback = {
            param($certSender, $cert, $chain, $sslPolicyErrors)
            $script:lastSeenCert = $cert
            $script:lastSeenPolicyErrors = $sslPolicyErrors
            return $sslPolicyErrors -eq [System.Net.Security.SslPolicyErrors]::None
        }
        try {
            # mesmo IP preferido (IPv4 primeiro) + timeout explicito usado no teste TCP acima -
            # a identidade TLS (SNI) continua sendo o hostname/sni real, so o alvo de conexao muda
            $tlsClient, $tlsConnErr, $null = Connect-TcpWithTimeout -IpOrHost $connectTarget -Port $ep.port -TimeoutMs 8000
            if (-not $tlsClient) { throw $tlsConnErr }
            $client = $tlsClient
            $sslStream = New-Object System.Net.Security.SslStream($client.GetStream(), $false, $validationCallback)
            # SNI pode divergir do host DNS real (ex: hx_agent_msg - "agentMSG." e so roteamento
            # TLS, nao existe como subdominio DNS proprio - confirmado via nslookup)
            $sniName = if ($ep.sni) { $ep.sni } else { $ep.host }
            $sslStream.AuthenticateAsClient($sniName)
            $tlsOk = $true
            $epResult.tls_protocol     = $sslStream.SslProtocol.ToString()
            $epResult.tls_cert_subject = $sslStream.RemoteCertificate.Subject
            $epResult.tls_cert_issuer  = $sslStream.RemoteCertificate.Issuer
            # cifra/algoritmos negociados - prova adicional de ate onde o handshake
            # chegou (negociar cifra exige ter trocado ClientHello/ServerHello de verdade)
            $epResult.tls_cipher       = "$($sslStream.CipherAlgorithm) ($($sslStream.CipherStrength) bits)"
            $epResult.tls_key_exchange = "$($sslStream.KeyExchangeAlgorithm) ($($sslStream.KeyExchangeStrength) bits)"
            $epResult.handshake_stage  = "completo"
            $sslStream.Close()
            $client.Close()
        } catch {
            $tlsError = $_.Exception.Message
            if ($script:lastSeenPolicyErrors -and $script:lastSeenPolicyErrors -ne [System.Net.Security.SslPolicyErrors]::None) {
                $tlsError = "$($script:lastSeenPolicyErrors) ($tlsError)"
            }
            # ate onde o handshake chegou, pra atribuir a causa corretamente: se recebemos
            # certificado (callback de validacao foi chamado), o servidor respondeu de
            # verdade - a falha e de confianca/validacao, nao de rede. Se NUNCA recebemos
            # certificado, o handshake nem comecou direito - sinal mais forte de bloqueio
            # no meio do caminho (rede) do que de problema no servidor em si.
            if ($script:lastSeenCert) {
                $epResult.tls_cert_subject = $script:lastSeenCert.Subject
                $epResult.handshake_stage  = "certificado_recebido_mas_nao_validado"
            } else {
                $epResult.handshake_stage  = "nenhuma_resposta_tls"
            }
        }
    }
    $epResult.tls_handshake_ok = $tlsOk
    if ($tlsError) { $epResult.tls_error = $tlsError }

    # DXL Broker e o HX Agent Message Bus usam PKI propria/interna da Trellix/FireEye
    # (DXL: certificado tipico CN=localhost; hx_agent_msg: certificado O=FIREEYE,
    # CN=<id>-sfs.crt.uid, confirmado via openssl s_client com "Verify return code: 21
    # unable to verify the first certificate") - falha de validacao de cadeia nesses
    # endpoints especificamente NAO e bloqueio de rede, e esperado por design (o
    # proprio agente valida esse certificado por pinning, nao via cadeia CA publica)
    $isPinnedPki = $ep.key -in @("dxl_broker", "dxl_broker_mqtt", "hx_agent_msg")
    # categoria de falha TCP entra na mensagem - timeout (bloqueio silencioso), rst
    # (recusa ativa) e unreachable (sem rota) sao causas bem diferentes, nao da pra
    # misturar como "porta inacessivel" generico
    $tcpFailMsg = switch ($tcpFailCategory) {
        "timeout"     { "porta $($ep.port) sem resposta (timeout - bloqueio silencioso/blackhole, tipico de firewall dropando pacote sem avisar)" }
        "rst"         { "porta $($ep.port) recusou conexao ativamente (RST - alguem respondeu dizendo nao, nao e silencio)" }
        "unreachable" { "sem rota de rede pro destino (unreachable)" }
        default       { "porta $($ep.port) inacessivel" }
    }
    $epResult.status = if (-not $epResult.dns_resolved) { "REDE - DNS nao resolve" }
        elseif (-not $epResult.tcp_connected) { "REDE - $tcpFailMsg" }
        elseif (-not $tlsOk -and $isPinnedPki) { "OK (TLS nao validado por CA publica - esperado para este endpoint, que usa PKI propria da Trellix/FireEye; TCP conecta normalmente)" }
        elseif (-not $tlsOk) { "REDE - TLS falha: $tlsError" }
        else { "OK" }

    # emissor do certificado nao bate com o esperado -> possivel MITM/SSL-inspection,
    # mesmo com a cadeia validando (CA interna corporativa instalada como confiavel)
    if ($tlsOk -and -not $isPinnedPki) {
        $issuerWarning = Test-CertIssuerTrust -Issuer $epResult.tls_cert_issuer
        if ($issuerWarning) { $epResult.mitm_warning = $issuerWarning }
    }

    # ATRIBUICAO: sintetiza os sinais ja coletados (DNS, categoria de falha TCP, ate onde
    # o handshake TLS chegou) num veredito explicito de ONDE o problema provavelmente esta -
    # rede do cliente, lado Trellix, ou indeterminado. Isso e o que realmente prova pro time
    # de rede do cliente se o bloqueio e deles ou nao, em vez de so "nao conectou".
    if (-not $epResult.status.StartsWith("OK")) {
        $epResult.attribution = if (-not $epResult.dns_resolved) {
            "REDE DO CLIENTE (provavel) - resolucao de DNS nunca funcionou, a tentativa de conexao nem comecou. Verificar servidor DNS configurado na maquina/rede."
        } elseif ($tcpFailCategory -eq "timeout") {
            "REDE DO CLIENTE (provavel) - pacote SYN nao teve NENHUMA resposta (nem aceite nem recusa) - sinal classico de firewall/proxy derrubando o pacote silenciosamente antes de alcancar a Trellix. Confirmar com o traceroute/pcap anexado onde o pacote para de responder."
        } elseif ($tcpFailCategory -eq "rst") {
            "INDETERMINADO - alguem respondeu ATIVAMENTE recusando a conexao (RST). Pode ser firewall do cliente bloqueando com regra explicita, OU o proprio servidor Trellix recusando por sobrecarga/manutencao. O traceroute anexado ajuda a ver se o RST veio de dentro da rede do cliente ou ja veio de longe (lado Trellix)."
        } elseif ($tcpFailCategory -eq "unreachable") {
            "REDE DO CLIENTE (provavel) - sem rota de rede nenhuma pro destino. Verificar tabela de rotas/gateway padrao da maquina."
        } elseif ($epResult.handshake_stage -eq "nenhuma_resposta_tls") {
            "INDETERMINADO/REDE DO CLIENTE (provavel) - TCP conectou (handshake de rede OK) mas o handshake TLS nunca trocou nem o certificado - sinal de proxy/inspecao SSL interceptando no meio do caminho (rede do cliente) ou firewall de camada de aplicacao bloqueando especificamente HTTPS/TLS pra este destino."
        } elseif ($epResult.handshake_stage -eq "certificado_recebido_mas_nao_validado") {
            "ALCANÇAMOS UM SERVIDOR (confirmado - recebemos certificado real e trocamos handshake TLS), mas a cadeia nao validou. Isso prova que a rede ATE AQUI funciona - o problema e de confianca/certificado, que pode ser: (a) o servidor que respondeu NAO e a Trellix de verdade (MITM/proxy no meio - ver 'mitm_warning' e o emissor do certificado), ou (b) skew de relogio na maquina. Nao e bloqueio de rede classico."
        } else {
            "INDETERMINADO - revisar detalhes manualmente (pcap/traceroute anexados)."
        }
    }

    # endpoint com falha -> captura de pacotes + traceroute automaticos (evidencia de
    # onde trava: rede local, borda do provedor, ou nuvem Trellix)
    if (-not $epResult.status.StartsWith("OK")) {
        $epResult.packet_capture = Invoke-FailureCapture -TargetHost $connectTarget -TargetPort $ep.port -Label $ep.key -CaptureDir $OutDir
        try {
            $tr = Test-NetConnection -ComputerName $connectTarget -TraceRoute -Hops 20 -WarningAction SilentlyContinue
            if ($tr.TraceRoute) { $epResult.traceroute = @($tr.TraceRoute) }
        } catch {}
    }

    $result.endpoints[$ep.key] = $epResult
}

# ---------- 2b. VALIDACAO DE COMUNICACAO REAL POR MODULO (-ValidateComm) ----------

$result.comm_validation = [ordered]@{}

if ($ValidateComm) {
    Write-Host ""
    Write-Host "-- VALIDACAO DE COMUNICACAO REAL POR MODULO --"

    # mapeia componente -> endpoints conhecidos (pra cruzar IP de conexao ativa com destino esperado)
    $componentEndpointMap2 = @{
        agent_epo = @("agent_handler", "epo_saas", "repository", "cds")
        edr_hx    = @("hx_agent_msg", "hx_tenant", "edr_workspace_api", "edr_workspace_ui")
        dxl       = @("dxl_broker", "dxl_broker_mqtt")
    }
    $componentProcNames = @{
        # mfemms (Trellix Service Controller) incluido tambem aqui como HIPOTESE DE TESTE:
        # achado em campo real que o Agente/ePO da "zero hits" mesmo com GUID OK, todos os
        # endpoints OK, e cmdagent /c confirmando "Refresh policy command initiated" de
        # verdade (nao mais texto de ajuda). Suspeita: a comunicacao real do Agente pode
        # passar pelo processo host compartilhado (mfemms), nao diretamente por macmnsvc -
        # mesmo padrao ja confirmado pro DXL (que vive inteiramente dentro do mfemms).
        # O match por IP conhecido do agent_epo (agent_handler/epo_saas/etc) garante que
        # isso so conta como hit se for trafego de verdade pros destinos certos do Agente,
        # nao contaminacao cruzada com o trafego do DXL que tambem passa por esse processo.
        agent_epo = @("macmnsvc", "masvc", "McAfeeFramework", "mfemms")
        edr_hx    = @("xclient", "xclientppl", "mfemvedr", "xagt")
        dxl       = @("mfemms")  # DXL roda como plugin dentro do mfemms, sem processo proprio
    }
    # intervalo TIPICO de check-in de cada modulo (padrao de fabrica, pode variar por
    # politica) - usado so pra calibrar a confianca do veredito, nao e um valor exato
    # confirmado pra este tenant. agente/ePO costuma ser o mais espacado (ate 60min),
    # EDR mais frequente, DXL e desenhado pra ficar quase sempre conectado.
    $componentExpectedIntervalSec = @{
        agent_epo = 3600
        edr_hx    = 300
        dxl       = 60
    }

    # resolve PIDs + IPs conhecidos de cada componente presente (uma vez, antes da amostragem)
    $compPids = @{}
    $compKnownIps = @{}
    # pool COMPLETO de IPs conhecidos (todos os endpoints, nao so o subconjunto "oficial"
    # de cada componente) - achado em teste real (Windows E Linux, confirmado 2x
    # independente, com SNI real no pcap) que o processo do Agente/ePO legitimamente
    # conecta em IPs que resolvem pra OUTRO endpoint nominal (ex: api.soc.trellix.com,
    # que a gente mapeava so pro EDR/HX) - a infraestrutura da Trellix compartilha pool
    # de IP entre "endpoints" nominalmente diferentes. Seguro porque o PID ja garante
    # que o processo certo foi identificado - so o IP aceito ficava restrito demais antes.
    $allKnownIps = @($result.endpoints.Values | ForEach-Object { $_.dns_ips } | Where-Object { $_ } | Select-Object -Unique)
    foreach ($key in $result.components.Keys) {
        $comp = $result.components[$key]
        if (-not $comp.present) {
            $result.comm_validation[$key] = [ordered]@{ validated = $false; reason = "componente nao presente nesta maquina" }
            Write-Host "  $($comp.label): componente nao presente - nao ha o que validar"
            continue
        }
        $pids = @()
        foreach ($pn in $componentProcNames[$key]) {
            $procs = Get-Process -Name $pn -ErrorAction SilentlyContinue
            if ($procs) { $pids += @($procs | Select-Object -ExpandProperty Id) }
        }
        if (-not $pids) {
            $result.comm_validation[$key] = [ordered]@{ validated = $false; reason = "processo nao encontrado para validar conexoes" }
            Write-Host "  $($comp.label): processo nao encontrado - nao foi possivel validar conexoes ativas"
            continue
        }
        $compPids[$key] = $pids
        $compKnownIps[$key] = $allKnownIps
    }

    # mapa chave de endpoint -> hostname, usado pra re-resolver DNS periodicamente
    # durante a amostragem (ver motivo logo abaixo, no loop de amostragem)
    $epKeyToHost = @{}
    foreach ($e in $ENDPOINTS) { $epKeyToHost[$e.key] = $e.host }

    # ---- captura de pacotes (bonus, SO EXIGE Administrador - sempre que possivel,
    # roda em paralelo com a amostragem abaixo pra nao dobrar o tempo de espera) ----
    $pcapJob = $null
    $etl = $null
    if ($script:IsAdmin -and $script:PktmonAvailable) {
        $ts = Get-Date -Format yyyyMMdd_HHmmss
        $etl = Join-Path $OutDir "pktmon_validate_all_$ts.etl"
        try {
            pktmon filter remove 2>&1 | Out-Null
            pktmon filter add -p 443 2>&1 | Out-Null
            pktmon filter add -p 8883 2>&1 | Out-Null
            # --pkt-size 0 = pacote completo - ver justificativa em Invoke-FailureCapture
            pktmon start --capture --pkt-size 0 -f $etl 2>&1 | Out-Null
            Write-Host "  (admin detectado - captura de pacotes rodando em paralelo com a amostragem)"
        } catch {
            $result.comm_validation_pcap_error = $_.Exception.Message
            $etl = $null
        }
    } else {
        $result.comm_validation_pcap_error = "requer Administrador para captura de pacotes (pktmon) - usando SOMENTE amostragem de conexao (nao precisa de admin)"
        Write-Host "  captura de pacotes (pcap) nao realizada: requer Administrador. Usando amostragem de conexao ao longo do tempo (nao precisa de admin) como evidencia."
    }

    # ---- LINHA DE BASE: snapshot ANTES de disparar o cmdagent ----
    # Sem isso, uma conexao vista logo apos o comando e ambigua - pode ter sido
    # causada pelo comando, ou pode ja existir de algum ciclo anterior. Registrar o
    # estado ANTES prova com clareza o que mudou DEPOIS - "nao tinha nada, disparei
    # o comando, apareceu" e muito mais forte que so "apareceu".
    # ($allKnownIps ja foi calculado antes, no bloco de resolucao de PIDs/IPs)
    $baselineTime = (Get-Date).ToUniversalTime().ToString("o")
    $baselineConns = @(Get-NetTCPConnection -ErrorAction SilentlyContinue | Where-Object { $_.RemotePort -in @(443, 8883) -and $_.RemoteAddress -in $allKnownIps })
    $result.agent_force_checkin_baseline = [ordered]@{
        time        = $baselineTime
        connections = @($baselineConns | ForEach-Object {
            $procName = try { (Get-Process -Id $_.OwningProcess -ErrorAction Stop).ProcessName } catch { "pid-$($_.OwningProcess)" }
            "$procName -> $($_.RemoteAddress):$($_.RemotePort) [$($_.State)]"
        })
    }
    if ($baselineConns.Count -gt 0) {
        Write-Host "  linha de base (ANTES do cmdagent): $($baselineConns.Count) conexao(oes) ja existente(s) pro Trellix:"
        $result.agent_force_checkin_baseline.connections | ForEach-Object { Write-Host "    $_" }
    } else {
        Write-Host "  linha de base (ANTES do cmdagent): nenhuma conexao existente pro Trellix no momento"
    }

    # ---- FORCA COMUNICACAO EM TEMPO REAL (Agente/ePO) ----
    # McAfee/Trellix Agent tem CLI documentada pra forcar ASC (Agent-Server
    # Communication) na hora, sem esperar o ciclo natural (pode ser ate 60min por
    # padrao de fabrica). Isso resolve o problema de "preciso de resposta agora,
    # nao em 1 hora" - dispara o check-in e confere o resultado em segundos.
    # Dinamico: acha o cmdagent.exe no mesmo diretorio do processo do agente que esta
    # REALMENTE rodando agora, em vez de so uma lista fixa de caminhos conhecidos -
    # funciona em qualquer versao/layout de instalacao, nao so nos ja vistos antes.
    $cmdAgentPath = $null
    $agentProcName = $result.components['agent_epo'].process_name
    if ($agentProcName) {
        try {
            $agentProc = Get-Process -Name $agentProcName -ErrorAction Stop | Where-Object { $_.Path } | Select-Object -First 1
            if ($agentProc) {
                $agentDir = Split-Path -Parent $agentProc.Path
                $found = Get-ChildItem -Path $agentDir -Filter "cmdagent.exe" -Recurse -Depth 2 -ErrorAction SilentlyContinue | Select-Object -First 1
                if ($found) { $cmdAgentPath = $found.FullName }
            }
        } catch {}
    }
    # fallback: caminhos de instalacao padrao, caso a deteccao dinamica acima nao ache nada
    # (ex: agente nao esta rodando agora, so instalado)
    if (-not $cmdAgentPath) {
        $cmdAgentPaths = @(
            "C:\Program Files\McAfee\Agent\x86\cmdagent.exe",
            "C:\Program Files\McAfee\Agent\cmdagent.exe",
            "C:\Program Files (x86)\McAfee\Agent\cmdagent.exe",
            "C:\Program Files\Trellix\Agent\x86\cmdagent.exe",
            "C:\Program Files\Trellix\Agent\cmdagent.exe"
        )
        $cmdAgentPath = $cmdAgentPaths | Where-Object { Test-Path $_ } | Select-Object -First 1
    }
    $agentForced = $false

    if ($result.components['agent_epo'].present) {
        if ($cmdAgentPath) {
            # "/c" MINUSCULO - os switches do cmdagent.exe sao case-sensitive (confirmado
            # na doc oficial: docs.trellix.com/docs/trellix-agent-command-line-options).
            # "/C" maiuscula nao e reconhecido e soh imprime a ajuda (sem rodar nada) -
            # exatamente o bug que explicava "Agente/ePO: FALHA CONFIRMADA" mesmo com
            # cmdagent "executando com exit code 0", achado por um teste de campo real
            # onde a saida capturada mostrou texto de ajuda em vez de confirmacao de ASC.
            Write-Host "  Forcando comunicacao imediata do Agente/ePO via cmdagent.exe /c (nao precisa esperar o ciclo de ASC)..."
            # captura a saida REAL do cmdagent.exe (stdout/stderr), nao so o exit code -
            # exit code 0 so confirma que o processo rodou e saiu limpo, nao que a
            # comunicacao de verdade aconteceu; a saida de texto pode ter essa resposta
            $ts = Get-Date -Format yyyyMMdd_HHmmss
            $stdOutFile = Join-Path $OutDir "cmdagent_stdout_$ts.txt"
            $stdErrFile = Join-Path $OutDir "cmdagent_stderr_$ts.txt"
            try {
                $triggeredAt = (Get-Date).ToUniversalTime().ToString("o")
                $proc = Start-Process -FilePath $cmdAgentPath -ArgumentList "/c" -PassThru -Wait -WindowStyle Hidden -ErrorAction Stop `
                    -RedirectStandardOutput $stdOutFile -RedirectStandardError $stdErrFile
                $stdOut = if (Test-Path $stdOutFile) { (Get-Content $stdOutFile -Raw -ErrorAction SilentlyContinue) } else { $null }
                $stdErr = if (Test-Path $stdErrFile) { (Get-Content $stdErrFile -Raw -ErrorAction SilentlyContinue) } else { $null }

                # MONITORA a saida capturada em vez de so confiar no exit code - achamos
                # em campo real que "/C" maiusculo (switch errado) rodava com exit code 0
                # mas so imprimia texto de AJUDA, sem forcar nada de verdade. Essa heuristica
                # detecta esse mesmo padrao de novo no futuro (ex: se a Trellix mudar a
                # sintaxe outra vez numa versao nova) em vez de confiar cegamente no exit code.
                $looksLikeHelp = $false
                $combinedOutput = "$stdOut $stdErr"
                if ($combinedOutput -match '(?i)usage|cmdagent\s+[/-][a-z]\s+["\\]|switch|help') {
                    $looksLikeHelp = $true
                }

                $result.agent_force_checkin = [ordered]@{
                    triggered       = $true
                    path            = $cmdAgentPath
                    triggered_at    = $triggeredAt
                    exit_code       = $proc.ExitCode
                    stdout          = $stdOut
                    stderr          = $stdErr
                    looks_like_help = $looksLikeHelp
                }
                Write-Host "    cmdagent.exe /c executado (exit code $($proc.ExitCode))"
                if ($stdOut) { Write-Host "    saida: $($stdOut.Trim())" }
                if ($stdErr) { Write-Host "    erro:  $($stdErr.Trim())" -ForegroundColor Yellow }
                if ($looksLikeHelp) {
                    Write-Host "    ALERTA: a saida parece texto de AJUDA/USO, nao confirmacao de comunicacao real - o switch pode nao ter sido reconhecido (mesmo padrao de bug ja encontrado uma vez). O check-in pode NAO ter sido forcado de verdade." -ForegroundColor Red
                }
                $agentForced = $true
                # SEM sleep aqui de proposito - achado em teste real que dormir "pra dar
                # tempo do handshake" ANTES de comecar a amostrar jogava fora exatamente a
                # janela mais critica (logo apos o comando) que a amostragem densa (0.5s)
                # deveria estar cobrindo. A amostragem comeca JA, imediatamente apos o
                # cmdagent retornar, nao alguns segundos depois.
            } catch {
                $result.agent_force_checkin = [ordered]@{ triggered = $false; error = $_.Exception.Message }
                Write-Host "    cmdagent.exe encontrado mas falhou ao executar: $($_.Exception.Message)"
            }
        } else {
            $result.agent_force_checkin = [ordered]@{ triggered = $false; reason = "cmdagent.exe nao encontrado nesta maquina" }
            Write-Host "  cmdagent.exe nao encontrado - nao foi possivel forcar comunicacao imediata do Agente (vai depender do ciclo natural de ASC)"
        }
    }

    # ---- amostragem de conexao real ao longo do tempo - PROVA SEM PRECISAR DE ADMIN ----
    # Pega snapshot das conexoes estabelecidas de cada processo, durante $CaptureSeconds
    # no total. Gera um log com timestamp mostrando se a conexao pro endpoint esperado
    # persistiu, reconectou, ou nunca apareceu - evidencia documentada e reproduzivel de
    # comunicacao real (ou de bloqueio).
    #
    # CRONOGRAMA ADAPTATIVO (nao mais intervalo fixo): bem denso (0.5s) nos primeiros
    # segundos - a janela mais provavel de atividade logo apos o cmdagent forcar o
    # check-in - depois volta pro ritmo normal (3s) pro resto da janela. Isso evita
    # perder uma conexao de vida curta que passaria despercebida entre duas amostras
    # de 3 em 3 segundos (equivalente, pra esse proposito, a ficar olhando o Resource
    # Monitor/Procmon em tempo real logo apos disparar o comando, so que automatizado).
    $denseWindowSeconds = 10
    $denseInterval = 0.5
    $sampleInterval = 3
    $schedule = @()
    $elapsed = 0.0
    while ($elapsed -lt $denseWindowSeconds -and $elapsed -lt $CaptureSeconds) {
        $schedule += $denseInterval
        $elapsed += $denseInterval
    }
    while ($elapsed -lt $CaptureSeconds) {
        $schedule += $sampleInterval
        $elapsed += $sampleInterval
    }
    if ($schedule.Count -eq 0) { $schedule = @($CaptureSeconds) }
    $numSamples = $schedule.Count
    Write-Host "  Monitorando conexoes reais por $CaptureSeconds segundos (amostragem adaptativa: ${denseInterval}s nos primeiros ${denseWindowSeconds}s, depois ${sampleInterval}s - $numSamples amostras no total)..."

    $sampleLog = @{}
    foreach ($key in $compPids.Keys) { $sampleLog[$key] = @() }

    # VARREDURA SEM VIES: em vez de so olhar os PIDs que NOS adivinhamos pertencer a cada
    # componente, tambem olha TODA conexao do sistema pra QUALQUER IP conhecido da Trellix
    # e reporta o processo real que fez a conexao - isso elimina a necessidade de acertar
    # o PID certo de antemao (achado em campo real: "Agente/ePO" deu zero hits mesmo com
    # tudo confirmado OK por outros meios - suspeita de que o processo monitorado pode
    # estar errado, sem conseguir confirmar so com a lista de PIDs pre-definida).
    # ($allKnownIps ja foi calculado antes, pra linha de base - reaproveitado aqui)
    $globalSightings = @{}

    # RE-RESOLUCAO PERIODICA DE DNS: achado em campo real (pcap de verdade) que o
    # Agente/ePO estava se comunicando perfeitamente, so que com um IP diferente do
    # que a NOSSA resolucao de DNS (feita uma vez so, no inicio) retornou - esses
    # endpoints ficam atras de balanceador de carga com VARIOS IPs em DNS round-robin,
    # e o agente real faz sua PROPRIA resolucao de forma independente, podendo pegar
    # um IP diferente do mesmo pool. Re-resolver repetidamente durante a janela
    # acumula mais IPs do pool, tornando a comparacao robusta contra isso.
    $lastDnsRefresh = Get-Date
    $dnsRefreshIntervalSec = 15
    # so os hosts REALMENTE usados pelos 3 componentes monitorados (nao os 15 endpoints
    # todos) - reduz a carga de DNS repetida e o risco de atraso
    $relevantEpKeys = @($componentEndpointMap2.Values | ForEach-Object { $_ } | Select-Object -Unique)
    $relevantHosts = @($relevantEpKeys | ForEach-Object { $epKeyToHost[$_] } | Where-Object { $_ } | Select-Object -Unique)

    for ($i = 0; $i -lt $numSamples; $i++) {
        $sampleTime = (Get-Date).ToUniversalTime().ToString("o")

        if (((Get-Date) - $lastDnsRefresh).TotalSeconds -ge $dnsRefreshIntervalSec) {
            $lastDnsRefresh = Get-Date
            foreach ($hostToRefresh in $relevantHosts) {
                try {
                    $freshIps = @(Resolve-DnsName -Name $hostToRefresh -Type A -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress } | Select-Object -ExpandProperty IPAddress)
                } catch { $freshIps = @() }
                if ($freshIps) {
                    foreach ($key in $compKnownIps.Keys) {
                        $relatedKeys = @($componentEndpointMap2[$key] | Where-Object { $epKeyToHost[$_] -eq $hostToRefresh })
                        if ($relatedKeys) {
                            $compKnownIps[$key] = @($compKnownIps[$key] + $freshIps | Select-Object -Unique)
                        }
                    }
                    $allKnownIps = @($allKnownIps + $freshIps | Select-Object -Unique)
                }
            }
        }

        try {
            $allConns = Get-NetTCPConnection -ErrorAction SilentlyContinue | Where-Object { $_.RemotePort -in @(443, 8883) -and $_.RemoteAddress -in $allKnownIps }
            foreach ($c in $allConns) {
                $procName = try { (Get-Process -Id $c.OwningProcess -ErrorAction Stop).ProcessName } catch { "pid-$($c.OwningProcess)" }
                $sightingKey = "$procName -> $($c.RemoteAddress)"
                if (-not $globalSightings.ContainsKey($sightingKey)) {
                    $globalSightings[$sightingKey] = [ordered]@{ process = $procName; pid = $c.OwningProcess; remote_address = $c.RemoteAddress; state = $c.State.ToString(); first_seen = $sampleTime }
                }
            }
        } catch {}

        foreach ($key in $compPids.Keys) {
            $liveConns = @()
            foreach ($p in $compPids[$key]) {
                # sem filtro de -State: conexao curta (connect->envia->fecha, comum em
                # check-in periodico) pode nunca ser pega como "Established" exatamente
                # no instante da amostra - TimeWait/CloseWait/SynSent tambem contam como
                # evidencia de atividade recente, nao so socket permanentemente aberto
                $conns = Get-NetTCPConnection -OwningProcess $p -ErrorAction SilentlyContinue
                if ($conns) { $liveConns += $conns }
            }
            $relevantConns = @($liveConns | Where-Object { $_.RemotePort -in @(443, 8883) })
            $matchedKnown = @($relevantConns | Where-Object { $_.RemoteAddress -in $compKnownIps[$key] })
            # SynSent PRESO (nao so presente por 1 instante) no destino conhecido e prova
            # ESPECIFICA do processo real do agente de que o SYN saiu mas o SYN-ACK nunca
            # voltou - diferente de bloqueio generico, isso aponta pro caminho de VOLTA
            # especificamente (rota assimetrica), nao pro caminho de ida
            $synSentKnown = [bool]($matchedKnown | Where-Object { $_.State -eq "SynSent" })
            $sampleLog[$key] += [ordered]@{
                time             = $sampleTime
                connected_known  = [bool]$matchedKnown
                synsent_known    = $synSentKnown
                endpoints        = @($relevantConns | ForEach-Object { "$($_.LocalPort)->$($_.RemoteAddress):$($_.RemotePort) [$($_.State)]" })
            }
        }
        if ($i -lt ($numSamples - 1)) { Start-Sleep -Seconds $schedule[$i] }
    }

    foreach ($key in $compPids.Keys) {
        $comp = $result.components[$key]
        $samples = $sampleLog[$key]
        $hitCount = @($samples | Where-Object { $_.connected_known }).Count
        $distinctEndpoints = @($samples | ForEach-Object { $_.endpoints } | Where-Object { $_ } | Select-Object -Unique)
        $validated = $hitCount -gt 0
        $expectedInterval = $componentExpectedIntervalSec[$key]
        # so declara falha CONFIRMADA se a janela observada for maior que o intervalo
        # esperado de check-in desse modulo - senao, zero hits pode ser so timing (nao
        # deu tempo de pegar o proximo check-in), e o resultado e inconclusivo.
        # Exige folga de 1.5x (nao so >=) - achado em teste de campo real que janela
        # EXATAMENTE igual ao intervalo esperado (ex: 60s de captura vs 60s esperado do
        # DXL) pode nao estar alinhada em fase com o ciclo real de check-in e dar "zero
        # hits" por pura coincidencia de timing, nao por falha de verdade.
        # EXCECAO: se forcamos o check-in agora (cmdagent.exe /c), nao dependemos mais
        # do ciclo natural - a janela curta ja e suficiente pra ser conclusiva.
        $windowSufficient = ($CaptureSeconds -ge ($expectedInterval * 1.5)) -or ($key -eq "agent_epo" -and $agentForced)
        $confidence = if ($validated) { "confirmado" } elseif ($windowSufficient) { "confirmado" } else { "inconclusivo" }

        # SynSent preso em 2+ amostras (6s+) e prova direta, do processo REAL do agente,
        # de que o SYN de ida saiu mas o SYN-ACK de volta nunca chegou - sinal especifico
        # de bloqueio no caminho de VOLTA (rota assimetrica), mais preciso que so "0 hits"
        $synSentCount = @($samples | Where-Object { $_.synsent_known }).Count
        $returnPathSuspect = $synSentCount -ge 2

        $entry = [ordered]@{
            pids                    = $compPids[$key]
            samples                 = $samples
            hit_count               = $hitCount
            sample_count            = $samples.Count
            distinct_endpoints_seen = $distinctEndpoints
            expected_interval_sec   = $expectedInterval
            window_sufficient       = $windowSufficient
            confidence              = $confidence
            validated               = $validated
            synsent_sample_count    = $synSentCount
            return_path_suspect     = $returnPathSuspect
        }
        $result.comm_validation[$key] = $entry

        if ($returnPathSuspect) {
            Write-Host "  $($comp.label): ALERTA - SYN preso em SynSent por $synSentCount amostras (~$($synSentCount * $sampleInterval)s) pro destino esperado. O agente MANDOU o pedido mas o SYN-ACK de volta nunca chegou - sinal especifico de bloqueio no CAMINHO DE VOLTA (rota assimetrica), diferente de bloqueio generico de saida." -ForegroundColor Red
        }

        $forcedNote = if ($key -eq "agent_epo" -and $agentForced) { " [check-in FORCADO via cmdagent.exe - nao dependeu do ciclo natural]" } else { "" }
        if ($validated) {
            Write-Host "  $($comp.label): COMUNICACAO CONFIRMADA - presente em $hitCount de $($samples.Count) amostras. Destinos vistos: $($distinctEndpoints -join ', ')$forcedNote"
        } elseif ($windowSufficient) {
            Write-Host "  $($comp.label): SEM NENHUMA CONEXAO em $CaptureSeconds s - FALHA CONFIRMADA$forcedNote"
        } else {
            $sugerido = $expectedInterval
            Write-Host "  $($comp.label): sem conexao observada em $CaptureSeconds s, mas intervalo esperado desse modulo e ~${expectedInterval}s - INCONCLUSIVO, nao e falha confirmada. Rode com -CaptureSeconds $sugerido para confirmar de verdade."
        }
    }

    # reporta a varredura sem vies - MUITO util quando um componente da zero hits pelo
    # metodo normal: mostra se ALGUM processo (mesmo um que a gente nao esperava) fez
    # conexao de verdade pra algum IP conhecido da Trellix durante a janela
    if ($globalSightings.Count -gt 0) {
        $result.global_process_sightings = @($globalSightings.Values)
        Write-Host ""
        Write-Host "  -- varredura sem vies (qualquer processo -> qualquer IP conhecido da Trellix) --"
        foreach ($s in $globalSightings.Values) {
            Write-Host "    $($s.process) (PID $($s.pid)) -> $($s.remote_address) [$($s.state)]"
        }
    } else {
        Write-Host ""
        Write-Host "  -- varredura sem vies: NENHUM processo do sistema conectou a nenhum IP conhecido da Trellix durante a janela --"
    }

    # finaliza a captura de pacotes (se estava rodando) depois que a amostragem terminou
    if ($etl) {
        $pcapng = $etl -replace '\.etl$', '.pcapng'
        try {
            pktmon stop 2>&1 | Out-Null
            pktmon filter remove 2>&1 | Out-Null
            if (Test-Path $etl) {
                Remove-Item $pcapng -ErrorAction SilentlyContinue
                pktmon etl2pcap $etl -o $pcapng 2>&1 | Out-Null
                if (Test-Path $pcapng) {
                    $result.comm_validation_pcap = $pcapng
                    Write-Host "  >> captura de pacotes (bonus) salva: $pcapng"
                }
            }
        } catch {
            $result.comm_validation_pcap_error = $_.Exception.Message
        }
    }
}

# proxy (vale para todos os endpoints)
$proxy = netsh winhttp show proxy
$result.winhttp_proxy = ($proxy -join " | ")
$ieProxy = Get-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings" -ErrorAction SilentlyContinue
if ($ieProxy) {
    $result.ie_proxy_enabled = [bool]$ieProxy.ProxyEnable
    $result.ie_proxy_server  = $ieProxy.ProxyServer
}

# firewall local bloqueando qualquer processo Trellix/McAfee/FireEye
$fwRules = Get-NetFirewallRule -Direction Outbound -Action Block -Enabled True -ErrorAction SilentlyContinue |
    Where-Object { $_.DisplayName -match 'xagt|FireEye|Trellix|McAfee|masvc|macmnsvc|dxl' }
$result.local_firewall_blocking_rules = @($fwRules | Select-Object -ExpandProperty DisplayName)

# ---------- 3. VEREDITO POR COMPONENTE ----------

$componentVerdicts = [ordered]@{}
# edr_hx depende de endpoints possiveis: o console por tenant (hx_tenant, se detectado)
# e o canal real de telemetria/snapshot do xagt (edr_workspace_api) - falha em qualquer
# um ja justifica investigar REDE nesse componente
$endpointMap = @{
    agent_epo = @("agent_handler")
    edr_hx    = @("hx_tenant", "edr_workspace_api")
    dxl       = @("dxl_broker")
}

foreach ($key in $result.components.Keys) {
    $comp = $result.components[$key]
    $relatedEps = @($endpointMap[$key] | ForEach-Object { $result.endpoints[$_] } | Where-Object { $_ })
    $failingEp = $relatedEps | Where-Object { -not $_.status.StartsWith("OK") } | Select-Object -First 1

    if (-not $comp.present) {
        $v = "SISTEMA_OPERACIONAL - nem servico, processo ou arquivo instalado encontrados nesta maquina"
    }
    elseif ($comp.service_found -and $comp.service_status -ne "Running") {
        $v = "SISTEMA_OPERACIONAL - servico $($comp.service_name) parado (status: $($comp.service_status))"
    }
    elseif ($result.disk_low) {
        $v = "SISTEMA_OPERACIONAL - disco cheio ($($result.disk_free_pct)% livre)"
    }
    elseif ($failingEp) {
        $v = "$($failingEp.label): $($failingEp.status)"
    }
    elseif ($result.local_firewall_blocking_rules.Count -gt 0) {
        $v = "SISTEMA_OPERACIONAL - firewall local com regra bloqueando"
    }
    else {
        $v = "OK"
    }
    $componentVerdicts[$key] = $v
}
$result.component_verdicts = $componentVerdicts

$failing = $componentVerdicts.GetEnumerator() | Where-Object { $_.Value -ne "OK" }
if ($failing) {
    $result.verdict = ($failing | ForEach-Object { "$($result.components[$_.Key].label): $($_.Value)" }) -join "  |  "
} else {
    $result.verdict = "TODOS OS COMPONENTES OK - Agente/ePO, EDR/HX e DXL comunicando normalmente com a nuvem Trellix"
}

# ---------- 4. SAIDA ----------

$outFile = Join-Path $OutDir "trellix_diag_$($env:COMPUTERNAME)_$(Get-Date -Format yyyyMMdd_HHmmss).json"
$result | ConvertTo-Json -Depth 8 | Out-File -FilePath $outFile -Encoding utf8

Write-Host "=============================================="
Write-Host "HOST: $($result.hostname)"
Write-Host "=============================================="
Write-Host ""
Write-Host "-- SISTEMA OPERACIONAL --"
Write-Host "  SO: $($result.os_info.caption) (build $($result.os_info.build))"
Write-Host "  PowerShell: $($result.os_info.powershell_version)"
Write-Host ""
Write-Host "-- COMPONENTES LOCAIS --"
# nomes de servico reais confirmados: McAfeeFramework (Agente), mfemms (McAfee Service
# Controller - host de plugin para EDR/DXL). "arquitetura" abaixo explicita isso pra quem
# le o relatorio sem precisar adivinhar porque um componente aparece sem servico proprio.
$compArchitecture = [ordered]@{
    agent_epo = "servico Windows McAfeeFramework, processo macmnsvc"
    edr_hx    = "sem servico proprio no Service Manager - processo (xclient/xagt) lancado pelo mfemms (McAfee Service Controller)"
    dxl       = "sem servico/processo proprio - plugin DLL carregado dentro do mfemms (McAfee Service Controller)"
}
foreach ($key in $result.components.Keys) {
    $comp = $result.components[$key]
    $v = $componentVerdicts[$key]
    Write-Host "  $($comp.label): servico=$($comp.service_found) status=$($comp.service_status) processo=$($comp.process_running)($($comp.process_name)) arquivo=$($comp.file_found)  =>  $v"
    if ($compArchitecture.Contains($key)) { Write-Host "    (arquitetura: $($compArchitecture[$key]))" }
}
Write-Host ""
Write-Host "-- IDENTIDADE E SAUDE DO AGENTE --"
if ($result.agent_identity.installed_products) {
    foreach ($p in $result.agent_identity.installed_products) {
        Write-Host "  produto instalado: $($p.name) - versao $($p.version) (instalado em $($p.install_date))"
    }
}
Write-Host "  GUID do agente: $($result.agent_identity.guid_status)"
if ($result.agent_identity.local_certs) {
    foreach ($c in $result.agent_identity.local_certs) {
        $expStr = if ($c.expired) { "EXPIRADO" } else { "valido ate $($c.not_after)" }
        Write-Host "  certificado local: $($c.path) - $expStr"
    }
}
if ($result.agent_identity.most_recent_log) {
    Write-Host "  log mais recente do agente: $($result.agent_identity.most_recent_log.path) (modificado $($result.agent_identity.most_recent_log.last_modified))"
}
Write-Host ""
Write-Host "-- ENDPOINTS DE NUVEM --"
foreach ($key in $result.endpoints.Keys) {
    $ep = $result.endpoints[$key]
    Write-Host "  $($ep.label) ($($ep.host)): DNS=$($ep.dns_resolved) TCP=$($ep.tcp_connected) TLS=$($ep.tls_handshake_ok)  =>  $($ep.status)"
    if ($ep.reverse_dns) { Write-Host "    PTR reverso: $($ep.reverse_dns)" }
    if ($ep.effective_proxy -and $ep.effective_proxy -ne "direto (sem proxy)") { Write-Host "    proxy efetivo pra este dominio: $($ep.effective_proxy)" }
    if ($ep.mitm_warning) { Write-Host "    $($ep.mitm_warning)" -ForegroundColor Yellow }
    if ($ep.tls_cipher) { Write-Host "    cifra negociada: $($ep.tls_cipher) | troca de chave: $($ep.tls_key_exchange)" }
    if ($ep.attribution) { Write-Host "    ATRIBUICAO: $($ep.attribution)" -ForegroundColor Magenta }
    if ($ep.traceroute) { Write-Host "    traceroute: $($ep.traceroute -join ' -> ')" }
    if ($ep.packet_capture) {
        if ($ep.packet_capture.captured) {
            Write-Host "    >> captura de pacotes salva: $($ep.packet_capture.pcapng_path) (abrir no Wireshark)"
        } else {
            Write-Host "    >> captura de pacotes nao realizada: $($ep.packet_capture.reason)"
        }
    }
}
Write-Host ""
Write-Host "-- GTI (resolucao DNS, sem conexao persistente) --"
foreach ($gh in $result.gti_dns.Keys) {
    $g = $result.gti_dns[$gh]
    Write-Host "  $gh : resolve=$($g.resolved)"
}
Write-Host ""
Write-Host "Disco livre: $($result.disk_free_pct)%"
Write-Host "Proxy WinHTTP: $($result.winhttp_proxy)"
Write-Host ""
Write-Host "=============================================="
Write-Host "VEREDITO GERAL: $($result.verdict)"
Write-Host "=============================================="
Write-Host "Resultado salvo em: $outFile"

if ($ValidateComm) {
    Write-Host ""
    Write-Host "=============================================="
    Write-Host "   RELATORIO DE VALIDACAO DE COMUNICACAO REAL"
    Write-Host "=============================================="
    Write-Host "Host: $($result.hostname)  |  Janela monitorada: $CaptureSeconds segundos  |  $(Get-Date -Format 'dd/MM/yyyy HH:mm:ss')"
    Write-Host ""

    $anyFailure = $false
    $anyInconclusive = $false
    $anySkipped = $false
    foreach ($key in $result.comm_validation.Keys) {
        $v = $result.comm_validation[$key]
        $comp = $result.components[$key]
        $label = $comp.label

        if ($v.reason) {
            $anySkipped = $true
            Write-Host ("  [{0,-24}] N/A         - {1}" -f $label, $v.reason) -ForegroundColor DarkGray
            continue
        }

        if ($v.validated) {
            Write-Host ("  [{0,-24}] OK          - comunicando ({1}/{2} amostras) -> {3}" -f $label, $v.hit_count, $v.sample_count, ($v.distinct_endpoints_seen -join '; ')) -ForegroundColor Green
        } elseif ($v.window_sufficient) {
            $anyFailure = $true
            Write-Host ("  [{0,-24}] FALHA       - 0 de {1} amostras em {2}s (> intervalo esperado ~{3}s) - CONFIRMADO" -f $label, $v.sample_count, $CaptureSeconds, $v.expected_interval_sec) -ForegroundColor Red
        } else {
            $anyInconclusive = $true
            Write-Host ("  [{0,-24}] INCONCLUSIVO - 0 em {1}s, mas intervalo esperado e ~{2}s (janela curta demais). Rode com -CaptureSeconds {2}" -f $label, $CaptureSeconds, $v.expected_interval_sec) -ForegroundColor Yellow
        }
    }

    Write-Host ""
    Write-Host "----------------------------------------------"
    if ($anyFailure) {
        Write-Host "VEREDITO: FALHA DE REDE CONFIRMADA em um ou mais modulos acima." -ForegroundColor Red
        Write-Host ""
        Write-Host "Evidencia: o processo do modulo esta rodando normalmente (sistema operacional OK)," -ForegroundColor Red
        Write-Host "mas NENHUMA conexao de rede foi observada para o destino Trellix esperado durante uma" -ForegroundColor Red
        Write-Host "janela MAIOR que o intervalo de check-in tipico desse modulo (amostras repetidas, nao" -ForegroundColor Red
        Write-Host "um unico instante isolado). Isso e consistente com bloqueio de rede (firewall/proxy/" -ForegroundColor Red
        Write-Host "SSL-inspection) especifico desse(s) modulo(s) - nao com falha de instalacao." -ForegroundColor Red
    }
    if ($anyInconclusive) {
        Write-Host ""
        Write-Host "ATENCAO: um ou mais modulos ficaram INCONCLUSIVOS - nao houve tempo suficiente" -ForegroundColor Yellow
        Write-Host "de observacao pra confirmar ou descartar falha (o intervalo de check-in esperado" -ForegroundColor Yellow
        Write-Host "e maior que a janela usada). Rode de novo com -CaptureSeconds maior conforme sugerido" -ForegroundColor Yellow
        Write-Host "acima antes de tirar conclusao sobre esse(s) modulo(s)." -ForegroundColor Yellow
    }
    if (-not $anyFailure -and -not $anyInconclusive) {
        if ($anySkipped -and (@($result.comm_validation.Values | Where-Object { $_.validated }).Count -eq 0)) {
            Write-Host "VEREDITO: nenhum modulo presente para validar nesta maquina." -ForegroundColor DarkGray
        } else {
            Write-Host "VEREDITO: TODOS OS MODULOS PRESENTES ESTAO COMUNICANDO NORMALMENTE." -ForegroundColor Green
            Write-Host "Confirmado por amostragem repetida de conexao real ao longo de $CaptureSeconds segundos," -ForegroundColor Green
            Write-Host "nao apenas um teste de porta isolado." -ForegroundColor Green
        }
    }
    if ($result.comm_validation_pcap) {
        Write-Host ""
        Write-Host "Evidencia adicional (captura de pacotes, bonus): $($result.comm_validation_pcap)"
    } elseif ($result.comm_validation_pcap_error) {
        Write-Host ""
        Write-Host "Captura de pacotes (pcap) nao gerada: $($result.comm_validation_pcap_error)" -ForegroundColor DarkGray
    }
    Write-Host "=============================================="
}

# ---------- RESUMO FINAL (linguagem simples - pra quem so quer saber se esta OK) ----------
# Tudo que foi coletado acima e tecnico e detalhado de proposito (prova auditavel). Esse
# resumo sintetiza tudo isso numa leitura rapida: qualquer pessoa (suporte, operador, nao
# so quem escreveu o script) consegue olhar isso e saber na hora se esta tudo bem ou nao,
# sem precisar ler o relatorio inteiro.
Write-Host ""
Write-Host "=============================================="
Write-Host "   RESUMO (leia isto primeiro)"
Write-Host "=============================================="
$compLabels = [ordered]@{ agent_epo = "Agente / ePO"; edr_hx = "EDR / HX"; dxl = "DXL Client" }
$anyRealFailure = $false
$anyRealInconclusive = $false
foreach ($key in $compLabels.Keys) {
    $label = $compLabels[$key]
    $soVerdict = $componentVerdicts[$key]
    $cv = if ($result.comm_validation.Contains($key)) { $result.comm_validation[$key] } else { $null }

    if ($soVerdict -ne "OK" -and $soVerdict -ne $null) {
        Write-Host ("  [FALHA]        {0,-14} - problema no SISTEMA: {1}" -f $label, $soVerdict) -ForegroundColor Red
        $anyRealFailure = $true
    } elseif ($cv -and $cv.reason -eq "componente nao presente nesta maquina") {
        Write-Host ("  [N/A]          {0,-14} - nao instalado nesta maquina" -f $label) -ForegroundColor DarkGray
    } elseif ($cv -and $cv.validated) {
        Write-Host ("  [OK]           {0,-14} - comunicando normalmente com a nuvem Trellix (confirmado agora, nao so configuracao)" -f $label) -ForegroundColor Green
    } elseif ($cv -and $cv.window_sufficient -and -not $cv.validated) {
        $anyRealFailure = $true
        # pega a atribuicao do primeiro endpoint relacionado que estiver falhando, se tiver
        $relatedEps = @($endpointMap[$key] | ForEach-Object { $result.endpoints[$_] } | Where-Object { $_ -and $_.attribution })
        $attrNote = if ($relatedEps) { " - provavel causa: $($relatedEps[0].attribution)" } else { "" }
        Write-Host ("  [FALHA]        {0,-14} - SEM comunicacao real confirmada em {1}s{2}" -f $label, $CaptureSeconds, $attrNote) -ForegroundColor Red
    } elseif ($cv) {
        $anyRealInconclusive = $true
        Write-Host ("  [INCOMPLETO]   {0,-14} - janela de teste curta demais, rode de novo com -CaptureSeconds {1}" -f $label, $cv.expected_interval_sec) -ForegroundColor Yellow
    } else {
        Write-Host ("  [?]            {0,-14} - nao avaliado (SO ja marcado OK, validacao de comunicacao desligada ou pulada)" -f $label) -ForegroundColor DarkGray
    }
}
Write-Host ""
if ($anyRealFailure) {
    Write-Host "VEREDITO FINAL: PROBLEMA CONFIRMADO em um ou mais modulos acima. Isso NAO e suposicao -" -ForegroundColor Red
    Write-Host "e baseado em amostragem real de conexao, nao so teste de porta. Ver 'provavel causa' acima" -ForegroundColor Red
    Write-Host "e os detalhes tecnicos no relatorio completo (pcap/traceroute anexados quando disponivel)." -ForegroundColor Red
} elseif ($anyRealInconclusive) {
    Write-Host "VEREDITO FINAL: TESTE INCOMPLETO - um ou mais modulos precisam de janela maior antes de" -ForegroundColor Yellow
    Write-Host "dar veredito definitivo. Rode de novo com -CaptureSeconds maior conforme sugerido acima." -ForegroundColor Yellow
} else {
    Write-Host "VEREDITO FINAL: TUDO OK. Nenhuma acao necessaria." -ForegroundColor Green
}
Write-Host "=============================================="
