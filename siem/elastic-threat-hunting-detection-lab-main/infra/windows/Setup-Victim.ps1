<#
.SYNOPSIS
  Prepara a VM Windows "vítima" do lab: auditoria, logging de PowerShell, Sysmon e Winlogbeat.

.DESCRIPTION
  Execute como Administrador em uma VM ISOLADA de laboratório (snapshot antes!).
  Pré-requisitos (baixe manualmente dos sites oficiais e informe os caminhos):
    - Sysmon64.exe        (Microsoft Sysinternals)
    - Winlogbeat (zip)    (Elastic, mesma versão do STACK_VERSION)

.EXAMPLE
  .\Setup-Victim.ps1 -ElkHost 192.168.56.10 -ElasticPassword 'SenhaDoLab' `
      -SysmonPath C:\Tools\Sysmon64.exe -WinlogbeatZip C:\Tools\winlogbeat-8.17.0-windows-x86_64.zip
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string] $ElkHost,
    [Parameter(Mandatory)] [string] $ElasticPassword,
    [Parameter(Mandatory)] [string] $SysmonPath,
    [Parameter(Mandatory)] [string] $WinlogbeatZip,
    [string] $InstallDir = 'C:\Program Files\Winlogbeat'
)

$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path

function Write-Step($msg) { Write-Host "[+] $msg" -ForegroundColor Cyan }

if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Execute este script como Administrador.'
}

# ---------------------------------------------------------------------------
# 1. Advanced Audit Policy — visibilidade nativa do Windows
# ---------------------------------------------------------------------------
Write-Step 'Configurando Advanced Audit Policy'
$audit = @(
    @{ Sub = 'Logon';                       S = 'enable'; F = 'enable' }  # 4624/4625
    @{ Sub = 'Special Logon';               S = 'enable'; F = 'disable' } # 4672
    @{ Sub = 'Credential Validation';       S = 'enable'; F = 'enable' }  # 4776
    @{ Sub = 'User Account Management';     S = 'enable'; F = 'enable' }  # 4720/4722/4726
    @{ Sub = 'Security Group Management';   S = 'enable'; F = 'enable' }  # 4732
    @{ Sub = 'Process Creation';            S = 'enable'; F = 'disable' } # 4688
    @{ Sub = 'Other Object Access Events';  S = 'enable'; F = 'enable' }  # 4698 (tarefas agendadas)
    @{ Sub = 'Audit Policy Change';         S = 'enable'; F = 'enable' }  # 4719
    @{ Sub = 'Security System Extension';   S = 'enable'; F = 'enable' }  # 4697
)
foreach ($a in $audit) {
    auditpol /set /subcategory:"$($a.Sub)" /success:$($a.S) /failure:$($a.F) | Out-Null
}

# Linha de comando no evento 4688
New-Item -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit' -Force | Out-Null
Set-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit' `
    -Name 'ProcessCreationIncludeCmdLine_Enabled' -Value 1 -Type DWord

# ---------------------------------------------------------------------------
# 2. PowerShell Script Block + Module Logging (EID 4104 / 4103)
# ---------------------------------------------------------------------------
Write-Step 'Habilitando PowerShell Script Block e Module Logging'
$psBase = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell'
New-Item -Path "$psBase\ScriptBlockLogging" -Force | Out-Null
Set-ItemProperty -Path "$psBase\ScriptBlockLogging" -Name 'EnableScriptBlockLogging' -Value 1 -Type DWord
New-Item -Path "$psBase\ModuleLogging\ModuleNames" -Force | Out-Null
Set-ItemProperty -Path "$psBase\ModuleLogging" -Name 'EnableModuleLogging' -Value 1 -Type DWord
Set-ItemProperty -Path "$psBase\ModuleLogging\ModuleNames" -Name '*' -Value '*' -Type String

# Aumenta o tamanho dos logs para não perder evidência durante as simulações
wevtutil sl Security /ms:524288000
wevtutil sl 'Microsoft-Windows-PowerShell/Operational' /ms:262144000

# ---------------------------------------------------------------------------
# 3. Sysmon
# ---------------------------------------------------------------------------
Write-Step 'Instalando/atualizando Sysmon'
$sysmonCfg = Join-Path $here 'sysmon-config.xml'
if (Get-Service -Name Sysmon64 -ErrorAction SilentlyContinue) {
    & $SysmonPath -c $sysmonCfg
} else {
    & $SysmonPath -accepteula -i $sysmonCfg
}

# ---------------------------------------------------------------------------
# 4. Winlogbeat
# ---------------------------------------------------------------------------
Write-Step 'Instalando Winlogbeat'
$tmp = Join-Path $env:TEMP 'winlogbeat-extract'
Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue
Expand-Archive -Path $WinlogbeatZip -DestinationPath $tmp -Force
$extracted = Get-ChildItem $tmp -Directory | Select-Object -First 1
if (Test-Path $InstallDir) {
    Stop-Service winlogbeat -ErrorAction SilentlyContinue
    Remove-Item $InstallDir -Recurse -Force
}
Move-Item $extracted.FullName $InstallDir

$cfg = Get-Content (Join-Path $here 'winlogbeat.yml') -Raw
$cfg = $cfg -replace 'ELK_HOST', $ElkHost
Set-Content -Path (Join-Path $InstallDir 'winlogbeat.yml') -Value $cfg -Encoding UTF8

Push-Location $InstallDir
try {
    # Senha via keystore (não fica em texto claro no YAML)
    .\winlogbeat.exe keystore create --force | Out-Null
    $ElasticPassword | .\winlogbeat.exe keystore add ES_PWD --stdin --force | Out-Null

    .\winlogbeat.exe test config -c .\winlogbeat.yml -e
    .\winlogbeat.exe test output -c .\winlogbeat.yml -e
    .\winlogbeat.exe setup -e   # index template, ILM e dashboards padrão
    PowerShell.exe -ExecutionPolicy Bypass -File .\install-service-winlogbeat.ps1
    Start-Service winlogbeat
} finally {
    Pop-Location
}

Write-Step 'Concluído. Verifique em Kibana > Discover (data view winlogbeat-*).'
