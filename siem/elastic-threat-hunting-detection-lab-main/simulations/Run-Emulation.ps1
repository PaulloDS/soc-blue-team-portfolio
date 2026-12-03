<#
.SYNOPSIS
  Orquestra emulação de adversário no lab usando o Atomic Red Team (Red Canary) como motor.

.DESCRIPTION
  Este script NÃO contém payloads ofensivos próprios. Ele apenas:
    1) dispara testes do Atomic Red Team por ID de técnica MITRE ATT&CK;
    2) registra um "ground truth" (horário UTC, técnica, host) para medir cobertura depois;
    3) chama a rotina de cleanup do próprio Atomic Red Team ao final.

  A execução real das técnicas (e toda a responsabilidade por elas) fica na ferramenta
  externa, pública e versionada, que você instala a partir da fonte oficial — ver
  docs/02-instalacao.md. Rode SOMENTE em VM de laboratório isolada, com snapshot prévio.

  Referência: https://github.com/redcanaryco/invoke-atomicredteam

.EXAMPLE
  .\Run-Emulation.ps1 -Plan .\plan-discovery.txt
  .\Run-Emulation.ps1 -Techniques T1547.001,T1053.005
  .\Run-Emulation.ps1 -Techniques T1547.001 -Cleanup
#>
[CmdletBinding()]
param(
    # Lista de técnicas (ex.: T1059.001) OU um arquivo de plano com uma técnica por linha.
    [string[]] $Techniques,
    [string]   $Plan,
    [int]      $DelaySeconds = 20,
    [switch]   $CheckPrereqs,
    [switch]   $Cleanup,
    [string]   $GroundTruthPath = "$PSScriptRoot\..\reports\ground-truth.csv"
)

$ErrorActionPreference = 'Stop'

if (-not (Get-Command Invoke-AtomicTest -ErrorAction SilentlyContinue)) {
    throw @'
Invoke-AtomicTest não encontrado. Instale o Invoke-AtomicRedTeam a partir da fonte oficial
(veja docs/02-instalacao.md) e importe o módulo nesta sessão antes de rodar este script.
'@
}

# Resolve a lista de técnicas (parâmetro direto ou arquivo de plano)
if ($Plan) {
    if (-not (Test-Path $Plan)) { throw "Plano não encontrado: $Plan" }
    $Techniques = Get-Content $Plan | Where-Object { $_ -and $_ -notmatch '^\s*#' } | ForEach-Object { $_.Trim() }
}
if (-not $Techniques) { throw 'Informe -Techniques ou -Plan.' }

function Write-GroundTruth {
    param([string] $Id, [string] $Phase)
    $row = [pscustomobject]@{
        timestamp_utc = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
        host          = $env:COMPUTERNAME
        technique_id  = $Id
        phase         = $Phase   # prereq | execute | cleanup
        source        = 'atomic-red-team'
    }
    $dir = Split-Path $GroundTruthPath -Parent
    if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    $row | Export-Csv -Path $GroundTruthPath -Append -NoTypeInformation -Encoding UTF8
    Write-Host ("[{0}] {1} ({2})" -f $row.timestamp_utc, $Id, $Phase) -ForegroundColor Yellow
}

foreach ($t in $Techniques) {
    if ($Cleanup) {
        Write-GroundTruth $t 'cleanup'
        Invoke-AtomicTest $t -Cleanup
        continue
    }

    if ($CheckPrereqs) {
        Write-GroundTruth $t 'prereq'
        Invoke-AtomicTest $t -CheckPrereqs
        Invoke-AtomicTest $t -GetPrereqs
    }

    Write-GroundTruth $t 'execute'
    # -Confirm para você revisar cada teste antes de executar. Remova em execução não interativa.
    Invoke-AtomicTest $t -Confirm:$true

    Start-Sleep -Seconds $DelaySeconds
}

Write-Host "`n[OK] Emulação concluída. Ground truth em: $GroundTruthPath" -ForegroundColor Green
Write-Host "    Compare com os alertas do Detection Engine (tools/measure-coverage.py)." -ForegroundColor Green
