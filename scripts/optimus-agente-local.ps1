# Agente local WiFi/LAN de Optimus Prime (Windows).
# Uso: powershell -ExecutionPolicy Bypass -File .\optimus-agente-local.ps1 -Contrato contrato.json
param([string]$Contrato = "examples\contrato-wifi-lan.json")
$ErrorActionPreference = "Stop"
$py = Get-Command py -ErrorAction SilentlyContinue
if (-not $py) { $py = Get-Command python -ErrorAction SilentlyContinue }
if (-not $py) {
    Write-Host "Falta Python 3: instalalo desde python.org marcando 'Add python.exe to PATH'."
    exit 1
}
& $py.Source -m optimus agente recolectar $Contrato
Write-Host "Listo: optimus-agente-local.json (importalo al encargo en el VPS/panel)."
