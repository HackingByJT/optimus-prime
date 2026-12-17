<#
.SYNOPSIS
  Abre los túneles SSH de ARTEX y Optimus Prime con un solo comando.

.DESCRIPTION
  Uso diario en Windows PowerShell:
    .\optimus-tuneles.ps1

  Deja esta ventana abierta. ARTEX queda en http://localhost:8787 y
  Optimus Prime en http://localhost:8790. Si la conexión se cae, el
  script la reabre solo; Ctrl+C la detiene de verdad. Lleva
  keepalive (latido SSH cada 30 s) para que el NAT de un hotspot
  móvil no mate el túnel sin tráfico a los pocos minutos.

  La contraseña la pide ssh directamente: este script no la guarda,
  no la muestra y no la recibe como parámetro.
#>
[CmdletBinding()]
param(
    [string]$Servidor = "root@85.208.156.70",
    [ValidateRange(1, 65535)]
    [int]$PuertoArtex = 8787,
    [ValidateRange(1, 65535)]
    [int]$PuertoOptimus = 8790,
    [ValidateRange(1, 300)]
    [int]$EsperaReconexion = 5,
    [switch]$SinReintento
)

$ErrorActionPreference = "Stop"

if ($Servidor -notmatch '^[A-Za-z0-9._-]+@[A-Za-z0-9.-]+$') {
    Write-Host "Error: servidor no válido. Ejemplo: -Servidor root@85.208.156.70" -ForegroundColor Red
    exit 2
}
if ($PuertoArtex -eq $PuertoOptimus) {
    Write-Host "Error: ARTEX y Optimus no pueden compartir el mismo puerto local." -ForegroundColor Red
    exit 2
}
if (-not (Get-Command ssh -ErrorAction SilentlyContinue)) {
    Write-Host "Error: no encuentro ssh. Instala el cliente OpenSSH de Windows y reintenta." -ForegroundColor Red
    exit 2
}

Write-Host ""
Write-Host "Túneles Optimus Prime + ARTEX" -ForegroundColor Cyan
Write-Host "  ARTEX:   http://localhost:$PuertoArtex"
Write-Host "  Optimus: http://localhost:$PuertoOptimus"
Write-Host "Deja esta ventana abierta. Para cerrar los túneles: Ctrl+C."
Write-Host ""

$intento = 0
while ($true) {
    $intento++
    if ($intento -gt 1) {
        Write-Host "Reabriendo túneles (intento $intento)…" -ForegroundColor Yellow
    } else {
        Write-Host "Conectando con $Servidor…" -ForegroundColor Yellow
    }

    & ssh -N `
        -L "${PuertoArtex}:127.0.0.1:${PuertoArtex}" `
        -L "${PuertoOptimus}:127.0.0.1:${PuertoOptimus}" `
        -o ExitOnForwardFailure=yes `
        -o ServerAliveInterval=30 `
        -o ServerAliveCountMax=3 `
        -o TCPKeepAlive=yes `
        $Servidor
    $codigo = $LASTEXITCODE

    if ($SinReintento) {
        exit $codigo
    }
    Write-Host ""
    Write-Host "La conexión se cerró (código $codigo)." -ForegroundColor Yellow
    Write-Host "Si dice que el puerto ya está en uso, cierra la otra ventana de túneles."
    Write-Host "Reintento en $EsperaReconexion segundos… Ctrl+C para salir."
    Start-Sleep -Seconds $EsperaReconexion
}
