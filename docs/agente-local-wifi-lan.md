# Agente local WiFi/LAN (Fase 15)

El VPS no ve tu red local ni tiene WiFi. Para revisar una red donde
estás conectado por WiFi, el agente corre en **tu PC dentro de esa
red** y exporta un JSON que luego importas al encargo del panel.

Solo toca lo que el contrato declara: objetivos `cidr`/`ip` (LAN,
máximo 256 hosts) y `wifi` con SSID/BSSID. Escaneo WiFi pasivo
(`netsh` en Windows, `nmcli` en Linux): sin desautenticación, sin
DoS, sin inyección. Sin modo monitor detecta SSID/BSSID/canal/señal y
cifrado; WPS y clientes asociados requieren captura con adaptador en
modo monitor (`wifi analizar-csv`).

## Windows (PowerShell)

```powershell
cd $HOME\Desktop
git clone https://github.com/HackingByJT/optimus-prime
cd optimus-prime
# Edita examples\contrato-wifi-lan.json: tu CIDR, SSID y BSSID reales,
# autorización y ventana vigentes.
py -m optimus agente recolectar examples\contrato-wifi-lan.json
```

Genera `optimus-agente-local.json` con hosts, puertos abiertos, APs
propios y hallazgos. Sin Python: instala Python 3 desde python.org
(marca «Add python.exe to PATH») o usa `scripts\optimus-agente-local.ps1`.

## Linux

```bash
python3 -m optimus agente recolectar examples/contrato-wifi-lan.json
```

## Importar al encargo (panel/informe)

Sube el JSON al VPS y regístralo en el encargo creado con el mismo
contrato; los hallazgos aparecen en el panel y en el informe:

```bash
python3 -m optimus agente importar optimus-agente-local.json \
  --contrato contrato-wifi-lan.json --encargo <id>
```

Al importar con `--contrato`, todo hallazgo fuera del alcance se
descarta. Registrar dos veces no duplica.
