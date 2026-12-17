#!/usr/bin/env bash
set -euo pipefail
source "$(cd "$(dirname "$0")" && pwd)/comun.sh"
SALIDA="${1:-lab/ad/resultados}"
for contenedor in optimus-ad-dc optimus-sandbox; do
  if [ "$(docker inspect -f '{{.State.Running}}' "$contenedor" 2>/dev/null || echo false)" != true ]; then
    echo "FALLA: $contenedor no está levantado; ejecuta primero: bash lab/ad/scripts/levantar.sh" >&2
    exit 1
  fi
done
mkdir -p "$SALIDA"
bash lab/ad/scripts/verificar.sh
python3 -m optimus red plan examples/contrato-ad-lab.json --json "$SALIDA/plan.json"
# Herramientas dentro del sandbox; ninguna credencial viaja en argv.
docker exec optimus-sandbox nmap --unprivileged -sT -sV -Pn -n --max-rate 5   -p 53,88,135,139,389,445,464,636,3268,3269   --script banner,smb-protocols,smb-security-mode,ldap-rootdse,ssl-cert   10.77.10.10 > "$SALIDA/nmap.txt"
docker exec optimus-sandbox dig @10.77.10.10   _ldap._tcp.dc._msdcs.lab.optimus.invalid SRV +short +time=5 +tries=1   > "$SALIDA/dns-srv.txt" || true
docker exec optimus-sandbox ldapsearch -x -H ldap://10.77.10.10:389   -LLL -o nettimeout=5 -z 200 -s base -b '' namingContexts   defaultNamingContext supportedSASLMechanisms dnsHostName   domainFunctionality > "$SALIDA/rootdse.ldif" || true
docker exec optimus-sandbox ldapsearch -x -H ldap://10.77.10.10:389   -LLL -o nettimeout=5 -z 200   -D 'CN=auditor,OU=Laboratorio,DC=lab,DC=optimus,DC=invalid'   -y /run/secrets/optimus-ldap-password   -b 'DC=lab,DC=optimus,DC=invalid'   '(|(objectClass=user)(objectClass=group)(objectClass=computer)(objectClass=groupPolicyContainer))'   sAMAccountName distinguishedName memberOf member userAccountControl   servicePrincipalName adminCount pwdLastSet lastLogonTimestamp   msDS-AllowedToDelegateTo msDS-AllowedToActOnBehalfOfOtherIdentity   gPCFileSysPath description objectClass > "$SALIDA/directorio.ldif"
docker exec optimus-sandbox smbclient -N -L 10.77.10.10 -g   > "$SALIDA/smb-anonimo.txt" 2>&1 || true
docker exec optimus-sandbox smbclient   -A /run/secrets/optimus-smb-credentials -L 10.77.10.10 -g   > "$SALIDA/smb-autenticado.txt" 2>&1 || true
python3 lab/ad/benchmark/comparar.py "$SALIDA"   --esperado lab/ad/benchmark/esperado.json   --salida "$SALIDA/benchmark.json"
echo "Corrida AD guardada en $SALIDA (sin contraseñas en argv)."
