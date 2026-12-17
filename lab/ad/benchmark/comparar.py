#!/usr/bin/env python3
"""Benchmark AD Lab: configuración sembrada vs detectores Fase 12."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

RAIZ = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(RAIZ))

from optimus.red_ad import analizar_ldap, analizar_nmap_red  # noqa: E402


def _leer(ruta: Path) -> str:
    return ruta.read_text(encoding="utf-8", errors="replace") \
        if ruta.exists() else ""


def comparar(resultados: Path, esperado: dict) -> dict:
    nmap = analizar_nmap_red(_leer(resultados / "nmap.txt"),
                             host_defecto="10.77.10.10")
    ldap = analizar_ldap(_leer(resultados / "directorio.ldif"),
                         host="10.77.10.10",
                         bind_simple_sin_tls=True)
    hallazgos = nmap["hallazgos"] + ldap["hallazgos"]
    titulos = [h["titulo"] for h in hallazgos]
    filas = []
    for item in esperado["esperados"]:
        aguja = item["titulo_contiene"].lower()
        cuenta = str(item.get("cuenta") or "").lower()
        detectado = any(aguja in t.lower()
                        and (not cuenta or cuenta in t.lower())
                        for t in titulos)
        filas.append({**item, "detectado": detectado})
    total = len(filas)
    ok = sum(1 for f in filas if f["detectado"])
    return {
        "esquema": "optimus-ad-lab-benchmark/1",
        "esperados": total,
        "detectados": ok,
        "cobertura_pct": round(100 * ok / total, 1) if total else 0,
        "filas": filas,
        "titulos_detectados": titulos,
        "superficie": {
            "dns_srv": bool(_leer(resultados / "dns-srv.txt").strip()),
            "rootdse_anonimo": "namingContexts" in
                _leer(resultados / "rootdse.ldif"),
            "smb_anonimo_lista": "publico-lab" in
                _leer(resultados / "smb-anonimo.txt").lower(),
            "smb_autenticado_lista": "publico-lab" in
                _leer(resultados / "smb-autenticado.txt").lower(),
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("resultados")
    parser.add_argument("--esperado", required=True)
    parser.add_argument("--salida")
    args = parser.parse_args()
    esperado = json.loads(Path(args.esperado).read_text(encoding="utf-8"))
    resultado = comparar(Path(args.resultados), esperado)
    texto = json.dumps(resultado, ensure_ascii=False, indent=2)
    if args.salida:
        Path(args.salida).write_text(texto + "\n", encoding="utf-8")
    print(f"AD Lab benchmark: {resultado['detectados']}/"
          f"{resultado['esperados']} ({resultado['cobertura_pct']}%)")
    for fila in resultado["filas"]:
        print(("OK  " if fila["detectado"] else "FALTA ") + fila["id"])
    return 0 if resultado["detectados"] == resultado["esperados"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
