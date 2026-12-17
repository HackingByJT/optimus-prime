# AD Lab de Optimus Prime

Samba AD DC real y aislado para medir la Fase 12. Guía completa:
[`docs/fase-ad-lab.md`](../../docs/fase-ad-lab.md).

```bash
bash lab/ad/scripts/levantar.sh
bash lab/ad/scripts/corrida.sh
bash lab/ad/scripts/detener.sh
# Reset total:
bash lab/ad/scripts/reset.sh --confirmar
```

Sin puertos públicos, red Docker interna `10.77.10.0/29`, dominio
`lab.optimus.invalid` y secretos generados localmente en
`.lab-secrets/` (nunca subirlos).
