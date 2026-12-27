# Optimus Prime — imagen oficial (solo biblioteca estándar, sin dependencias).
# Uso autorizado: contrato de alcance, puerta de seguridad y evidencia íntegra.
FROM python:3.12-slim

# Metadatos de la imagen.
LABEL org.opencontainers.image.title="Optimus Prime" \
      org.opencontainers.image.description="Agente autónomo de red team en español, solo para uso autorizado." \
      org.opencontainers.image.source="https://github.com/HackingByJT/optimus-prime" \
      org.opencontainers.image.licenses="Apache-2.0"

# No escribir .pyc y volcar la salida sin búfer (logs en vivo).
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

# Instala el paquete (sin dependencias externas: usa solo la stdlib).
COPY pyproject.toml README.md ./
COPY optimus ./optimus
RUN pip install --no-cache-dir . \
    && useradd --create-home --uid 1000 optimus

# Datos persistentes (estado SQLite y evidencia) montables como volumen.
RUN mkdir -p /datos && chown optimus:optimus /datos
VOLUME ["/datos"]

USER optimus
WORKDIR /datos

# El panel escucha SOLO en 127.0.0.1 (dentro del contenedor). Para abrirlo
# desde el host en Linux: docker run --network host ... optimus web --puerto 8787
# y navega a http://127.0.0.1:8787/. El token sale por consola al arrancar.
ENTRYPOINT ["optimus"]
CMD ["--help"]
