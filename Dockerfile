FROM python:3.12-slim
WORKDIR /app
RUN pip install --no-cache-dir jsonschema fastapi "uvicorn[standard]" google-auth requests google-cloud-firestore google-cloud-bigquery google-cloud-secret-manager
COPY src ./src
COPY data ./data
ENV PYTHONPATH=/app/src MANDATE_SERVE=1 MANDATE_TRUST_BEARER=1 PYTHONUNBUFFERED=1
CMD ["sh", "-c", "uvicorn ${MANDATE_APP:-mandate.estate.service:app} --host 0.0.0.0 --port ${PORT:-8080}"]
