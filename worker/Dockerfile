# Build context: repository root (needs contracts/).
FROM python:3.13-slim
RUN useradd --system --uid 10002 worker
WORKDIR /app
COPY worker/pyproject.toml worker/pyproject.toml
COPY worker/medsecure_worker worker/medsecure_worker
RUN pip install --no-cache-dir ./worker
COPY contracts /app/contracts
USER worker
EXPOSE 8000
CMD ["uvicorn", "medsecure_worker.app:app", "--host", "0.0.0.0", "--port", "8000"]
