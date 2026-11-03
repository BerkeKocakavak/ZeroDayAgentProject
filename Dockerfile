FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /workspace

COPY config.json data_prep.py rag_engine.py llm.py /workspace/
COPY setup/cve_benchmark.py /workspace/setup/cve_benchmark.py

CMD ["python", "setup/cve_benchmark.py"]