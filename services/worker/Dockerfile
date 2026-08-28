# Task 7: ECS Fargate worker image.
# python:3.13-slim per the approved tech choice. In-process ADOT SDK
# auto-instrumentation via `opentelemetry-instrument`; no ADOT Collector (R2).
FROM python:3.13-slim

ENV PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt \
    && opentelemetry-bootstrap -a install

COPY worker.py .

# ADOT/OTel configuration. The X-Ray propagator plus W3C tracecontext lets the
# worker both read the producer's context and forward it to AgentCore.
ENV OTEL_PROPAGATORS=tracecontext,baggage,xray \
    OTEL_PYTHON_ID_GENERATOR=xray \
    OTEL_SERVICE_NAME=ecs-worker \
    OTEL_TRACES_EXPORTER=otlp

# opentelemetry-instrument wraps the process for in-process auto-instrumentation.
ENTRYPOINT ["opentelemetry-instrument", "python", "worker.py"]
