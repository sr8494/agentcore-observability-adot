# Task 8: AgentCore runtime agent image (ARM64 is AgentCore's default arch).
FROM public.ecr.aws/docker/library/python:3.13-slim

ENV PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt \
    && opentelemetry-bootstrap -a install

COPY app.py .

# AgentCore built-in observability: enable the flag and run under OTel
# auto-instrumentation. No ADOT Collector (R2).
ENV AGENT_OBSERVABILITY_ENABLED=true \
    OTEL_PROPAGATORS=tracecontext,baggage,xray \
    OTEL_PYTHON_ID_GENERATOR=xray \
    OTEL_SERVICE_NAME=agentcore-agent

# AgentCore Runtime invokes the container over HTTP on port 8080.
EXPOSE 8080
ENTRYPOINT ["opentelemetry-instrument", "python", "app.py"]
