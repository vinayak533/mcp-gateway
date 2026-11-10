# MCP Security Gateway: container image.
#
#   docker build -t mcp-gateway:0.1.0 .
#   docker run -i --rm -v "$PWD/config:/app/config:ro" -v "$PWD/logs:/app/logs" mcp-gateway:0.1.0
#
# The embedding model is downloaded at build time, so the container never
# reaches the network at runtime. It runs as a non-root user. Mount your own
# config/ (gateway.yaml + policies.yaml) and a writable logs/ for the audit log.
# The gateway never reads a config from its working directory, so the image
# names it with MCP_GATEWAY_CONFIG (policies.yaml next to it is found).
#
# Note: stdio downstream servers run *inside* this container, so their
# commands must exist in the image (the example servers do).

FROM python:3.12-slim-bookworm AS build
ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /src
COPY requirements.lock pyproject.toml README.md ./
COPY src ./src
RUN python -m venv /opt/venv \
 && /opt/venv/bin/pip install --require-hashes -r requirements.lock \
 && /opt/venv/bin/pip install --no-deps .
# Bake the model into the image (and nothing else from the network at runtime).
RUN FASTEMBED_CACHE_PATH=/opt/models /opt/venv/bin/python -c \
    "from pathlib import Path; from mcp_gateway.index import FastEmbedEmbedder; \
FastEmbedEmbedder('BAAI/bge-base-en-v1.5', Path('/opt/models'), allow_download=True)"

FROM python:3.12-slim-bookworm
ENV PYTHONUNBUFFERED=1 \
    PATH=/opt/venv/bin:$PATH \
    FASTEMBED_CACHE_PATH=/opt/models \
    HF_HUB_OFFLINE=1 \
    MCP_GATEWAY_CONFIG=/app/config/gateway.yaml
RUN useradd --create-home --uid 10001 --shell /usr/sbin/nologin gateway
COPY --from=build /opt/venv /opt/venv
COPY --from=build --chown=root:root /opt/models /opt/models
WORKDIR /app
COPY --chown=root:root config ./config
COPY --chown=root:root examples ./examples
RUN mkdir -p logs .cache/examples && chown gateway:gateway logs .cache/examples
USER gateway
ENTRYPOINT ["veto-mcp"]
