FROM python:3.15-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    DOCS_DIR=/workspace/docs

RUN apt-get update && \
    apt-get install -y --no-install-recommends git && \
    rm -rf /var/lib/apt/lists/*

WORKDIR /workspace
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN pip install --no-cache-dir .

RUN git config --global user.name "LLM Notes Bot" && \
    git config --global user.email "bot@localhost" && \
    git config --global --add safe.directory /workspace/docs

EXPOSE 8000 8001
