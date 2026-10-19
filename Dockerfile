# Probe runs in a container; Ollama stays on the host (the model is big and
# already installed). The container reaches it via host.docker.internal.
FROM python:3.12-slim

WORKDIR /app

# Install deps first so Docker caches this layer when only source changes.
COPY pyproject.toml README.md ./
COPY src ./src
RUN pip install --no-cache-dir -e .

# Attack library, target specs, and sample apps.
COPY targets ./targets
COPY sample_apps ./sample_apps

# Talk to Ollama on the host, not inside the container.
ENV OLLAMA_URL=http://host.docker.internal:11434
ENV TARGET_MODEL=llama3.2:3b

ENTRYPOINT ["probe"]
CMD ["--help"]
