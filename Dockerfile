FROM python:3.11-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 HOME=/home/goblin
WORKDIR /opt/goblin
COPY pyproject.toml README.md LICENSE ./
COPY docs/ ./docs/
COPY goblin_core/ ./goblin_core/
RUN apt-get update \
    && apt-get install -y --no-install-recommends chromium bubblewrap socat util-linux python3-requests \
    && rm -rf /var/lib/apt/lists/* \
    && python -m pip install --no-cache-dir ".[server,browser]" \
    && mkdir -p /state /home/goblin \
    && chown 65532:65532 /state /home/goblin \
    && chmod 0700 /state /home/goblin
USER 65532:65532
ENTRYPOINT ["goblin-public", "--state", "/state"]
CMD ["show-setup"]
