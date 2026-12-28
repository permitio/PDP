FROM ghcr.io/astral-sh/uv:0.14.0@sha256:63f073253f2826c7776cfd6072c08003422c4ada0ed87c7edc734ad2358f2c7f AS uv

FROM python:3.14.11-alpine3.24@sha256:648478d95d4e8bc6962522ad90027fbef3ffce2cfe17f964138dfab8f2c5b6c7

# requirements.txt locks permit and colorlog (requirements.in) with every transitive dependency,
# by hash; its header holds the command that regenerates it. In --require-hashes mode uv also fails when a
# dependency is missing from the file, so an incomplete lock fails this build, not the checker.
RUN --mount=from=uv,source=/uv,target=/usr/local/bin/uv \
    --mount=type=bind,source=requirements.txt,target=/tmp/requirements.txt \
    uv pip install --system --require-hashes --requirements /tmp/requirements.txt

COPY checker.py /checker.py

CMD ["python", "/checker.py"]
