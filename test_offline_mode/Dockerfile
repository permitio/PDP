FROM ghcr.io/astral-sh/uv:0.12.19@sha256:04d046b13e60d6bcec73cbc5e1cad25d680dea90c8573340950a0ac2d1aef424 AS uv

FROM python:3.13.18-alpine3.23@sha256:d911085e59772e458649b0184ca311c309068961c5efa11d5761ea0c64a91383

# requirements.txt locks permit and colorlog with every transitive dependency, by hash; its
# header holds the command that regenerates it. In --require-hashes mode uv also fails when a
# dependency is missing from the file, so an incomplete lock fails this build, not the checker.
RUN --mount=from=uv,source=/uv,target=/usr/local/bin/uv \
    --mount=type=bind,source=requirements.txt,target=/tmp/requirements.txt \
    uv pip install --system --require-hashes --requirements /tmp/requirements.txt

COPY checker.py /checker.py

CMD ["python", "/checker.py"]
