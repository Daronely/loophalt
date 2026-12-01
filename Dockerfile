# Loophalt — official container image (issue #29)
# Single file, stdlib only: no pip install, no extra dependencies.
# Build:  docker build -t loophalt .
# Run:    docker run --rm -v "$PWD:/src" loophalt scan /src
FROM python:3.12-slim

WORKDIR /app

COPY loophalt.py .

RUN useradd --create-home --uid 10001 loophalt \
    && chown -R loophalt:loophalt /app

USER loophalt

ENTRYPOINT ["python3", "loophalt.py"]
