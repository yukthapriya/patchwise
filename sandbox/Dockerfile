# Image used to run untrusted repository code (installs + tests) for the Validation Agent.
FROM python:3.12-slim
RUN apt-get update && apt-get install -y --no-install-recommends git build-essential nodejs npm \
 && rm -rf /var/lib/apt/lists/* \
 && useradd -m -u 10001 runner
USER runner
WORKDIR /work
