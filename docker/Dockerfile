# The agent's sandbox: Python with pytest, and a C/C++ toolchain. Build it once with
#   docker build -t repopilot-sandbox docker
# RepoPilot uses Docker only when this image exists (or REPOPILOT_DOCKER_IMAGE names another).
FROM python:3.11-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends g++ make cmake \
 && rm -rf /var/lib/apt/lists/* \
 && pip install --no-cache-dir pytest
