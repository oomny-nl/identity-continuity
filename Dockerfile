FROM mcr.microsoft.com/playwright/python:v1.66.1-noble@sha256:1d5f6a9023d01cfbde83df74ac04bd7993bdde2ca3533ae78d1d06db8a2bc9f2
WORKDIR /lab
COPY requirements.lock .
RUN pip install --no-cache-dir --require-hashes -r requirements.lock
ENV PLAYWRIGHT_BROWSERS_PATH=/ms-playwright
COPY . .
# A checkout with umask 077 otherwise leaves the copied sources readable only by root.
RUN chmod -R a+rX /lab
USER 10001
ENV HOME=/tmp RUFF_CACHE_DIR=/tmp/ruff PYTEST_ADDOPTS=-o\ cache_dir=/tmp/pytest PYTHONDONTWRITEBYTECODE=1
