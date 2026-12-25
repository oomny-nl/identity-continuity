FROM mcr.microsoft.com/playwright/python:v1.66.0-noble@sha256:3bf4f79ee1a783259b966e0b6f5ec2275c50090afdcb08b12bb4cc03d53396d0
WORKDIR /lab
COPY requirements.lock .
RUN pip install --no-cache-dir --require-hashes -r requirements.lock
ENV PLAYWRIGHT_BROWSERS_PATH=/ms-playwright
COPY . .
# A checkout with umask 077 otherwise leaves the copied sources readable only by root.
RUN chmod -R a+rX /lab
USER 10001
ENV HOME=/tmp RUFF_CACHE_DIR=/tmp/ruff PYTEST_ADDOPTS=-o\ cache_dir=/tmp/pytest PYTHONDONTWRITEBYTECODE=1
