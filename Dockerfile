FROM python:3.12-slim AS deps
WORKDIR /app
RUN pip install --no-cache-dir uv==0.14.0
COPY pyproject.toml uv.lock ./
RUN uv sync --frozen --no-dev --no-install-project --no-cache

FROM python:3.12-slim
WORKDIR /app
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 TZ=Asia/Shanghai \
    IPTV_DATA=/data IPTV_OUTPUT=/data/web IPTV_SYNC=1
COPY --from=deps /app/.venv .venv
COPY main.py ./
COPY iptv ./iptv
COPY ["海南电信 IPTV.m3u8", "./"]
RUN mkdir -p /data && chown 1000:1000 /data && chmod 700 /data
USER 1000:1000
EXPOSE 8787
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8787/healthz', timeout=3)"
ENTRYPOINT ["/app/.venv/bin/python", "main.py"]
CMD ["--serve", "--host", "0.0.0.0"]
