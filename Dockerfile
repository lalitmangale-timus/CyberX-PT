# Reproducible local deployment. External tools are NOT installed in this image; the External Tools page
# reports them as "Not installed" unless you extend the image yourself (see docs/TOOLS.md).
FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 WS_HOST=0.0.0.0 WS_PORT=8765 WS_DB_PATH=/data/websentinel.db \
    WS_CONTAINER_LOOPBACK_PUBLISH=1
RUN useradd --create-home --uid 10001 websentinel && mkdir /data && chown websentinel /data
WORKDIR /app/backend
COPY backend/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY backend/app ./app
COPY frontend /app/frontend
USER websentinel
EXPOSE 8765
CMD ["python", "-m", "app.main"]
