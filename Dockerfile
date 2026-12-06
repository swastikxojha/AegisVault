FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 AEGIS_DATA_DIR=/var/lib/aegis
WORKDIR /app
COPY requirements-runtime.txt .
RUN pip install --no-cache-dir -r requirements-runtime.txt && useradd --system --uid 10001 --create-home aegis && mkdir -p /var/lib/aegis && chown -R aegis:aegis /var/lib/aegis
COPY --chown=aegis:aegis app.py migrations.py .
COPY --chown=aegis:aegis static ./static
USER aegis
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=3s CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/api/health')"
CMD ["uvicorn","app:app","--host","0.0.0.0","--port","8000"]
