FROM python:3.12-slim AS runtime-deps
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PYTHONPATH=/opt/redactor/engine
RUN apt-get update && apt-get install -y --no-install-recommends tesseract-ocr tesseract-ocr-eng && rm -rf /var/lib/apt/lists/*
WORKDIR /opt/redactor
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt && python -m spacy download en_core_web_sm

FROM runtime-deps AS test
RUN pip install --no-cache-dir pytest httpx
COPY engine/app ./engine/app
COPY service.py ./service.py
COPY tests ./tests
RUN pytest -q tests && touch /tmp/redactor-tests-passed

FROM runtime-deps AS final
COPY --from=test /tmp/redactor-tests-passed /tmp/redactor-tests-passed
RUN groupadd --system --gid 10002 redactor && useradd --system --uid 10002 --gid redactor --home-dir /nonexistent --no-create-home redactor && mkdir -p /tmp/redactor && chown redactor:redactor /tmp/redactor
COPY --chown=redactor:redactor engine/app ./engine/app
COPY --chown=redactor:redactor service.py ./service.py
USER redactor
EXPOSE 8090
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8090/health',timeout=3)"
CMD ["uvicorn","service:app","--host","0.0.0.0","--port","8090","--workers","1"]
