# Stage 1: build. Compilers and pip stay here and never reach the final image.
FROM python:3.13-slim AS build
COPY src/portal/requirements.txt .
RUN python -m venv /venv && /venv/bin/pip install --no-cache-dir -r requirements.txt \
    && /venv/bin/pip uninstall -y pip

# Stage 2: run.
FROM python:3.13-slim
RUN groupadd -g 10001 app && useradd -u 10001 -g app -M -s /usr/sbin/nologin app
COPY --from=build /venv /venv
COPY --chown=root:root src/portal /app
WORKDIR /app
ENV PATH=/venv/bin:$PATH PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 FLASK_APP=app:create_app
USER 10001:10001
EXPOSE 8443
HEALTHCHECK --interval=10s --timeout=5s --start-period=10s --retries=6 \
  CMD ["python", "-c", "import os,ssl,urllib.request as u; u.urlopen('https://localhost:8443/healthz', context=ssl.create_default_context(cafile=os.environ['CA_FILE']))"]
CMD ["gunicorn", "app:create_app()"]
