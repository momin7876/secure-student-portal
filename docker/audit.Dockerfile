FROM python:3.13-slim AS build
COPY src/audit/requirements.txt .
RUN python -m venv /venv && /venv/bin/pip install --no-cache-dir -r requirements.txt \
    && /venv/bin/pip uninstall -y pip
COPY src/audit /app
# The model is trained here, so it always matches the installed scikit-learn version.
RUN cd /app && /venv/bin/python model.py train model.joblib metrics.json

FROM python:3.13-slim
RUN groupadd -g 10001 app && useradd -u 10001 -g app -M -s /usr/sbin/nologin app
COPY --from=build /venv /venv
COPY --from=build --chown=root:root /app /app
WORKDIR /app
ENV PATH=/venv/bin:$PATH PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
USER 10001:10001
HEALTHCHECK --interval=15s --timeout=5s --start-period=20s --retries=6 \
  CMD ["python", "-c", "import urllib.request as u; u.urlopen('http://localhost:9465/metrics')"]
CMD ["python", "service.py"]
