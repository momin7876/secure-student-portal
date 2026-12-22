# Memory safety lab. Contains a deliberately vulnerable program: never publish it.
FROM python:3.13-slim AS build
RUN apt-get update && apt-get install -y --no-install-recommends gcc libc6-dev make
WORKDIR /lab
COPY src/binlab .
RUN make vulnerable hardened && python -m venv /venv && /venv/bin/pip install --no-cache-dir Flask==3.1.3

FROM python:3.13-slim
RUN groupadd -g 10002 lab && useradd -u 10002 -g lab -M -s /usr/sbin/nologin lab
COPY --from=build /venv /venv
COPY --from=build /lab /lab
WORKDIR /lab
ENV PATH=/venv/bin:$PATH PYTHONDONTWRITEBYTECODE=1
USER 10002:10002
CMD ["flask", "--app", "web", "run", "--host", "0.0.0.0", "--port", "5001"]
