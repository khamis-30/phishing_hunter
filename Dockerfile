# API, worker and command line, in one image.
FROM python:3.13-slim AS build
WORKDIR /src
RUN python -m venv /opt/app
COPY requirements.lock ./
RUN /opt/app/bin/pip install --no-cache-dir --require-hashes -r requirements.lock
COPY pyproject.toml README.md ./
COPY phish_hunter phish_hunter
COPY phish_platform phish_platform
RUN /opt/app/bin/pip install --no-cache-dir --no-deps .

FROM python:3.13-slim
RUN useradd --system --uid 10001 --no-create-home app
COPY --from=build /opt/app /opt/app
ENV PATH=/opt/app/bin:$PATH PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
USER app
EXPOSE 8000
CMD ["phish-hunter-platform", "api", "--host", "0.0.0.0", "--workers", "2"]
