FROM python:3.12-slim AS build
WORKDIR /build
COPY pyproject.toml README.md ./
COPY backend/app ./backend/app
RUN python -m pip wheel --wheel-dir /wheels .

FROM python:3.12-slim AS runtime
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 DB_PATH=/data/crupa.db
RUN useradd --system --uid 10001 --create-home crupa && mkdir -p /data /logs && chown -R crupa:crupa /data /logs
COPY --from=build /wheels /wheels
RUN python -m pip install --no-cache-dir /wheels/*.whl && rm -rf /wheels
USER crupa
EXPOSE 8000
CMD ["clpd", "serve"]
