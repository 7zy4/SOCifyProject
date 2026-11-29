# Base images are pinned to the multi-platform index digest; Dependabot (docker) updates tag and digest together.
FROM python:3.12-slim@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b AS builder
ENV PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_NO_CACHE_DIR=1
WORKDIR /build
COPY requirements.txt .
RUN --mount=type=secret,id=build_ca if [ -f /run/secrets/build_ca ]; then export PIP_CERT=/run/secrets/build_ca; fi; python -m venv /venv && /venv/bin/pip install --upgrade pip && /venv/bin/pip install --require-hashes -r requirements.txt

FROM python:3.12-slim@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b AS runtime
RUN --mount=type=secret,id=build_ca,mode=0444 build_ca_path=/etc/ssl/certs/ca-certificates.crt; if [ -f /run/secrets/build_ca ]; then build_ca_path=/run/secrets/build_ca; fi; sed -i 's|http://deb.debian.org|https://deb.debian.org|g' /etc/apt/sources.list.d/debian.sources && apt-get -o Acquire::https::CaInfo="$build_ca_path" update && apt-get -o Acquire::https::CaInfo="$build_ca_path" install --yes --no-install-recommends libpango-1.0-0 libpangoft2-1.0-0 libharfbuzz-subset0 && rm -rf /var/lib/apt/lists/*
ENV PATH=/venv/bin:$PATH PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 SOCIFY_ENV=production SOCIFY_DATABASE=/data/socify.db SOCIFY_HOST=0.0.0.0 SOCIFY_PORT=5000
RUN groupadd --gid 10001 socify && useradd --uid 10001 --gid socify --no-create-home --shell /usr/sbin/nologin socify && mkdir -p /app /data /analysis-ipc /backups /outbox && chown -R socify:socify /app /data /analysis-ipc /backups /outbox
COPY --from=builder /venv /venv
WORKDIR /app
COPY --chown=socify:socify . .
# Byte-compile once at build time: every isolated analysis run is a fresh interpreter that would otherwise recompile
# the SOCify modules it imports (PYTHONDONTWRITEBYTECODE stops it caching them at run time).
RUN python -m compileall -q -j 0 /app/socify /app/scripts
USER socify
EXPOSE 5000
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:5000/health/ready', timeout=3).read()"]
CMD ["gunicorn", "--config", "gunicorn.conf.py", "app:app"]

FROM runtime AS analysis
HEALTHCHECK NONE
USER root
RUN --mount=type=secret,id=build_ca,mode=0444 build_ca_path=/etc/ssl/certs/ca-certificates.crt; if [ -f /run/secrets/build_ca ]; then build_ca_path=/run/secrets/build_ca; fi; apt-get -o Acquire::https::CaInfo="$build_ca_path" update && apt-get -o Acquire::https::CaInfo="$build_ca_path" install --yes --no-install-recommends libseccomp2 fontconfig && rm -rf /var/lib/apt/lists/* /data
# Warm the system Fontconfig cache at build time, in the read-only image: the report process may read
# /var/cache/fontconfig inside its Landlock boundary, so no render spends CPU scanning the font directories.
RUN fc-cache -f && test -n "$(ls -A /var/cache/fontconfig)"
ENV SOCIFY_ISOLATED_ANALYSIS_CONTAINER=1
USER socify
ENTRYPOINT ["env", "-u", "SOCIFY_DATABASE"]
CMD ["python", "-m", "scripts.run_analysis_service"]

FROM runtime AS ingress
USER root
RUN --mount=type=secret,id=build_ca,mode=0444 build_ca_path=/etc/ssl/certs/ca-certificates.crt; if [ -f /run/secrets/build_ca ]; then build_ca_path=/run/secrets/build_ca; fi; apt-get -o Acquire::https::CaInfo="$build_ca_path" update && apt-get -o Acquire::https::CaInfo="$build_ca_path" install --yes --no-install-recommends nginx && rm -rf /var/lib/apt/lists/*
USER socify
CMD ["nginx", "-c", "/app/deploy/nginx.conf", "-g", "daemon off;"]
