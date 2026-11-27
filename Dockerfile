# DNS list manager as a container (built for TrueNAS SCALE Apps, works on any Docker host).
#
#   docker build -t dns-list-manager:1.0 .
#
# Logins (.env), history and backups live in /data. Mount a folder there. See deploy/DEPLOY-TRUENAS.md.
FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    DNS_DATA=/data \
    DNS_HOST=0.0.0.0 \
    DNS_PORT=8000 \
    TZ=Etc/UTC

# tzdata: history times follow the local clock.
# uid 568 is the "apps" user of TrueNAS, so a dataset owned by "apps" is writable without extra setup.
RUN apt-get update \
 && apt-get install -y --no-install-recommends tzdata \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --uid 568 --no-create-home --shell /usr/sbin/nologin app \
 && mkdir /data \
 && chown 568:568 /data

WORKDIR /srv
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY core.py web.py ./
COPY static ./static
COPY tools/*.py ./tools/

USER 568
VOLUME ["/data"]
EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=6s --start-period=10s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=4)" || exit 1

CMD ["python", "web.py"]
