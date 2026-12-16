# AppDash: Python standard library only (plus tzdata for local-day statistics).
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
RUN pip install --no-cache-dir tzdata==2025.2 \
 && useradd --system --uid 10003 --no-create-home --shell /usr/sbin/nologin appdash
WORKDIR /srv
COPY appdash /srv/appdash
USER 10003:10003
EXPOSE 3030
HEALTHCHECK --interval=60s --timeout=5s --start-period=20s \
  CMD python -c "import urllib.request,sys; urllib.request.urlopen('http://127.0.0.1:3030/healthz', timeout=4)" || exit 1
CMD ["python", "-m", "appdash"]
