FROM python:3.12-slim
ENV PYTHONUTF8=1 PYTHONDONTWRITEBYTECODE=1 SENTINEL_DB_PATH=/var/lib/sentinel/events.sqlite3
WORKDIR /app
ENV PYTHONPATH=/app/src
RUN apt-get update && apt-get install -y --no-install-recommends libgomp1 && rm -rf /var/lib/apt/lists/* \
    && useradd --uid 10001 --create-home sentinel && install -d -o sentinel /var/lib/sentinel
COPY requirements-soc.txt .
RUN python -m pip install --no-cache-dir --upgrade "pip>=26.2" && python -m pip install --no-cache-dir -r requirements-soc.txt
COPY src/ src/
COPY templates/soc.html templates/coverage.html templates/
COPY static/soc.js static/soc.css static/coverage.js static/coverage.css static/advisories.js static/
COPY models/*.pkl models/*.json models/
COPY data/verified_samples.json data/feature_mappings.json data/
USER sentinel
EXPOSE 5001
VOLUME ["/var/lib/sentinel"]
HEALTHCHECK --interval=30s --timeout=4s CMD python -c "from urllib.request import urlopen; urlopen('http://127.0.0.1:5001/ready', timeout=3)"
CMD ["waitress-serve", "--listen=0.0.0.0:5001", "--call", "soc_runtime:create_app"]