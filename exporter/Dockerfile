FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /exporter

COPY requirements.txt .
# pip dibuang setelah dipakai: exporter tidak membutuhkannya saat berjalan, dan
# pustaka bawaan pip (urllib3, msgpack, ...) membawa CVE ke dalam image.
RUN pip install --no-cache-dir -r requirements.txt \
    && pip uninstall -y pip

COPY main.py .
COPY secmetrics/ ./secmetrics/

RUN useradd --create-home --uid 10001 exporter \
    && chown -R exporter:exporter /exporter
USER exporter

ENTRYPOINT ["python", "main.py"]
