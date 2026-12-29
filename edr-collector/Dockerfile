FROM python:3.12-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY edr_collector.py .
COPY edr_debug_dump.py .

RUN mkdir -p /app/data /app/shared/logs

CMD ["python", "-u", "edr_collector.py"]
