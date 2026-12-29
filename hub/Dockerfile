FROM python:3.12-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY db.py .
COPY app.py .
COPY anonymizer.py .
COPY isolation.py .
COPY notifier.py .
COPY passkeys.py .
COPY verdict_engine.py .
COPY static ./static

RUN mkdir -p /app/data /app/shared/logs

EXPOSE 8000

CMD ["uvicorn", "app:app", "--host", "0.0.0.0", "--port", "8000"]
