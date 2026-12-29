FROM python:3.12-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY incsender.py .

RUN mkdir -p /app/data /app/shared/logs

CMD ["python", "-u", "incsender.py"]
