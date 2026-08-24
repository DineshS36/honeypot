FROM python:3.11-slim

WORKDIR /app

COPY services/test_generator/requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY shared /app/shared
COPY services /app/services

ENV PYTHONUNBUFFERED=1
ENV PYTHONPATH=/app

CMD ["python", "services/test_generator/main.py"]
