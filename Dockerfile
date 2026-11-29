FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app ./app

EXPOSE 8000 8080 8085 8095 8091 8092 2055/udp 2065/udp 2075/udp

CMD ["python", "-m", "app.web"]
