
FROM python:3.13-slim

WORKDIR /app

COPY requirements.txt .

RUN pip install --no-cache-dir -r requirements.txt

COPY common.py /app/common.py
COPY service8_notifications/app.py /app/service8_notifications/app.py
COPY service8_notifications/database.py /app/service8_notifications/database.py

RUN mkdir -p /app/service1_users \
    /app/service8_notifications \
    /app/service5_logs

WORKDIR /app/service8_notifications

EXPOSE 5008

CMD ["flask", "--app", "app:app", "run", "--host=0.0.0.0", "--port=5008"]
