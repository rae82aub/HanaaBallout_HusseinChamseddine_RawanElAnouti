
FROM python:3.13-slim

WORKDIR /app

COPY requirements.txt .

RUN pip install --no-cache-dir -r requirements.txt

COPY common.py /app/common.py
COPY service3_incidents/app.py /app/service3_incidents/app.py
COPY service3_incidents/database.py /app/service3_incidents/database.py

RUN mkdir -p /app/service1_users \
    /app/service3_incidents \
    /app/service5_logs

WORKDIR /app/service3_incidents

EXPOSE 5003

CMD ["flask", "--app", "app:app", "run", "--host=0.0.0.0", "--port=5003"]