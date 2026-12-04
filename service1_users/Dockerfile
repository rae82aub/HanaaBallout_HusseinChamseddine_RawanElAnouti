FROM python:3.12-slim

WORKDIR /app

COPY requirements.txt .

RUN pip install --no-cache-dir -r requirements.txt

COPY service1_users/app.py .
COPY service1_users/database.py .

RUN mkdir -p /data

ENV USERS_DB_PATH=/data/database.db

EXPOSE 5000

CMD ["python", "app.py"]