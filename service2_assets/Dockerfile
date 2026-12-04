FROM python:3.12-slim

WORKDIR /app

COPY requirements.txt .

RUN pip install --no-cache-dir -r requirements.txt

COPY service2_assets/app.py .
COPY service2_assets/database.py .

RUN mkdir -p /data /users-data

ENV ASSETS_DB_PATH=/data/database.db
ENV USERS_DB_PATH=/users-data/database.db

EXPOSE 5001

CMD ["python", "app.py"]