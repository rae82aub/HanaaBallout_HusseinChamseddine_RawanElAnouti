FROM python:3.12-slim

WORKDIR /app

COPY requirements.txt .

RUN pip install --no-cache-dir -r requirements.txt

COPY Service7_vulnerabilities/app.py .
COPY Service7_vulnerabilities/database.py .

RUN mkdir -p /data /users-data

ENV VULNERABILITIES_DB_PATH=/data/database.db
ENV USERS_DB_PATH=/users-data/database.db
ENV ASSETS_API=http://assets-container:5001/Hanaa-Ballout/assets

EXPOSE 5002

CMD ["python", "app.py"]