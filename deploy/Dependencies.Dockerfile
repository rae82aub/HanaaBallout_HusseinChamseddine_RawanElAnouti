FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY requirements.txt .
RUN python -m pip install --no-cache-dir -r requirements.txt
COPY common.py .
COPY service1_users/*.py ./service1_users/
COPY service2_assets/*.py ./service2_assets/
COPY service3_incidents/*.py ./service3_incidents/
COPY Service7_vulnerabilities/*.py ./Service7_vulnerabilities/
RUN mkdir -p /data/users /data/assets /data/incidents /data/vulnerabilities \
    && ln -s /data/users/database.db /app/service1_users/database.db \
    && ln -s /data/assets/database.db /app/service2_assets/database.db \
    && ln -s /data/incidents/database.db /app/service3_incidents/database.db \
    && ln -s /data/vulnerabilities/database.db /app/Service7_vulnerabilities/database.db
