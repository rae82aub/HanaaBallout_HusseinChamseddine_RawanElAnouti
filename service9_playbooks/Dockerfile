FROM python:3.13-slim

WORKDIR /app

COPY requirements.txt .

RUN pip install --no-cache-dir -r requirements.txt

COPY common.py /app/common.py
COPY service9_playbooks/app.py /app/service9_playbooks/app.py
COPY service9_playbooks/database.py /app/service9_playbooks/database.py

RUN mkdir -p /app/service1_users \
    /app/service9_playbooks \
    /app/service5_logs

WORKDIR /app/service9_playbooks

EXPOSE 5009

CMD ["flask", "--app", "app:app", "run", "--host=0.0.0.0", "--port=5009"]
