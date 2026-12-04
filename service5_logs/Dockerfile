FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY requirements.txt .
RUN python -m pip install --no-cache-dir -r requirements.txt
COPY common.py service_errors.py ./
COPY service5_logs/*.py ./service5_logs/
WORKDIR /app/service5_logs
EXPOSE 5005
CMD ["flask", "--app", "app", "run", "--host=0.0.0.0", "--port=5005"]
