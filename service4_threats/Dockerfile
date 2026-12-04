FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY requirements.txt .
RUN python -m pip install --no-cache-dir -r requirements.txt
COPY common.py service_errors.py ./
COPY service4_threats/*.py ./service4_threats/
WORKDIR /app/service4_threats
EXPOSE 5004
CMD ["flask", "--app", "app", "run", "--host=0.0.0.0", "--port=5004"]
