FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY backend backend
COPY dashboard dashboard
COPY generate_logs.py docker-entrypoint.sh ./
RUN sed -i 's/\r$//' docker-entrypoint.sh && chmod +x docker-entrypoint.sh
ENV SENTINEL_UPLOADS=/app/data/uploads
EXPOSE 8000
ENTRYPOINT ["./docker-entrypoint.sh"]
