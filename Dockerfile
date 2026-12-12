FROM python:3.12-slim
WORKDIR /app
COPY app.py .
RUN mkdir /data
ENV HOST=0.0.0.0 PORT=8000 DB_PATH=/data/app.db PYTHONUNBUFFERED=1
EXPOSE 8000
CMD ["python", "app.py"]
