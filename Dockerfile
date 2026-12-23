FROM python:3.12-slim
WORKDIR /app
COPY . .
ENV PORT=8080
ENV TRACE_DB_PATH=/tmp/traces.db
EXPOSE 8080
CMD ["python", "-m", "app.api"]
