# Stage 1: Build React SOC Dashboard
FROM node:22-alpine AS frontend-builder
WORKDIR /app/frontend
COPY frontend/package*.json ./
RUN npm ci
COPY frontend/ ./
RUN npm run build

# Stage 2: Python Defense Engine & Gateway
FROM python:3.11-slim
WORKDIR /app/backend
COPY backend/pyproject.toml ./
COPY backend/aegis ./aegis
COPY --from=frontend-builder /app/frontend/dist /app/frontend/dist
RUN pip install --no-cache-dir -e .

ENV AEGIS_HOME=/data \
    AEGIS_DB_PATH=/data/aegis_data.db
VOLUME ["/data"]
EXPOSE 8765

CMD ["aegis", "serve", "--host", "0.0.0.0", "--port", "8765"]
