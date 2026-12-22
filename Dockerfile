FROM node:22-slim AS console
WORKDIR /console
COPY console/package.json console/package-lock.json ./
RUN npm ci
COPY console/ ./
RUN npm run build

FROM python:3.12-slim
WORKDIR /app
COPY pyproject.toml ./
COPY src/ src/
RUN pip install --no-cache-dir ".[server]"
COPY policies/ policies/
COPY demo/ demo/
COPY scenarios/ scenarios/
COPY loadtest/ loadtest/
COPY --from=console /console/dist console/dist
RUN useradd --create-home agenttrust && mkdir /data && chown agenttrust /data
USER agenttrust
ENV AGENTTRUST_DATA_DIR=/data
EXPOSE 8700
CMD ["agenttrust", "serve", "--host", "0.0.0.0"]
