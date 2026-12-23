FROM node:20-bookworm-slim

RUN apt-get update \
  && apt-get install -y --no-install-recommends python3 ca-certificates \
  && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Copy engine (standard-library Python only) and optional sample generator
COPY engine ./engine
RUN python3 /app/engine/make_sample_csv.py --out-dir /app/sample_data

# Install backend dependencies
COPY server/package*.json ./server/
WORKDIR /app/server
RUN npm ci --omit=dev

# Copy backend source
COPY server/src ./src

ENV NODE_ENV=production
ENV PORT=5000
ENV PYTHON_BIN=python3
ENV ENGINE_SCRIPT=/app/engine/run_scan.py
ENV SAMPLE_DIR=/app/sample_data
ENV UPLOAD_DIR=/app/server/tmp_uploads
ENV OUTPUT_DIR=/app/server/scan_jobs

RUN mkdir -p /app/server/tmp_uploads /app/server/scan_jobs

EXPOSE 5000
CMD ["node", "src/index.js"]

