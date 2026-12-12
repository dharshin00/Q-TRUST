FROM node:24.16.0-bookworm-slim
WORKDIR /app
COPY --chown=node:node . .
RUN install -d -o node -g node -m 0700 /app/data
USER node
ENV QTRUST_HOST=0.0.0.0 QTRUST_DATA_DIR=/app/data
EXPOSE 8080
CMD ["node","backend/server.mjs"]
