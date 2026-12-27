FROM node:26-bookworm-slim

WORKDIR /app

ENV NODE_ENV=development
ENV NODE_OPTIONS=--experimental-sqlite

COPY package*.json ./
# npm bundles its own tar. Keep build tooling out of the running app.
RUN npm ci && npm cache clean --force \
    && rm -rf /usr/local/lib/node_modules/npm /usr/local/bin/npm /usr/local/bin/npx

COPY . .

EXPOSE 4000 5173

ENV PATH="/app/node_modules/.bin:${PATH}"
CMD ["concurrently", "node --watch server/index.js", "vite --host 0.0.0.0"]
