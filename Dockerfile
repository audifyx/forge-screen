FROM mcr.microsoft.com/playwright:v1.57.0-noble
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --omit=dev
COPY server.mjs ./
ENV PLAYWRIGHT_BROWSERS_PATH=/ms-playwright HOST=0.0.0.0 MAX_SESSIONS=2 NODE_ENV=production
CMD ["node", "server.mjs"]
