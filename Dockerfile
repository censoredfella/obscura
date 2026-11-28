# Obscura — combined app + relay + push server
FROM node:20-alpine
WORKDIR /app
COPY package.json ./
RUN npm install --no-audit --no-fund
COPY . .
ENV PORT=8080
EXPOSE 8080
CMD ["npx", "tsx", "src/server/combined.ts"]