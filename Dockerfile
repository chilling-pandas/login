# Stage 1: Build the frontend React client
FROM node:20-alpine AS client-builder
WORKDIR /app/client
COPY client/package*.json ./
RUN npm ci
COPY client/ ./
RUN npm run build

# Stage 2: Set up the production Node Express server
FROM node:20-alpine
WORKDIR /app

# Install build dependencies required for compiling better-sqlite3 native bindings
RUN apk add --no-cache python3 make g++

# Copy server package manifest and lockfile
COPY server/package*.json ./server/
RUN cd server && npm ci --only=production

# Copy server source code
COPY server/ ./server/

# Copy the built client static files
COPY --from=client-builder /app/client/dist ./client/dist

# Define runtime environment
ENV NODE_ENV=production
ENV PORT=4000
EXPOSE 4000

# Run the backend server
WORKDIR /app/server
CMD ["npm", "start"]
