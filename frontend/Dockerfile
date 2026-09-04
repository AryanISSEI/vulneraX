FROM node:18-alpine

WORKDIR /app

COPY package.json package-lock.json* ./
RUN npm install

COPY . .

EXPOSE 5173

# Bind to localhost only, not all interfaces
CMD ["npm", "run", "dev"]
