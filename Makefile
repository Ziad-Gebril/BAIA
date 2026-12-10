
COMPOSE = docker compose

.PHONY: up down restart status logs

# Build and start the entire system
up:
	$(COMPOSE) up -d --build

# Stop all services (preserve database and n8n data)
down:
	$(COMPOSE) down

# Fully stop and start the system again
restart: down up

# Show running containers and health
status:
	$(COMPOSE) ps

# Follow logs from all services
logs:
	$(COMPOSE) logs -f
