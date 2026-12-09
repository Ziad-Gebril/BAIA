# BAIA LeadFlow foundation

Minimal development foundation for the LeadFlow API and workflow stack. It contains FastAPI, n8n, and PostgreSQL; no lead-processing workflows or business features are implemented yet.

## Prerequisites

- Ubuntu VM with Docker Engine and the Docker Compose plugin (`docker compose`).
- At least 8 GB RAM is suitable for this initial, lightly loaded stack. The API and n8n are the only application services; PostgreSQL runs in a single container.
- Git, if you are checking out or updating the repository.

## Configuration

From the repository root, create a local environment file:

```sh
cp .env.example .env
```

Replace the placeholder values in `.env` with distinct, strong passwords for the PostgreSQL bootstrap administrator and the two limited database roles, plus a stable, randomly generated n8n encryption key of at least 32 characters. For example, generate values locally with:

```sh
openssl rand -hex 32
```

Do not commit `.env`. Keep the encryption key safe and backed up: n8n uses it to protect stored credentials. The sample ports bind to `127.0.0.1` so they are not directly exposed to the network. For remote access, use an SSH tunnel or configure a TLS reverse proxy and update the n8n public URL settings accordingly.

## Start

```sh
docker compose up --build -d
```

The first PostgreSQL startup uses `POSTGRES_ADMIN_PASSWORD` only for its bootstrap superuser. Its initialization script creates a separate `leadflow` database and limited role using `LEADFLOW_DB_USER` and `LEADFLOW_DB_PASSWORD`, plus an `n8n` database and limited role using `N8N_DB_USER` and `N8N_DB_PASSWORD`. n8n waits until PostgreSQL is healthy before starting. PostgreSQL is not published on a host port.

Containers use the private Compose network: n8n can reach the API at `http://api:8000`, and both can reach PostgreSQL on `db:5432`. The API foundation does not connect to PostgreSQL yet; application persistence will be wired when its data model is introduced.

## Health checks

```sh
docker compose ps
curl --fail http://127.0.0.1:8000/health
```

The API returns `{"status":"ok"}`. Compose also checks PostgreSQL readiness and n8n's `/healthz` endpoint. To inspect service logs:

```sh
docker compose logs -f api n8n db
```

## Stop

```sh
docker compose down
```

This stops and removes the containers while preserving the named PostgreSQL and n8n volumes. `docker compose down -v` deletes those volumes and their data; use it only when intentionally resetting the local stack.

## Project layout

- `app/leadflow/`: FastAPI application and future API, service, integration, and database modules.
- `docker/postgres/init/`: one-time initialization for the separate n8n database role and database.
- `workflows/n8n/`: location for future exported n8n workflows; no business workflows are included yet.
- `migrations/`: location for future PostgreSQL schema migrations.
- `docs/`: project documentation.
- `pyproject.toml`: Python package metadata and FastAPI/Uvicorn dependencies.
- `Dockerfile`: builds the API image.
- `compose.yaml`: local multi-service stack, private network, health checks, and named volumes.
- `.env.example`: safe configuration template; copy it to the ignored `.env` and replace placeholders.
- `.gitignore`: excludes local secrets, Python build artifacts, and local persistent data.
