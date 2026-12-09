#!/bin/sh
set -eu

: "${LEADFLOW_DB_USER:?LEADFLOW_DB_USER must be set}"
: "${LEADFLOW_DB_PASSWORD:?LEADFLOW_DB_PASSWORD must be set}"
: "${N8N_DB_USER:?N8N_DB_USER must be set}"
: "${N8N_DB_PASSWORD:?N8N_DB_PASSWORD must be set}"

psql \
  --username "$POSTGRES_USER" \
  --dbname "$POSTGRES_DB" \
  --set ON_ERROR_STOP=1 \
  --set leadflow_user="$LEADFLOW_DB_USER" \
  --set leadflow_password="$LEADFLOW_DB_PASSWORD" \
  --set n8n_user="$N8N_DB_USER" \
  --set n8n_password="$N8N_DB_PASSWORD" <<'SQL'
CREATE ROLE :"leadflow_user" LOGIN PASSWORD :'leadflow_password';
CREATE DATABASE leadflow OWNER :"leadflow_user";
CREATE ROLE :"n8n_user" LOGIN PASSWORD :'n8n_password';
CREATE DATABASE n8n OWNER :"n8n_user";
SQL
