#!/bin/sh
# Creates the ordinary role the API connects with, so that row-level security applies to it.
# PostgreSQL never applies a policy to a superuser, and POSTGRES_USER is one.
#
# Runs once, when the data volume is first created. It does nothing unless both
# GENAISHIELD_APP_DB_USER and GENAISHIELD_APP_DB_PASSWORD are set.
#
# The extensions are created here, by the superuser, because the role below cannot create them.
# The role may create its table in the public schema: the API creates the vector table at its
# first start, with the vector size of the embedding model.

if [ -n "${GENAISHIELD_APP_DB_USER:-}" ] && [ -n "${GENAISHIELD_APP_DB_PASSWORD:-}" ]; then
  psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" \
       -v app_user="$GENAISHIELD_APP_DB_USER" \
       -v app_password="$GENAISHIELD_APP_DB_PASSWORD" \
       -v db="$POSTGRES_DB" <<'SQL'
CREATE EXTENSION IF NOT EXISTS vector;
CREATE EXTENSION IF NOT EXISTS hstore;
CREATE EXTENSION IF NOT EXISTS "uuid-ossp";
CREATE ROLE :"app_user" LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS PASSWORD :'app_password';
GRANT CONNECT, CREATE ON DATABASE :"db" TO :"app_user";
GRANT USAGE, CREATE ON SCHEMA public TO :"app_user";
SQL
  echo "Application role created: $GENAISHIELD_APP_DB_USER"
else
  echo "GENAISHIELD_APP_DB_USER and GENAISHIELD_APP_DB_PASSWORD are not set: no application role."
  echo "The API will connect as the superuser, and row-level security will not apply."
fi
