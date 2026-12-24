#!/bin/sh
set -eu

# CyberSentinel Edge v2.0 — Least-Privilege PostgreSQL Role Bootstrap
# Runs ONLY on initial empty PostgreSQL data directory initialization.
# - cs_migrator: DDL owner for Alembic migrations ONLY.
# - cs_app: DML-only runtime role (no DDL, no DROP/ALTER; audit_logs immutability enforced in migration).

psql -v ON_ERROR_STOP=1 \
  --username "$POSTGRES_USER" \
  --dbname "$POSTGRES_DB" \
  -v migrator_user="${POSTGRES_MIGRATOR_USER}" \
  -v migrator_pass="${POSTGRES_MIGRATOR_PASSWORD}" \
  -v app_user="${POSTGRES_APP_USER}" \
  -v app_pass="${POSTGRES_APP_PASSWORD}" \
  -v db_name="${POSTGRES_DB}" <<'EOSQL'
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = :'migrator_user') THEN
    EXECUTE format('CREATE ROLE %I LOGIN PASSWORD %L NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION', :'migrator_user', :'migrator_pass');
  END IF;

  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = :'app_user') THEN
    EXECUTE format('CREATE ROLE %I LOGIN PASSWORD %L NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION', :'app_user', :'app_pass');
  END IF;
END
$$;

REVOKE ALL ON DATABASE :"db_name" FROM PUBLIC;
GRANT CONNECT ON DATABASE :"db_name" TO :"migrator_user";
GRANT CONNECT ON DATABASE :"db_name" TO :"app_user";

REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE, CREATE ON SCHEMA public TO :"migrator_user";
GRANT USAGE ON SCHEMA public TO :"app_user";

ALTER DEFAULT PRIVILEGES FOR ROLE :"migrator_user" IN SCHEMA public
  GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO :"app_user";

ALTER DEFAULT PRIVILEGES FOR ROLE :"migrator_user" IN SCHEMA public
  GRANT USAGE, SELECT ON SEQUENCES TO :"app_user";
EOSQL
