#!/usr/bin/env bash
# Runs once when the postgres container initializes an empty data directory.
# Creates the group roles, the login users, and hands the database to the schema owner.
# Flyway (run by the backend as medsecure_owner) creates everything else.
set -euo pipefail

: "${MEDSECURE_DB_OWNER_PASSWORD:?required}"
: "${MEDSECURE_DB_APP_PASSWORD:?required}"
: "${MEDSECURE_DB_WORKER_PASSWORD:?required}"

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" \
     -v owner_pw="$MEDSECURE_DB_OWNER_PASSWORD" \
     -v app_pw="$MEDSECURE_DB_APP_PASSWORD" \
     -v worker_pw="$MEDSECURE_DB_WORKER_PASSWORD" <<'SQL'
CREATE ROLE medsecure_app_role NOLOGIN;
CREATE ROLE medsecure_worker_role NOLOGIN;
CREATE ROLE medsecure_purge_role NOLOGIN;   -- reserved for the future purge procedure (ADR-022)

CREATE ROLE medsecure_owner LOGIN PASSWORD :'owner_pw';
CREATE ROLE medsecure_app LOGIN PASSWORD :'app_pw' IN ROLE medsecure_app_role;
CREATE ROLE medsecure_worker LOGIN PASSWORD :'worker_pw' IN ROLE medsecure_worker_role;


ALTER DATABASE :"DBNAME" OWNER TO medsecure_owner;
ALTER SCHEMA public OWNER TO medsecure_owner;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
SQL
