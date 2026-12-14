#!/usr/bin/env bash
# Database-level test suite (TEST_STRATEGY section 1, "Database" layer).
# Applies the Flyway migration files in order to a fresh database, then runs
# every tests/*.sql file as the application and worker roles.
#
# Usage: PGHOST=... PGPORT=... PGUSER=<superuser> PGPASSWORD=... db/tests/run.sh
# Requires psql. Intended for PostgreSQL 18; on older servers a uuidv7() shim
# is created for testing only.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
MIGRATIONS="$ROOT/backend/src/main/resources/db/migration"
DB="${MEDSECURE_TEST_DB:-medsecure_dbtest}"
PSQL=(psql -v ON_ERROR_STOP=1 -X -q)

echo "== Recreating database $DB"
"${PSQL[@]}" -d postgres -c "DROP DATABASE IF EXISTS $DB WITH (FORCE)"
"${PSQL[@]}" -d postgres -c "CREATE DATABASE $DB"

SERVER_VERSION=$("${PSQL[@]}" -d "$DB" -tAc "SHOW server_version_num")
echo "== Server version $SERVER_VERSION"
if [ "$SERVER_VERSION" -lt 180000 ]; then
  echo "== PostgreSQL < 18: creating a uuidv7() test shim (version-4 UUIDs; ordering not tested)"
  "${PSQL[@]}" -d "$DB" -c "CREATE FUNCTION public.uuidv7() RETURNS uuid LANGUAGE sql VOLATILE AS 'SELECT gen_random_uuid()'"
fi

echo "== Creating roles"
"${PSQL[@]}" -d "$DB" <<'SQL'
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'medsecure_app_role') THEN CREATE ROLE medsecure_app_role NOLOGIN; END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'medsecure_worker_role') THEN CREATE ROLE medsecure_worker_role NOLOGIN; END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'medsecure_purge_role') THEN CREATE ROLE medsecure_purge_role NOLOGIN; END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'test_app') THEN CREATE ROLE test_app NOLOGIN IN ROLE medsecure_app_role; END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'test_worker') THEN CREATE ROLE test_worker NOLOGIN IN ROLE medsecure_worker_role; END IF;
END $$;
SQL

echo "== Applying migrations"
for f in $(ls "$MIGRATIONS"/V*__*.sql | sort -V); do
  echo "   $(basename "$f")"
  "${PSQL[@]}" -d "$DB" -f "$f"
done

echo "== Installing test helpers"
"${PSQL[@]}" -d "$DB" -f "$HERE/support.sql"

status=0
for t in $(ls "$HERE"/[0-9][0-9]_*.sql | sort); do
  name="$(basename "$t")"
  if "${PSQL[@]}" -d "$DB" -f "$t" >/tmp/medsecure_dbtest_out.txt 2>&1; then
    echo "PASS  $name"
  else
    echo "FAIL  $name"
    cat /tmp/medsecure_dbtest_out.txt
    status=1
  fi
done

exit $status
