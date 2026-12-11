# MedSecure — M0 platform foundation

MedSecure is a cybersecurity assessment and threat-intelligence platform for connected medical devices,
starting with a simulated CGM-100. This repository contains milestone **M0** (ROADMAP.md): identity,
tenancy, audit, artifact storage and the PostgreSQL-backed job queue, end to end.

The specification is in [`docs/`](docs/) (documentation baseline v0.2). Architecture decisions are in
[`docs/DECISIONS.md`](docs/DECISIONS.md).

## What M0 does

1. An analyst signs in (local account, server-side session, CSRF) and sees only their organization.
2. They upload a file with a classification. The backend stores it under its SHA-256, records an
   `artifact`, writes an audit event and enqueues a `NOOP` job, all in one transaction.
3. The Python worker claims the job from PostgreSQL with a lease, re-reads the file from read-only
   storage in a sandboxed child process, and confirms the hash.
4. The worker submits the result with its lease token and a digest. Java validates it against the shared
   JSON Schema and finishes the job exactly once. A sweeper recovers jobs from crashed workers.

## Layout

| Path | Contents |
| --- | --- |
| `backend/` | Spring Boot 4.1 (Java 21): identity, audit, artifacts, jobs; Flyway migrations in `src/main/resources/db/migration` |
| `worker/` | Python 3.13 worker: claim loop, heartbeats, sandboxed handlers, result submission; FastAPI health endpoint |
| `frontend/` | React + TypeScript (Vite): sign-in, upload, job status |
| `contracts/` | `api/openapi.yaml` and `jobs/<type>/<version>/{payload,result}.schema.json`, shared by Java and Python |
| `db/init/` | Role setup run once by the postgres container |
| `db/tests/` | Database rule tests in SQL, run against the real migrations |
| `scripts/` | CI helpers (device-library check) |
| `docs/` | The twelve v0.2 documents |

## Run locally

Requires Docker with Compose.

```bash
cp .env.example .env        # then replace every value
docker compose up --build
```

Open <http://localhost:8080> and sign in as `analyst`, `reviewer` or `admin` with `MEDSECURE_SEED_PASSWORD`.
Only the frontend is published to the host; `/internal/**` is not proxied.

## Tests

| Suite | Command | What it proves |
| --- | --- | --- |
| Database rules | `PGHOST=… PGUSER=<superuser> PGPASSWORD=… bash db/tests/run.sh` | Insert-only audit, no deletes, artifact immutability, organization-consistent keys, worker can only claim and extend leases, sweeper recovery, finish constraints |
| Backend | `mvn -f backend/pom.xml verify` | Integration tests on PostgreSQL 18 (Testcontainers) as the real `medsecure_app` and `medsecure_worker` roles: two-organization isolation, clearance, idempotent upload, job contract (accept once, replay, conflict, stale lease, schema failure, service token) |
| Worker | `pip install ./worker pytest && cd worker && pytest` | Digest over the exact transmitted text, outcome rules, timeout retry rule, NOOP handler including path-escape rejection |
| Frontend | `cd frontend && npm install && npm run build` | Type-check and build |
| Security | `bash scripts/check-device-libs.sh` | No BLE, NFC, USB, HID or serial libraries (THREAT_MODEL section 6) |

CI (`.github/workflows/ci.yml`) runs all of these, plus secret scanning.

## Verification status of this drop

This code was written in an environment without access to Maven Central, PyPI or npm, so:

- **Verified:** both migrations and the full SQL rule suite pass on PostgreSQL 16 with a test-only
  `uuidv7()` shim (the shim is skipped on 18). The harness was checked to fail when a protection is removed.
  The role script and migrations also ran successfully as the non-superuser schema owner. The worker's unit
  tests pass, and the sandboxed NOOP handler was run end to end. All JSON and YAML files parse.
- **Not yet compiled or run:** the Spring Boot backend and its integration tests, the worker's database and
  HTTP paths, and the frontend. Expect a few fixes on the first `mvn verify`, most likely in:
  - Spring Boot 4 starter names (`spring-boot-starter-webmvc`, `spring-boot-starter-flyway`,
    `spring-boot-starter-webmvc-test`) and the `AutoConfigureMockMvc` package;
  - Testcontainers 2 artifact names and the `org.testcontainers.postgresql.PostgreSQLContainer` import;
  - Jackson 3 (`tools.jackson.*`, `JsonNode.asString()`);
  - the json-schema-validator 3.x API in `ResultSchemaValidator` (isolated to that one class);
  - Spring Security 7 `csrf.spa()`.
- **PostgreSQL 18 check (DECISIONS):** the first CI run on `postgres:18` is the compatibility check. Record
  the Flyway and driver versions it prints in `docs/DECISIONS.md`.

## Not in M0 yet

- MedSecure's own SBOM and dependency scanning in CI (ROADMAP CORE-003).
- A separate origin for artifact downloads (downloads are already attachments with a sandboxing CSP).
- Generated TypeScript types from OpenAPI (`npm run gen:api`); the client types are hand-written for now.
