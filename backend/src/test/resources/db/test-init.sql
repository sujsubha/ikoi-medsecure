-- Runs once in the Testcontainers PostgreSQL before Flyway, mirroring db/init/01-roles.sh.
CREATE ROLE medsecure_app_role NOLOGIN;
CREATE ROLE medsecure_worker_role NOLOGIN;
CREATE ROLE medsecure_purge_role NOLOGIN;
CREATE ROLE medsecure_app LOGIN PASSWORD 'app-test-password' IN ROLE medsecure_app_role;
CREATE ROLE medsecure_worker LOGIN PASSWORD 'worker-test-password' IN ROLE medsecure_worker_role;
