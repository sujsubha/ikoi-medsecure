# High-Level Design (HLD)

**Baseline:** v0.2

## 1. Architecture goals

MedSecure connects device context, security assessment evidence and
threat intelligence in one traceable platform. The architecture must:

- accept heterogeneous inputs while preserving raw evidence;
- keep one write path for canonical data;
- separate deterministic processing from AI-assisted analysis;
- enforce tenancy, classification and immutability in the database as
  well as the application;
- allow new integrations without coupling the core domain to vendors;
- add no infrastructure beyond PostgreSQL, Java, Python and React
  without a demonstrated need.

## 2. Logical architecture

``` text
                React + TypeScript UI
                         |
          HTTPS, session cookie + CSRF, REST /api/v1
                         |
              Java Spring Boot core  (only canonical writer)
   +----------+-----------+-----------+-----------+----------+
   | Identity | Device &  | Assessment| Intellig- | Reporting|
   | & audit  | inventory | & vuln.   | ence      |          |
   +----------+-----------+-----------+-----------+----------+
        |  writes domain tables     ^  POST /internal/v1/jobs/{id}/result
        v                           |  (service token, lease token, digest)
   PostgreSQL 18  <-------------  Python processing worker
   - domain tables      claims    - parsers (CycloneDX, STIX, scanner, text)
   - processing_job     jobs,     - matching evaluator
   - global reference   reads     - enrichment retrieval
     data               reference - AI-assisted extraction and drafting (M3A+)
                        data
        |                           |
        +-------- Artifact storage --+
          (filesystem by SHA-256; Java read-write, worker read-only)
```

Spring Boot is the system of record and workflow owner. The Python
worker never writes domain tables (ADR-009). It claims jobs from
PostgreSQL, reads artifacts and reference data, and returns validated
results to Java (ADR-010, ADR-021).

## 3. Technology baseline

| Concern | Choice |
| --- | --- |
| Frontend | React + TypeScript; TypeScript client generated from OpenAPI |
| Core backend | Java + Spring Boot, Spring Security sessions |
| Processing | Python + FastAPI (health and admin endpoints; work arrives through the job table) |
| Database | PostgreSQL 18 (subject to the M0 compatibility check), Flyway migrations |
| Background work | `processing_job` table with leases (ADR-010) |
| Artifact storage | Storage interface; filesystem keyed by SHA-256 in development; S3-compatible when deployed |
| Search | PostgreSQL full-text search |
| API | REST/JSON under `/api/v1`, OpenAPI 3.1, RFC 9457 problem details |
| Local environment | Docker Compose |
| Observability | Structured logs with correlation IDs, health endpoints; metrics and tracing later |

## 4. Domain boundaries

### Identity and audit
Owns organizations, users, roles, clearance, sessions, separation of
duties and the audit trail.

### Device and inventory
Owns devices, device versions, components and component versions,
device components, interfaces, architecture, assets and exposure
observations. Inventory is scoped to a device version and copied forward
to new versions (ADR-018).

### Assessment and vulnerability
Owns SBOMs, vulnerability matching results, enrichment usage,
assessments, assessment observations from every engine, persistent
findings, validation, risk assessment, and (M4) remediation and retest.

### Intelligence
Owns sources, source owners and assessments, artifact text and lineage,
observations, claims, assertions, evidence bases, claim assessments,
questions, hypotheses and their evidence links.

### Reporting
Owns reports, versions, classified sections, citations, reviews and
releases. Published content is immutable; corrections create a new
version.

### Processing (Python worker)
Owns format detection, parsing, matching evaluation, enrichment
retrieval and AI-assisted extraction and drafting. It produces results;
it does not own state.

## 5. End-to-end data flows

### 5.1 Device and SBOM assessment (M1–M2)

1. Analyst creates a device and device version; inventory is modeled.
2. Analyst uploads a CycloneDX SBOM. Java stores the bytes, computes
   SHA-256, creates an `artifact` and an `sbom` row, and enqueues an
   `SBOM_PARSE` job.
3. The worker claims the job, parses the SBOM, normalizes component
   identities and returns components with their source references.
4. Java resolves component identities (global when a public PURL exists,
   otherwise tenant-private), records `device_component` rows and
   enqueues `VULN_MATCH` and `ENRICH` jobs.
5. The worker evaluates matches against affected-version ranges and
   retrieves CVSS, EPSS and KEV data for matched vulnerabilities only.
6. Java records insert-only evaluations and enrichment observations. The
   SBOM matcher engine produces `assessment_observation` rows.
7. Java applies the fingerprint rule: new findings are created in NEW,
   existing ones gain a linked observation.
8. Analyst triages and validates. Risk assessment applies the versioned,
   transparent rule set.
9. Analyst drafts an operational report; a reviewer approves; Java
   publishes an immutable version.

### 5.2 Second engine and deduplication (M2b)

1. Analyst uploads a scanner export (MedSecure generic JSON or a mapped
   sample format). Java stores it and enqueues `SCANNER_PARSE`.
2. The worker returns normalized observations. Java resolves assets to
   inventory where possible.
3. Fingerprinting links observations to existing findings or creates new
   ones. Ambiguous matches become PROPOSED links for analyst review.
4. One finding can show observations from both engines; similar but
   distinct findings remain separate.

A scanner adapter never confirms a vulnerability. Engines create
findings in NEW only.

### 5.3 Threat intelligence production (M3A–M3C)

1. **Requirements:** analyst records an intelligence question.
2. **Collection:** register source and owner, then upload or ingest an
   artifact. Java stores it and enqueues `TEXT_EXTRACT` or `STIX_PARSE`.
3. **Preservation and normalization:** the worker produces
   `artifact_text` segments and structured objects.
4. **Extraction:** deterministic extraction (CVE, ATT&CK IDs, hashes),
   then AI-assisted extraction as `ai_suggestion` rows. Accepted
   suggestions become observations, claims and assertions.
5. **Technical validation and enrichment** of identifiers and claims.
6. **Fusion:** analyst records lineage, owners and evidence bases; the
   independence computation groups assertions.
7. **Analysis:** analyst assesses claims and hypotheses, linking claims,
   findings and enrichment as evidence.
8. **Production:** report sections drafted (AI-assisted), each citing
   frozen records; citation verification runs.
9. **Disclosure review:** section classifications are checked against
   their citation floors; sanitized sections are approved by a reviewer.
10. **Publication:** reviewer approves, Java publishes.
11. **Release:** a release with a classification ceiling and TLP marking
    exports only eligible sections.
12. **Monitoring and feedback:** new evidence reopens hypotheses;
    corrections create new versions.

## 6. Trust boundaries

| Boundary | Controls |
| --- | --- |
| Browser to API | Session authentication, CSRF, input validation, authorization by role, clearance and organization on every request |
| Java to PostgreSQL | Application role without DELETE or UPDATE on insert-only tables; triggers enforce immutability and scope |
| Worker to PostgreSQL | Read-only role plus column-level grants to claim jobs and extend leases |
| Worker to Java | Internal endpoint, service token, lease token and result digest; schema validation |
| External content to parsers | All content untrusted; size and type limits; parser subprocess with timeouts and memory limits |
| Platform to external feeds | Allowlisted destinations; artifact URLs are never fetched automatically |
| Retrieved content to AI model | Authorization applied in the retrieval query; content treated as data; classification-aware provider routing |
| Internal analysis to release | Section classification floor, disclosure review, reviewer approval, release ceiling |
| Artifact storage | Immutable files; Java read-write, worker read-only; downloads served as attachments from a separate origin |
| Organization boundary | `organization_id` on tenant data, composite foreign keys, two-organization tests; row-level security before multi-organization deployment |

## 7. Integration strategy

Every source adapter implements the same contract:

- source type and format;
- original artifact reference;
- normalized output conforming to a versioned JSON Schema;
- record-level errors and warnings;
- processor name and version;
- source and collection timestamps.

Adapters run as job types in the worker. Initial adapters: CycloneDX
JSON, MedSecure generic scanner JSON, STIX 2.1 JSON, text and PDF
extraction, OSV/NVD/EPSS/KEV retrieval, manual observations through the
UI.

Later: SPDX, TAXII, commercial feeds, scanner APIs, cloud posture tools.

## 8. Security architecture

- Local accounts with Spring Security sessions; roles ANALYST, REVIEWER,
  ADMIN; clearance-based reads; separation of duties on by default
  (ADR-011).
- Organization scoping on every query; composite foreign keys; tenant
  isolation tests from M0 (ADR-012).
- Least-privilege database roles: application, worker, purge (unused by
  the application).
- Secrets outside source control (environment or Docker secrets in
  development; a secret manager when deployed); secret scanning in CI.
- Upload limits, allowlisted formats, parser isolation, XML external
  entities disabled, JSON depth limits, decompression limits.
- Original artifacts downloaded as attachments from a separate origin
  with a strict content security policy; indicators defanged in the UI.
- Audit of state changes and of RESTRICTED reads.
- Prompt-injection defences per AI_DESIGN; AI cannot set reliability,
  credibility, independence or confidence.
- No device-communication libraries in the dependency tree (checked in
  CI); no autonomous exploit execution or device control.

## 9. Deployment view

MVP Docker Compose services:

- `frontend`
- `backend`
- `processing-worker`
- `postgres` (PostgreSQL 18)

Artifact storage is a named volume, mounted read-write in `backend` and
read-only in `processing-worker`. Production topology, cloud provider,
identity provider and object storage remain open until deployment is in
scope.

## 10. Architecture evolution

- No graph database; revisit only if recursive lineage queries prove too
  slow.
- No message broker; PostgreSQL LISTEN/NOTIFY can reduce polling latency
  if needed.
- No vector database; pgvector can be added inside PostgreSQL if
  full-text retrieval proves insufficient for AI features.
- A separate egress-capable worker pool for feeds arrives in M4.
- OIDC and row-level security arrive before any multi-organization
  deployment.
