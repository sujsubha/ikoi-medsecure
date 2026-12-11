# Roadmap and Initial Backlog

**Baseline:** v0.2

## 1. Delivery strategy

Build a vertical slice early. Establish identity, tenancy, audit,
artifacts and the job queue in M0, because every later table depends on
them. Prove the device and SBOM slice end to end before building the
intelligence system. Do not start with LLM orchestration or autonomous
agents.

No infrastructure beyond the four Compose services (frontend, backend,
processing-worker, postgres) without an ADR.

## 2. Milestones

### M0 — Platform foundation

- Repository, branching conventions, CI (lint, unit, database, secret
  scanning, dependency scanning, device-library check).
- React/TypeScript, Spring Boot and Python worker skeletons; Docker
  Compose with four services.
- PostgreSQL 18 and Flyway; compatibility check in CI.
- Database roles: application, worker, purge (created, unused).
- `organization`, `app_user`, `user_role`, local login with sessions and
  CSRF, clearance, separation-of-duties setting; seeded analyst,
  reviewer and admin.
- `audit_event` with changed fields and RESTRICTED read auditing.
- `artifact`, storage interface with filesystem implementation,
  idempotent upload.
- `processing_job`, worker claim loop, heartbeats, result endpoint,
  sweeper, `NOOP` job; shared JSON Schema contracts.
- OpenAPI file and generated client.

**Exit:** a signed-in analyst uploads a file and a `NOOP` job completes
end to end; the audit log shows who did what; a second organization's
data is invisible in tests; migrations pass on PostgreSQL 18.

### M1 — Device inventory and CGM-100 architecture

- Devices and device versions with copy-forward.
- Components (global and tenant-private) and component versions.
- Device components, interfaces, architecture elements and connections,
  assets, exposure observations.
- CGM-100 fixture with two firmware versions, one component upgraded.
- Inventory UI and API tests.

**Exit:** PRD acceptance criteria 1–2; inventory differs correctly
between the two versions.

### M2 — SBOM and vulnerability assessment

- CycloneDX JSON import through `SBOM_PARSE`; identity resolution.
- Matching through `VULN_MATCH`; insert-only evaluations.
- CVSS, EPSS and KEV through `ENRICH` for matched vulnerabilities.
- SBOM matcher as an engine producing assessment observations.
- Persistent findings, fingerprints, workflow transitions, validation.
- Versioned rule-based risk assessment.
- Reports with classified sections, citations through `citable_record`,
  review by a different user, approval and immutable publication.

**Exit:** PRD acceptance criteria 3–7 and 12 for device findings.

### M2b — Second engine

- MedSecure generic scanner JSON adapter through `SCANNER_PARSE`.
- Asset resolution; fingerprint deduplication across engines; proposed
  links and decisions.
- Private vulnerability records for manual findings.

**Exit:** PRD acceptance criterion 8; TEST_STRATEGY fixtures 9, 10 and 23
pass.

### M3A — Threat intelligence foundation

- Intelligence questions; source owners, sources, descriptors and
  reliability assessments.
- `TEXT_EXTRACT` and `STIX_PARSE`; `artifact_text` segments.
- Deterministic extraction; observations, claims and assertions.
- Artifact lineage.
- `ai_invocation`, `ai_suggestion`, `AI_EXTRACT`, citation verification,
  authorization before retrieval, suggestion review UI.

**Exit:** PRD acceptance criterion 9.

### M3B — Intelligence fusion and analysis

- Evidence bases; independence computation and explanation.
- Claim assessments with technical validation and credibility.
- Hypotheses, assessments and typed evidence links.
- Correlation with device versions, components and interfaces.
- Validation, correlation and analysis assistants.

**Exit:** PRD acceptance criteria 10–11; fixtures 13, 14, 20, 21 and 22
pass.

### M3C — Intelligence production

- Operational intelligence reports with AI-drafted sections.
- Disclosure review, sanitized sections, source descriptors in output.
- Releases with classification ceilings, TLP 2.0 markings and exports.
- Correction and retraction.
- AI evaluation as a blocking CI gate.

**Exit:** PRD acceptance criterion 12 for intelligence products; the MVP
is complete.

### M4 — Remediation, retesting and continuous operations (post-MVP)

- Remediation and retest; risk acceptance with expiry.
- Coverage reporting per engine.
- Scheduled feed refresh with a separate egress-capable worker pool.
- Reassessment triggers and reopen rules; "what changed since the
  report"; version comparison.

## 3. Initial backlog

| ID | Item | Priority | Milestone |
| --- | --- | --- | --- |
| CORE-001 | Monorepo, service skeletons, Compose (four services) | P0 | M0 |
| CORE-002 | PostgreSQL 18, Flyway, database roles, compatibility check | P0 | M0 |
| CORE-003 | CI: lint, tests, secret scan, dependency scan, device-library check, own SBOM | P0 | M0 |
| IAM-001 | Organizations, users, roles, clearance, sessions, CSRF | P0 | M0 |
| IAM-002 | Separation-of-duties setting and seeded accounts | P0 | M0 |
| AUD-001 | Audit events and RESTRICTED read auditing | P0 | M0 |
| ART-001 | Artifact upload, storage interface, SHA-256, idempotency | P0 | M0 |
| JOB-001 | Job table, claim loop, heartbeats, result endpoint, sweeper, NOOP | P0 | M0 |
| API-001 | OpenAPI file, problem details, ETag concurrency, generated client | P0 | M0 |
| DEV-001 | Devices and device versions with copy-forward | P0 | M1 |
| DEV-002 | Components (global and private) and versions; scope trigger | P0 | M1 |
| DEV-003 | Interfaces, architecture, assets, exposure observations | P0 | M1 |
| DEV-004 | CGM-100 fixture with two firmware versions | P0 | M1 |
| SBOM-001 | CycloneDX parse job and identity resolution | P0 | M2 |
| VULN-001 | Vulnerabilities, identifiers, ranges; matching job | P0 | M2 |
| VULN-002 | CVSS, EPSS and KEV enrichment job | P0 | M2 |
| ASMT-001 | Assessments, sources, observations; SBOM matcher engine | P0 | M2 |
| ASMT-002 | Persistent findings, fingerprints, partial unique index, transitions | P0 | M2 |
| ASMT-003 | Validation records and risk assessment rule set | P0 | M2 |
| RPT-001 | Reports, versions, sections, citations, review, publication | P0 | M2 |
| ASMT-004 | Generic scanner adapter and cross-engine deduplication | P1 | M2b |
| TI-001 | Questions, source owners, sources, descriptors, reliability | P0 | M3A |
| TI-002 | Text extraction and STIX parsing jobs | P0 | M3A |
| TI-003 | Observations, claims, assertions, lineage | P0 | M3A |
| AI-001 | AI invocation and suggestion model; extraction; citation verification; review UI | P1 | M3A |
| TI-004 | Evidence bases and independence computation | P0 | M3B |
| TI-005 | Claim assessments | P0 | M3B |
| TI-006 | Hypotheses, assessments, typed evidence links | P0 | M3B |
| TI-007 | Device correlation | P0 | M3B |
| AI-002 | Validation, correlation and analysis assistants | P1 | M3B |
| RPT-002 | AI-drafted sections, disclosure review, sanitization, releases with TLP | P1 | M3C |
| RPT-003 | Correction and retraction | P1 | M3C |
| AI-003 | AI evaluation CI gate | P1 | M3C |
| OPS-001 | Remediation, retest, risk acceptance | P2 | M4 |
| OPS-002 | Coverage, scheduled refresh, reassessment triggers | P2 | M4 |

## 4. First sprint

1. Create the `medsecure` repository with the v0.2 documentation.
2. Service skeletons and four-service Docker Compose.
3. PostgreSQL 18, Flyway, database roles and the compatibility check.
4. Organizations, users, roles, sessions and seeded accounts.
5. Audit events.
6. Artifact upload with storage interface.
7. Job table, worker claim loop and `NOOP` end to end.
8. CI with two-organization database tests.

## 5. Definition of done

A backlog item is done when:

- acceptance criteria are met;
- tests are added and pass, including database-level tests for any new
  constraint or trigger, with two organizations;
- OpenAPI and JSON Schema contracts are updated;
- errors, audit behaviour and authorization are defined;
- security and provenance implications are reviewed;
- affected documents (PRD, HLD, LLD, DATA_MODEL, DECISIONS) are updated
  in the same change.
