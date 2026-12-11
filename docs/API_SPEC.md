# API Specification

**Baseline:** v0.2

This document describes the API surface and its conventions. The
machine-readable source of truth is `contracts/api/openapi.yaml`
(OpenAPI 3.1), from which the TypeScript client is generated and against
which contract tests run. When they disagree, the OpenAPI file wins and
this document is corrected.

## 1. Conventions

| Topic | Rule |
| --- | --- |
| Base path | `/api/v1` (public); `/internal/v1` (worker only) |
| Format | JSON, except multipart uploads and artifact downloads |
| Authentication | Spring Security server-side session; HttpOnly, Secure, SameSite cookie; CSRF token required on state-changing requests |
| Authorization | Role, clearance and organization checked server-side on every request. Records above the caller's clearance are omitted from lists and return 404 when addressed directly |
| IDs | UUIDv7 |
| Timestamps | UTC, ISO 8601 |
| Errors | RFC 9457 problem details: `type`, `title`, `status`, `detail`, stable `code`, `correlationId` |
| Pagination | Cursor-based: `limit`, `cursor`; responses include `nextCursor` |
| Idempotency | `Idempotency-Key` header required on uploads and ingestion; a repeat returns the original result |
| Concurrency | Responses carry `ETag`; PATCH and state-transition commands require `If-Match`; mismatch returns 412 |
| Conflicts | Competing decisions that violate a database constraint return 409 |
| Async work | Uploads return `202 Accepted` with artifact and job IDs |
| State changes | Explicit transition commands only; no generic PATCH of state fields |
| Restricted fields | Never returned to users without clearance; source identities replaced by source descriptors where required |

## 2. Identity and administration (M0)

| Method and path | Purpose |
| --- | --- |
| `POST /auth/login` | Start a session |
| `POST /auth/logout` | End the session |
| `GET /me` | Current user, roles, clearance, organization |
| `GET /admin/users` · `POST /admin/users` · `PATCH /admin/users/{userId}` | Manage users, roles and clearance (ADMIN) |
| `GET /audit-events` | Query audit events (ADMIN; filters by entity, actor, time) |

## 3. Artifacts and jobs (M0)

| Method and path | Purpose |
| --- | --- |
| `POST /artifacts` | Multipart upload with artifact type, classification and optional source; returns 202 |
| `GET /artifacts/{artifactId}` | Metadata, hash, lineage status, related jobs |
| `GET /artifacts/{artifactId}/content` | Download original bytes as an attachment from the separate content origin; audited for RESTRICTED |
| `GET /jobs/{jobId}` | State, attempts, warnings, record errors, outcome |
| `POST /jobs/{jobId}/cancel` | Cancel a queued or running job |
| `POST /jobs/{jobId}/rerun` | Create a new job superseding a PARTIAL or FAILED one |

## 4. Devices and inventory (M1)

| Method and path | Purpose |
| --- | --- |
| `POST /devices` · `GET /devices` · `GET /devices/{deviceId}` · `PATCH /devices/{deviceId}` | Devices |
| `POST /devices/{deviceId}/versions` | Create a version (optionally copying inventory forward from another version) |
| `GET /devices/{deviceId}/versions` · `GET /device-versions/{versionId}` | Versions |
| `GET /device-versions/{versionId}/components` · `POST /device-versions/{versionId}/components` | Device components |
| `GET /device-versions/{versionId}/architecture` | Elements, connections and interfaces |
| `POST /device-versions/{versionId}/interfaces` · `POST /device-versions/{versionId}/architecture-elements` · `POST /device-versions/{versionId}/architecture-connections` | Model the version |
| `GET /device-versions/{versionId}/compare/{otherVersionId}` | Inventory differences (M4) |
| `GET /components?query=` · `GET /components/{componentId}` | Visible components (global and own private) |
| `POST /assets` · `GET /assets` | Assets |

## 5. SBOM and vulnerabilities (M2)

| Method and path | Purpose |
| --- | --- |
| `POST /device-versions/{versionId}/sboms` | Upload an SBOM; returns 202 with artifact, SBOM and job IDs |
| `GET /sboms/{sbomId}` · `GET /sboms/{sbomId}/components` | Status and parsed components with resolution |
| `GET /device-versions/{versionId}/evaluations` | Component-vulnerability evaluations (latest per pair, with history link) |
| `POST /evaluations/{evaluationId}/reviews` | Analyst match decision, recorded as a new evaluation |
| `GET /vulnerabilities/{vulnerabilityId}` | Identifiers, ranges and current enrichment |
| `GET /vulnerabilities/{vulnerabilityId}/enrichment` | Enrichment history with retrieval dates |

## 6. Assessments and findings (M2, M2b)

| Method and path | Purpose |
| --- | --- |
| `POST /device-versions/{versionId}/assessments` · `GET /assessments/{assessmentId}` | Assessments |
| `POST /assessments/{assessmentId}/sources` | Register an engine source |
| `POST /assessment-sources/{sourceId}/imports` | Upload a scanner export; returns 202 (M2b) |
| `POST /assessment-sources/{sourceId}/observations` | Record a manual observation |
| `GET /findings` | Filter by device version, state, priority, vulnerability |
| `GET /findings/{findingId}` | Finding, linked observations, validations, risk assessments |
| `POST /findings/{findingId}/transitions` | Body: target state, rationale. Requires `If-Match` |
| `POST /findings/{findingId}/validations` | Add a validation record |
| `POST /findings/{findingId}/risk-assessments` | Add a risk assessment |
| `POST /finding-observations/{linkId}/decision` | Accept or reject a proposed link |
| `POST /findings/{findingId}/remediations` · `POST /remediations/{id}/transitions` · `POST /findings/{findingId}/retests` | M4 |

## 7. Intelligence (M3A, M3B)

| Method and path | Purpose |
| --- | --- |
| `POST /source-owners` · `POST /intelligence/sources` · `GET /intelligence/sources` | Sources and owners |
| `POST /intelligence/sources/{sourceId}/assessments` | Add a reliability assessment |
| `POST /intelligence/sources/{sourceId}/descriptors` | Publishable source description |
| `GET /artifacts/{artifactId}/text` | Text segments (clearance-checked) |
| `POST /artifact-relationships` · `POST /artifact-relationships/{id}/decision` | Lineage |
| `GET /artifacts/{artifactId}/observations` · `POST /observations` | Observations |
| `POST /claims` · `GET /claims/{claimId}` · `POST /claims/{claimId}/decision` | Claims (decision for PROPOSED claims) |
| `POST /claim-assertions` · `POST /claim-assertions/{id}/decision` | Assertions with stance and basis |
| `POST /evidence-bases` | Evidence bases |
| `GET /claims/{claimId}/independence` | Computed independence and explanation |
| `POST /claims/{claimId}/assessments` | Claim assessment (stores the computed independence) |
| `POST /intelligence/questions` · `POST /intelligence/hypotheses` · `GET /intelligence/hypotheses/{id}` | Questions and hypotheses |
| `POST /intelligence/hypotheses/{id}/assessments` | Hypothesis assessment |
| `POST /intelligence/hypotheses/{id}/transitions` | State changes |
| `POST /intelligence/hypotheses/{id}/claims` · `/findings` · `/enrichments` | Link evidence |
| `POST /hypothesis-links/{type}/{linkId}/retract` | Retract a link |

## 8. AI suggestions (M3A)

| Method and path | Purpose |
| --- | --- |
| `GET /ai-suggestions?status=PROPOSED` | Suggestions awaiting review (verified ones only) |
| `GET /ai-suggestions/{id}` | Payload, citations, verification result, invocation details |
| `POST /ai-suggestions/{id}/decision` | Accept (optionally edited) or reject, with rationale |

## 9. Reports (M2, M3C)

| Method and path | Purpose |
| --- | --- |
| `POST /reports` · `GET /reports/{reportId}` | Reports |
| `POST /reports/{reportId}/versions` | New draft version (optionally from a previous version) |
| `GET /report-versions/{versionId}` | Version with visible sections |
| `POST /report-versions/{versionId}/sections` · `PATCH /report-sections/{sectionId}` | Sections (drafts only) |
| `POST /report-sections/{sectionId}/citations` | Cite a citable record |
| `POST /report-versions/{versionId}/transitions` | Submit, return, approve, publish, retract |
| `POST /report-versions/{versionId}/reviews` | Technical or disclosure review |
| `POST /report-sections/{sectionId}/sanitization` | Approve a sanitized section (REVIEWER, M3C) |
| `POST /report-versions/{versionId}/releases` · `GET /report-releases/{id}` | Releases with ceiling and TLP (M3C) |

Publication and release enforce approval, separation of duties, section
floors and release ceilings server-side.

## 10. Internal worker API

| Method and path | Purpose |
| --- | --- |
| `POST /internal/v1/jobs/{jobId}/result` | Submit a result (LLD 3.3) |

Authenticated by the service token; not routable from the browser
origin. Job claiming and heartbeats happen directly in PostgreSQL.
