# MedSecure Logical Data Model

**Baseline:** v0.2. Implements ADR-009 to ADR-022.

This is the logical model. Physical details (exact types, index names,
trigger code) belong in Flyway migrations, which must follow the
conventions below.

## 1. Modeling principles

- Preserve original artifacts separately from normalized records.
- Distinguish global reference data from tenant-specific applicability.
- Keep source reliability, information credibility, technical
  validation, independence, analyst confidence and device applicability
  as separate dimensions.
- Assessments are insert-only. History is never rewritten; the current
  value is the latest row.
- Every stored link is a real foreign key.
- Nothing is deleted in ordinary operation. Records are retracted or
  deactivated.
- Use relational tables. JSONB holds raw or source-specific payloads and
  structured explanations, never relationships.

## 2. Conventions (apply to every table)

| Convention | Rule |
| --- | --- |
| Primary keys | UUIDv7 |
| Tenant scope | `organization_id NOT NULL` on tenant-scoped tables. Global reference tables have none, or have a nullable `organization_id` where they also hold tenant-private rows (`component`, `vulnerability`) |
| Cross-row tenant integrity | A link between two tenant-scoped rows uses composite foreign keys on (organization_id, id). Tenant-scoped tables therefore carry a unique (organization_id, id) |
| Actor columns | `created_at`, `created_by_type` (USER, SYSTEM, AI), `created_by_user_id` (nullable), `created_by_ref` (nullable: job ID or AI suggestion ID) |
| Proposed records | Link tables that AI or rules may populate carry `status` (PROPOSED, ACCEPTED, REJECTED), `decided_by`, `decided_at`. Rows created directly by a user or a deterministic rule start ACCEPTED |
| Insert-only tables | No UPDATE or DELETE grant for the application role; a trigger rejects updates. The current value is exposed through a `current_*` view |
| Deletion | No DELETE grant on domain tables. Every foreign key is ON DELETE RESTRICT. Retraction uses `retracted_at`, `retracted_by`, `retraction_reason` |
| Timestamps | `timestamptz`, stored in UTC |
| Classification | Ordered enum PUBLIC < INTERNAL < RESTRICTED |
| State columns | Changed only through explicit commands that write an audit event; never through a generic update |

## 3. Global versus tenant data

| Global (no tenant column) | Global or tenant-private (nullable `organization_id`) | Tenant-scoped |
| --- | --- | --- |
| `vulnerability_identifier` (follows its vulnerability), `vulnerability_affected_range`, `vulnerability_enrichment_observation`, `attack_technique`, `citable_record` | `component`, `vulnerability` (and `component_version` by inheritance) | Everything else |

A global row never references a tenant-scoped row. An organization may
reference global rows and its own private rows only; a trigger enforces
this on `device_component`, `sbom_component`, `assessment_observation`,
`component_vulnerability_evaluation` and `finding`.

## 4. Entity groups

Columns listed are those that define relationships, state and
integrity. Descriptive columns are omitted.

### 4.1 Platform (M0)

| Table | Key columns | Integrity |
| --- | --- | --- |
| `organization` | name | One seeded row in the MVP; two in tests |
| `app_user` | organization, username, password_hash, clearance, active, last_login_at; `external_subject` reserved for OIDC | Unique (organization, username) |
| `user_role` | user, role (ANALYST, REVIEWER, ADMIN) | Composite key |
| `audit_event` | organization, actor_type, actor_user (nullable), action, entity_type, entity_id, changed_fields (JSONB: field, old, new), reason, correlation_id, occurred_at | Insert-only. No foreign key on (entity_type, entity_id), deliberately, so audit covers every table and survives purge |
| `artifact` | organization, artifact_type (SBOM, SCANNER_EXPORT, INTEL_REPORT, STIX_BUNDLE, ATTACHMENT, REPORT_EXPORT), source (nullable), sha256, storage_key, original_file_name, media_type, size_bytes, classification, lineage_status (ORIGINAL, DERIVED, UNKNOWN), source_published_at, collected_at, collected_by, collection_method, ingested_at, idempotency_key, retention_until, purged_at, purge_request (nullable) | Unique (organization, idempotency_key). Bytes never modified. sha256 indexed, not unique |
| `processing_job` | organization, job_type, contract_version, state, priority, payload (JSONB), artifact (nullable), idempotency_key, attempts, max_attempts, available_at, lease_owner, lease_token, lease_expires_at, last_error_code, last_error, result_digest, supersedes_job (nullable), started_at, finished_at | Unique (organization, job_type, idempotency_key). Worker role may change only claim and lease columns (LLD 3) |
| `processing_job_record_error` | job, record_ref, code, message | Insert-only |

### 4.2 Device and inventory (M1)

| Table | Key columns | Integrity |
| --- | --- | --- |
| `device` | organization, manufacturer, model, category, description | |
| `device_version` | organization, device, version_label, firmware_build, software_build, release_date, lifecycle_status | Unique (device, version_label) |
| `component` | organization (nullable: NULL = global), component_type (LIBRARY, FIRMWARE, HARDWARE, OS, APPLICATION, SERVICE), supplier, name, normalized_supplier, normalized_name, purl_base, cpe_vendor_product | Partial unique indexes: global by purl_base; global without PURL by (type, normalized_supplier, normalized_name); private by the same keys within organization |
| `component_version` | component, version, purl | Unique (component, version). Inherits scope from component |
| `device_component` | organization, device_version, component_version, presence_basis (SBOM, MANUAL, SCAN), sbom_component (nullable) | Unique (device_version, component_version, presence_basis). Scope trigger |
| `device_interface` | organization, device_version, interface_kind (BLE, WIFI, CELLULAR, USB, NFC, DEBUG, API, MOBILE_APP, CLOUD_ENDPOINT, NETWORK_SERVICE), exposure_notes | Copied forward with a new device version |
| `architecture_element` | organization, device_version, element_type, name | Copied forward |
| `architecture_connection` | organization, device_version, from_element, to_element, interface (nullable), protocol | Both elements in the same device version |
| `exposure_observation` | organization, device_version, interface or asset, observation, method, observed_at, confidence | Insert-only |
| `asset` | organization, asset_type (ENDPOINT, CLOUD_SERVICE, APP_BUILD, HOST, GATEWAY), identifier, device_version (nullable), architecture_element (nullable) | Unique (organization, asset_type, identifier) |

### 4.3 SBOM and vulnerability (M2)

| Table | Key columns | Integrity |
| --- | --- | --- |
| `sbom` | organization, device_version, artifact, format, spec_version, job | One SBOM row per artifact |
| `sbom_component` | organization, sbom, source_ref, raw_component (JSONB), component_version (nullable), parse_status, job | Unique (job, source_ref). Unresolved rows kept |
| `vulnerability` | organization (nullable: NULL = global), description, published_at, modified_at, canonical_source | Private rows hold internal advisories with no public ID |
| `vulnerability_identifier` | vulnerability, scheme (CVE, GHSA, OSV, VENDOR, INTERNAL), value | Unique (scheme, value) for public schemes; unique (organization, value) for INTERNAL |
| `vulnerability_affected_range` | vulnerability, purl_base or cpe, range_expression, source, retrieved_at | Insert-only per retrieval |
| `vulnerability_enrichment_observation` | vulnerability, signal_type (CVSS, EPSS, KEV, VENDOR_ADVISORY, EXPLOIT_REPORT), observed_value (JSONB), source, source_published_at, retrieved_at, source_record_version | Insert-only. Citable. Missing values are never synthesized |
| `vendor_affected_version_statement` | organization, vulnerability, component, version_range, status, source artifact, statement_date | Insert-only |
| `vex_statement` | organization, vulnerability, product (device_version or component_version), status, justification, source artifact | Insert-only. Ingestion only in the MVP |
| `component_vulnerability_evaluation` | organization, component_version, vulnerability, match_status (CONFIRMED_MATCH, POSSIBLE_MATCH, NO_MATCH, INSUFFICIENT_VERSION_DATA, NEEDS_REVIEW), match_method, rationale, evaluator_version, evaluated_at, job | Insert-only. A new evaluation never overwrites an old one |

### 4.4 Assessment and findings (M2, M2b; remediation M4)

| Table | Key columns | Integrity |
| --- | --- | --- |
| `assessment` | organization, device_version, name, scope_notes, started_at, ended_at | |
| `assessment_source` | organization, assessment, engine (SBOM_MATCHER, SCANNER, MANUAL), tool_name, tool_version, artifact (nullable), declared_scope (JSONB) | Declared scope feeds coverage reporting |
| `assessment_observation` | organization, assessment_source, asset, component_version, vulnerability, cwe (all nullable), source_native_id, title, source_severity, source_confidence, raw (JSONB), evaluation (nullable), job | Immutable. Unique (job, source_native_id) |
| `finding` | organization, fingerprint, finding_type (VULNERABILITY, CONFIGURATION, DESIGN, MANUAL), title, workflow_state, asset, device_version, component_version, vulnerability, cwe (all nullable) | Unique (organization, fingerprint). Check constraint on valid scope combinations per finding type. No assessment column |
| `finding_observation` | organization, finding, assessment_observation, link_basis (FINGERPRINT, ANALYST, AI), status, decided_by, decided_at | Partial unique index on (assessment_observation) where status = ACCEPTED. Composite organization foreign keys |
| `finding_validation` | organization, finding, verdict, exploitability, method, rationale, limitations, reviewer, reviewed_at | Insert-only. Citable |
| `risk_assessment` | organization, finding, scoring_model_version, enrichment observations used (link table `risk_assessment_input`), device_context (JSONB), exploitability_assessment, safety_relevance, priority, rationale, missing_data (JSONB) | Insert-only. Citable |
| `remediation` (M4) | organization, finding, state, owner, due_date, approver and expiry (for RISK_ACCEPTED) | |
| `retest` (M4) | organization, finding, remediation, result (PASS, FAIL, PARTIAL), method, evidence artifact, performed_by, performed_at | Insert-only |

### 4.5 Intelligence (M3A, M3B)

| Table | Key columns | Integrity |
| --- | --- | --- |
| `source_owner` | organization, name, owner_type (VENDOR, RESEARCHER, MEDIA, GOVERNMENT, COMMUNITY, INTERNAL) | Unique (organization, name) |
| `intelligence_source` | organization, owner (source_owner), name, source_type, category, classification, collection_authorization, licence_terms, usage_terms, retention_terms | |
| `source_descriptor` | organization, source, publishable_description | Used in reports instead of the source identity |
| `source_assessment` | organization, source, reliability (A–F), rubric_version, rationale, assessor, assessed_at | Insert-only. Citable |
| `artifact_text` | organization, artifact, segment_no, page, section_label, text, sha256 | Immutable. Unique (artifact, segment_no) |
| `artifact_relationship` | organization, from_artifact, to_artifact, relationship_type (DERIVED_FROM, CITES, NEW_VERSION_OF), rationale, status, decided_by | No self-reference. A trigger rejects cycles for DERIVED_FROM and CITES |
| `observation` | organization, artifact, observation_type, statement, span_text (artifact_text), span_start, span_end, quote_hash, classification, extraction_method, extraction_version, ai_suggestion (nullable) | Immutable. Citable |
| `claim` | organization, statement, claim_type, classification, status (PROPOSED, ACCEPTED, REJECTED), ai_suggestion (nullable) | |
| `claim_assertion` | organization, observation, claim, stance (ASSERTS, DENIES, QUALIFIES), basis_status (KNOWN, UNKNOWN), status, decided_by, ai_suggestion (nullable) | Unique (observation, claim). Composite organization foreign keys |
| `evidence_basis` | organization, basis_type (SAMPLE, TELEMETRY, TEST_RESULT, ADVISORY, DISCLOSURE, OTHER), identifier, description | Unique (organization, basis_type, identifier) |
| `claim_assertion_basis` | organization, claim_assertion, evidence_basis | Composite key and composite organization foreign keys |
| `claim_assessment` | organization, claim, credibility (1–6, excluding corroboration), technical_validation (VALIDATED, PARTIALLY_VALIDATED, NOT_VALIDATED, CONTRADICTED), source_assessments in force (link table), independent_line_count, independence_explanation (JSONB), device_applicability, rationale, assessor | Insert-only. Citable |
| `intelligence_question` | organization, question, owner, priority, due_date, status | |
| `intelligence_hypothesis` | organization, question (nullable), statement, scope, status, owner | |
| `hypothesis_assessment` | organization, hypothesis, confidence (LOW, MODERATE, HIGH), likelihood (nullable), assumptions, knowledge_gaps, collection_requirements, rationale, assessor | Insert-only. Citable |
| `hypothesis_claim` | organization, hypothesis, claim, relationship (SUPPORTS, CONTRADICTS, CONTEXTUALIZES), rationale, status, retracted_at | Unique (hypothesis, claim) |
| `hypothesis_finding` | organization, hypothesis, finding, relationship, rationale, status, retracted_at | Unique (hypothesis, finding) |
| `hypothesis_enrichment` | organization, hypothesis, enrichment_observation, relationship, rationale, status, retracted_at | Unique (hypothesis, enrichment_observation) |
| `threat_actor`, `campaign`, `indicator` | organization, name or value, classification | Tenant-scoped |
| `attack_technique` | ATT&CK ID, name, tactic, matrix | Global |
| `threat_relationship` | organization, typed link tables per pair as needed (for example `campaign_technique`, `campaign_indicator`) | Real foreign keys; same status columns |

### 4.6 Reporting and AI

| Table | Key columns | Integrity | Milestone |
| --- | --- | --- | --- |
| `citable_record` | id, record_type (FINDING_VALIDATION, RISK_ASSESSMENT, CLAIM_ASSESSMENT, HYPOTHESIS_ASSESSMENT, SOURCE_ASSESSMENT, OBSERVATION, ENRICHMENT_OBSERVATION) | Each citable table shares its primary key with this table through a composite foreign key on (id, record_type). A deferred constraint trigger checks that each supertype row has exactly one subtype row | M2 |
| `report` | organization, product_type (OPERATIONAL, TACTICAL, STRATEGIC), title, scope | | M2 |
| `report_version` | organization, report, version_no, state, derived_classification, author, approver, approved_at, published_at | Unique (report, version_no). Content frozen once PUBLISHED | M2 |
| `report_section` | organization, report_version, section_no, section_type (EXECUTIVE_SUMMARY, KEY_JUDGMENTS, FINDINGS, EVIDENCE, SOURCES, RECOMMENDATIONS, LIMITATIONS), heading, body (JSONB), classification, sanitized, sanitization_rationale, sanitized_by | Classification at or above its citation floor unless sanitized and approved | M2 (sanitization M3C) |
| `report_section_citation` | organization, report_section, citable_record | One foreign key to `citable_record` | M2 |
| `report_review` | organization, report_version, review_type (TECHNICAL, DISCLOSURE), decision, comments, reviewer | Insert-only | M2 (disclosure M3C) |
| `report_release` | organization, report_version, ceiling_classification, tlp_marking, audience, recipients, export_artifact, released_by, released_at | Insert-only | M3C |
| `ai_invocation` | organization, provider, model, model_version, prompt_template_version, input_artifacts, input_hash, started_at, finished_at, token_counts | Insert-only | M3A |
| `ai_suggestion` | organization, invocation, target_type, proposed_payload (JSONB), verification_result (JSONB), status, decided_by, decided_at, decision_rationale | Accepting creates the canonical row with `created_by_type = AI` and `ai_suggestion` set | M3A |
| `purge_request` | organization, scope, legal_basis, requested_by, approved_by, status, executed_at | Approver differs from requester; executed only by the purge role | Post-MVP |

## 5. Critical relationships

- An `artifact` is the provenance root for SBOMs, scanner observations,
  intelligence observations and report exports.
- A `device` has many `device_version` rows. Components, interfaces,
  architecture and assessments attach to a `device_version`.
- A `component` has many `component_version` rows. A
  `device_component` places a component version in a device version,
  with the basis for believing it is there.
- A vulnerability is global unless private. Applicability is the
  insert-only `component_vulnerability_evaluation`.
- The SBOM matcher, scanners and manual testing all produce
  `assessment_observation` rows. A `finding` consolidates observations
  through `finding_observation`; first and last seen derive from them.
- An intelligence `observation` asserts or denies a `claim` through
  `claim_assertion`. Independence comes from `artifact_relationship`,
  `source_owner` and `evidence_basis`.
- A hypothesis links to claims, findings and enrichment observations
  through three typed link tables.
- A report version is made of classified sections. Each section cites
  insert-only rows through `citable_record`.

## 6. Independence computation (ADR-013)

Computed on demand and recorded in `claim_assessment`:

1. Take the claim's ACCEPTED assertions with stance ASSERTS. DENIES
   assertions are grouped separately in the same way.
2. Resolve each assertion's artifact to its root by following ACCEPTED
   DERIVED_FROM and CITES relationships.
3. Two assertions belong to the same group if they share a root artifact,
   a source owner, or a linked evidence basis. Grouping is transitive.
4. A group counts as an independent line only if its root artifact is
   ORIGINAL and its source owner is known. Other groups are reported as
   "independence not established".
5. A group whose basis is UNKNOWN still counts, with a visible caveat.
6. An analyst may split or merge groups with a rationale, recorded in
   the explanation.

`independence_explanation` stores the groups, member artifacts, the
reason each was joined or excluded, and any override.

## 7. Integrity mechanisms summary

| Rule | Mechanism |
| --- | --- |
| One accepted finding per observation | Partial unique index |
| Links stay within one organization | Composite foreign keys on (organization_id, id) |
| No cross-tenant private component or vulnerability references | Trigger |
| Citations reference real, typed rows | `citable_record` supertype with composite foreign key; deferred trigger for the reverse direction |
| Assessments never change | Insert-only trigger and grants |
| Published reports never change | Trigger on `report_version`, `report_section`, `report_section_citation` once PUBLISHED; purge role excepted |
| Section classification floor | Checked deterministically when a version is submitted for review |
| No lineage cycles | Trigger on `artifact_relationship` |
| Worker can only claim and extend leases | Column-level grants plus trigger on `processing_job` |
| Results applied once | Job row lock and lease token check, plus unique (job, source record reference) on job-created rows |

## 8. Retention and purge (ADR-022)

- In ordinary operation nothing is deleted.
- M0 adds `artifact.retention_until`, `purged_at` and `purge_request`,
  plus retention terms on sources, and creates the purge database role.
- The future purge procedure deletes file bytes, redacts
  `artifact_text`, observation statements and affected
  `audit_event.changed_fields` values, keeps a tombstone with the hash
  and timestamps, writes a content-free audit event, and flags affected
  published report versions for review.

## 9. Entities removed from v0.1

| Removed | Replaced by |
| --- | --- |
| `intelligence_artifact` | `artifact` |
| `processing_event` | `processing_job` |
| `collection_event` | Collection fields on `artifact`; a table may return for scheduled feed pulls in M4 |
| `evidence`, `evidence_relationship` | Typed hypothesis link tables; `artifact_relationship`; `claim_assertion` |
| `corroboration_record` | Computed independence stored in `claim_assessment` |
| `analyst_assessment` | `hypothesis_assessment` |
| `disclosure_policy` | Classification rules in code plus `report_release` |
| `finding_occurrence` (proposed, never adopted) | Derived from `finding_observation` |
| `report_version_reference` (proposed, never adopted) | `report_section_citation` |
