# MedSecure Threat Model

**Baseline:** v0.2

## 1. Scope and assumptions

This threat model covers the MedSecure platform: users, uploaded
artifacts, external feeds, the Java backend, the Python processing
worker, AI integrations, PostgreSQL, artifact storage and the reporting
workflow.

The MVP uses simulated medical-device data, does not connect to real
devices and stores no patient health information. Any active assessment
activity must be explicitly authorized and performed in a safe lab
environment; the MVP contains no active-testing capability.

## 2. Assets to protect

- User credentials, sessions and the service token.
- Device inventories, architecture and component details.
- Findings, validation history and assessment evidence.
- Restricted intelligence sources, source identities and raw artifacts.
- Licensed content and its usage terms.
- Hypotheses, unpublished reports and restricted report sections.
- Integration secrets (feed API keys, LLM provider keys).
- Integrity of artifacts, insert-only assessments, published reports and
  the audit trail.

## 3. Trust boundaries

1. Browser to backend API.
2. Backend to PostgreSQL (application role).
3. Processing worker to PostgreSQL (worker role) and to the internal
   result endpoint.
4. Uploaded files to parsers.
5. Platform to external feeds.
6. Retrieved content to AI model context, and model output to the UI.
7. Internal analysis to published and released reports.
8. Organization boundary within the database.
9. Privileged purge role (future).

## 4. Threat scenarios and controls

| Threat | Example | Controls |
| --- | --- | --- |
| Malicious upload | Crafted PDF, JSON, XML SBOM or archive exploits a parser | Size and type limits; parser subprocess with timeouts and memory limits; XML external entities disabled; JSON depth limits; decompression limits; dependency updates; parser fuzzing in CI |
| Parser compromise reaching the network | Exploited parser exfiltrates data | Parsing has no reason to use the network; separate egress-capable worker pool for feeds in M4; until then, outbound destinations allowlisted |
| SSRF | URL in a STIX `external_references` field fetched by the platform | Artifact URLs are never fetched automatically; any fetch goes through an allowlisted fetcher |
| Command prompt injection | Report text instructs the model to reveal secrets or call tools | Content treated as data; no side-effecting tools in the model loop; schema-validated output |
| Biasing prompt injection | Report claims to be "highly reliable, independently confirmed" | AI cannot set reliability, credibility, independence, validation or confidence; human review; evaluation cases |
| Retrieval leakage | RESTRICTED text enters a summary for an uncleared user | Authorization applied in the retrieval query; classification-aware provider routing; blocking evaluation case |
| Model output exfiltration | Markdown image URL in AI output leaks data when rendered | Output sanitized; remote content not auto-loaded |
| False intelligence | Fabricated report or manipulated indicator treated as fact | Provenance, source assessment, technical validation, independence computation, analyst review |
| Inflated corroboration | Derivative articles counted as independent confirmation | Lineage, source owner and evidence-basis grouping; explanation shown; tests |
| Source leakage | Restricted source identity appears in an external release | Section classification floors, source descriptors, disclosure review, release ceilings, separation of duties |
| Untrusted content in the browser | Uploaded HTML executes script when viewed | Originals served as attachments from a separate origin with a strict content security policy; indicators defanged |
| Cross-tenant exposure | One organization sees another's findings, or links rows across organizations | Organization scoping on every query; composite foreign keys; private-component scope trigger; two-organization tests from M0; row-level security before multi-organization deployment |
| Credential compromise | Feed, LLM or service credentials exposed | Secrets outside source control; secret scanning in CI; no secrets in logs or model context; rotation when deployed |
| Job result forgery or replay | A stale or duplicate worker result overwrites data | Service token; lease token check; result digest; job row lock; unique (job, source record reference) |
| Worker privilege misuse | Compromised worker writes domain data | Worker role is read-only except claim and lease columns, enforced by grants and trigger |
| Data tampering | Artifact, assessment or published report altered | Hash per artifact; insert-only triggers; immutable published content; no DELETE grants; append-only audit |
| Purge abuse (future) | Purge used to destroy evidence | Separate role unused by the application; two-person approval; tombstones; content-free audit; flagged reports |
| Duplicate or merged findings | Similar alerts hide distinct issues, or duplicates inflate counts | Fingerprints; proposed near matches; one accepted finding per observation enforced by index |
| AI hallucination | Unsupported CVE or claim in a draft | Citation verification; grounding labels; schema validation; reviewer approval |
| Unsafe testing | Assessment affects a real device or third-party service | No active-testing capability in the MVP; no device-communication libraries (CI check); simulated data only |
| Availability attack | Large or malformed files exhaust resources | Upload and result limits; job timeouts; attempt limits; rate limiting on uploads |
| Insecure integration | Compromised feed injects data | Schema validation; source identity and provenance; insert-only enrichment; feed outages never erase prior data |
| Unauthorized reading of restricted material | Insider browses restricted sources | Clearance checks; RESTRICTED reads audited |

## 5. Security requirements

- Authenticate users and authorize every operation by role, clearance
  and organization.
- Enforce separation of duties for approval and second review.
- Use least-privilege database roles: application, worker, purge.
- Enforce immutability, scope and uniqueness rules in the database, not
  only in Java.
- Store secrets outside source control and scan for leaks.
- Validate and encode all user-controlled input; use parameterized
  queries.
- Protect the internal worker endpoint with the service token and keep
  it off the browser origin.
- Audit state changes, administrative actions, publication, release and
  RESTRICTED reads.
- Encrypt network traffic and deployed storage.
- Keep restricted raw intelligence separate from releasable content.
- Treat every external artifact and retrieved passage as untrusted.
- Do not allow AI to execute scans, alter devices, remediate findings,
  set protected fields, or approve, release or publish anything.

## 6. Medical-device safety boundary

MedSecure is a cybersecurity analysis prototype, not a medical device or
clinical decision support tool. It must not:

- connect to or control a therapy device;
- change device settings, firmware, dosing or treatment;
- infer patient harm from a vulnerability score alone;
- present a hypothetical attack path as a demonstrated safety event;
- produce exploit code or step-by-step attack procedures.

Enforcement by architecture, not only policy:

- The MVP contains no BLE, NFC, USB or vendor-protocol client libraries;
  CI fails if one enters the dependency tree.
- Safety relevance uses a fixed vocabulary (NONE_IDENTIFIED, INDIRECT,
  PLAUSIBLE, NEEDS_CLINICAL_REVIEW) with stated assumptions.
- Any future active-testing module requires an active engagement record,
  a lab-only environment flag, a named human operator and an emergency
  stop, and must be added through an ADR.
