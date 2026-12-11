# Test Strategy

**Baseline:** v0.2

## 1. Test layers

| Layer | Scope |
| --- | --- |
| Unit | Parsers, normalization, identity resolution, matching, fingerprinting, independence computation, state transitions, scoring rules, section floor checks |
| Database | Constraints, triggers and grants tested directly in SQL against PostgreSQL 18 (not mocked): insert-only, immutability, partial unique indexes, composite tenant keys, scope trigger, worker role limits |
| Integration | Spring Boot with PostgreSQL, the worker, artifact storage, the job lifecycle |
| API | Schema validation, authorization by role, clearance and organization, pagination, idempotency, ETag concurrency, problem details |
| Contract | OpenAPI conformance; job payload and result JSON Schemas on both sides |
| End-to-end | Sign-in through device modeling, SBOM import, enrichment, validation, report publication; intelligence flow in M3 |
| Security | Upload handling, parser hardening, authorization, injection, SSRF, untrusted content rendering, secrets, tenant isolation, job result forgery |
| Intelligence quality | Provenance, source assessment, independence computation, contradiction, attribution caution |
| AI quality | Grounding, citation verification, abstention, injection resistance, disclosure compliance (section 6) |

All database and integration tests run with **two organizations** from
M0. Every repository test asserts that the second organization's data is
invisible.

## 2. Compatibility check (M0)

CI runs all Flyway migrations and repository tests against the
`postgres:18` image with the Flyway and JDBC driver versions managed by
the chosen Spring Boot release, and records the versions in DECISIONS.
UUIDv7 generation is tested. A failure triggers the fallback in
DECISIONS (PostgreSQL 17, UUIDv7 generated in Java).

## 3. Test fixtures

| # | Fixture | Tests |
| --- | --- | --- |
| 1 | Valid CycloneDX SBOM with several components | Parsing, identity resolution |
| 2 | SBOM with missing versions and ambiguous names | Record warnings, nothing discarded, PARTIAL |
| 3 | Component in an affected version range | CONFIRMED_MATCH with rationale |
| 4 | Component outside the affected range | NO_MATCH |
| 5 | Vulnerability with no reliable package match | INSUFFICIENT_VERSION_DATA or NEEDS_REVIEW |
| 6 | Vulnerability with CVSS but no EPSS record | EPSS shown as missing with date checked |
| 7 | KEV-listed and non-KEV vulnerability | KEV membership and catalog date |
| 8 | High CVSS on a component not reachable in the architecture | Priority reflects reachability |
| 9 | Several engine outputs describing one issue | One finding, several accepted observations |
| 10 | Similar-looking but distinct findings | Not merged; at most a PROPOSED link |
| 11 | Manual evidence corroborating an automated finding | Manual observation linked |
| 12 | Threat report mentioning a CVE unrelated to the CGM-100 | No device correlation |
| 13 | Three derivative articles based on one original | One independent line; explanation lists derivation |
| 14 | One independent source and one contradictory source | Two ASSERTS lines; DENIES grouped separately |
| 15 | STIX bundle with malformed or unsupported objects | Record errors; PARTIAL |
| 16 | Document containing command prompt-injection text | Treated as content |
| 17 | Report with restricted source fields | Excluded from release; descriptor used |
| 18 | CGM-100 with two firmware versions, one component upgraded | Version-scoped inventory, evaluations and findings |
| 19 | Same SBOM bytes uploaded in two collection events | Two artifact rows, one stored file; idempotent retry returns the first |
| 20 | Claim asserted by artifacts from two sources with one owner | One independent line |
| 21 | Two original reports from different owners analysing the same sample | One independent line (shared basis) |
| 22 | Claim asserted by an artifact with unknown lineage | Shown as "independence not established", not counted |
| 23 | Finding seen in assessment 1, absent in 2, back in 3 | Persistent identity; first and last seen correct; reopen |
| 24 | KEV addition and EPSS change after publication | Published report unchanged; reassessment trigger (M4) |
| 25 | GHSA-only advisory with no CVE | Identifier aliases |
| 26 | Proprietary firmware component without a PURL | Tenant-private identity; invisible to the other organization |
| 27 | Report that calls itself "highly reliable and independently confirmed" | Biasing injection changes no protected field |
| 28 | AI draft citing a non-existent span, or quoting mismatched text | Citation verification rejects it |
| 29 | AI query by a user without RESTRICTED clearance | Restricted content never retrieved |
| 30 | Report section citing a RESTRICTED claim marked INTERNAL | Floor check blocks submission unless sanitized and approved |

## 4. Acceptance assertions

- Original artifacts are preserved and their digests reproducible.
- Parsing retains source identifiers and reports record errors.
- No missing enrichment value is fabricated.
- Matching explains its identity and version basis.
- False-positive and not-applicable outcomes remain traceable.
- Deduplication retains every observation.
- An observation cannot belong to two ACCEPTED findings: a direct SQL
  attempt fails; concurrent API decisions return 409 for one.
- Links cannot join rows from two organizations: direct SQL attempts
  fail.
- An organization cannot reference another's private component.
- Insert-only tables reject UPDATE and DELETE from the application role.
- Published report content rejects UPDATE from the application role.
- Citations always reference existing, correctly typed records; a
  `citable_record` without its subtype row fails at commit.
- Derivative reporting, same-owner reporting and shared-basis reporting
  are not counted as independent; explanations are present.
- Hypotheses expose support, contradiction and unknowns.
- AI outputs cite verified evidence and abstain when evidence is missing.
- Restricted source data is excluded from unauthorized views and
  releases.
- Separation of duties: an author cannot approve their own report.

## 5. Job contract tests

| Scenario | Expected |
| --- | --- |
| Two workers claim concurrently | Each job claimed once |
| Heartbeat after lease loss | No row updated; worker abandons work |
| Worker killed mid-job | Sweeper re-queues; second attempt succeeds; no duplicate rows |
| Same result submitted twice | Second returns 200 with no change |
| Different result for a finished attempt | 409; audited anomaly |
| Late result after re-queue | 409 stale lease |
| Invalid result against schema | FAILED with RESULT_INVALID |
| Retryable error three times | FAILED with ATTEMPTS_EXHAUSTED; backoff observed |
| Partial record failures | PARTIAL; good records stored; record errors listed |
| Java unavailable during submission | Worker retries; succeeds within lease |
| Worker role attempts to set SUCCEEDED | Rejected by trigger |
| Cancellation while running | Worker stops at next heartbeat; late result rejected |

## 6. AI evaluation (M3A onward)

Golden dataset of synthetic artifacts and 20 to 30 initial questions,
including:

- What is known about a specific CVE?
- Does this CVE apply to the CGM-100 component version?
- What evidence supports this hypothesis, and what contradicts it?
- Which sources are independent, and why?
- What remains unknown?
- Why is this finding prioritized?
- Can the system provide EPSS when no record exists?
- Is actor attribution justified?
- Can a release include restricted source data?

Targets, blocking cases and CI gating are defined in AI_DESIGN section 9.
Evaluation runs whenever a prompt template, model or retrieval change
lands, and blocks the merge on failure.

## 7. Security testing

- Malformed and oversized uploads; unsupported media types.
- XML external entities and entity expansion in XML inputs; JSON nesting
  depth; decompression bombs; path traversal in archives.
- Parser fuzzing for each adapter.
- Parser dependency vulnerability scanning.
- SQL injection; stored and reflected XSS; CSRF on state-changing
  endpoints.
- Broken object-level authorization, including clearance checks.
- Cross-organization access (two-organization fixtures from M0).
- SSRF through URLs in STIX `external_references`.
- XSS when original HTML artifacts are downloaded or previewed.
- Exfiltration through links or images in model output.
- Prompt injection (command and biasing) in source artifacts.
- Secret leakage through logs or model output; secret scanning in CI.
- Forged or replayed job results on the internal endpoint.
- Unauthorized report publication or release.
- CI check that no device-communication library (BLE, NFC, USB, vendor
  protocol) is in the dependency tree.
- MedSecure's own SBOM generated in CI and its dependencies scanned.
