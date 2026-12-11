# Product Requirements Document (PRD)

**Baseline:** v0.2

## 1. Document purpose

This PRD establishes the product vision, problem statement, scope,
users, requirements, workflows and rationale for MedSecure. It is the
product baseline against which architecture, implementation, testing and
prioritization are evaluated. Architecture decisions are recorded in
DECISIONS.md.

## 2. Product summary

**Name:** MedSecure
**Category:** Connected medical-device cybersecurity assessment and
threat-intelligence platform
**Initial use case:** Assess a simulated continuous glucose monitor
(CGM-100), its software and firmware components, interfaces and
supporting ecosystem. Correlate device-specific exposure with
vulnerability and threat intelligence. Produce evidence-backed findings
and reports.

**Website description (canonical; README references this text):**

> MedSecure is an intelligent cybersecurity and threat-intelligence
> platform for connected medical devices. It combines device and
> component visibility, multi-source security assessment, evidence-based
> vulnerability validation, threat intelligence correlation and
> risk-focused reporting to help product security and healthcare
> security teams understand and manage device cybersecurity risk.

AI is a platform capability and is described in the product
description, not appended to the product name.

MedSecure is a portfolio and learning prototype. It is not a clinical
system, a certified medical-device security product or a validated
patient-safety decision system. It aligns with the expectations of
medical-device cybersecurity practice (for example SBOM expectations for
cyber devices under FD&C Act section 524B, AAMI TIR57 and IEC 81001-5-1)
without claiming certification against them.

## 3. Problem statement

Connected medical devices depend on software, firmware, hardware,
wireless interfaces, mobile applications, cloud services, APIs, identity
systems and healthcare networks. Security teams often see these elements
through separate tools and fragmented reports. A scanner alert or CVE
match alone does not establish whether a particular device version is
affected, whether the vulnerable component is present and reachable,
whether exploitation is practical, or what the operational and potential
safety implications may be.

Threat intelligence has a related problem: raw reports, indicators,
vulnerability records, incident write-ups, research and vendor
advisories arrive in different formats and with varying reliability.
Without provenance, validation, correlation and analytical discipline,
teams mistake repeated claims for independent corroboration and turn
uncertain information into overconfident conclusions.

MedSecure connects device context, assessment evidence and external
intelligence in a traceable workflow.

## 4. Product principles

1. **Evidence before conclusions.** Findings and judgments link to their
   underlying evidence.
2. **Context over raw alert volume.** A scanner result or CVE match is a
   lead to validate, not a confirmed device vulnerability.
3. **Multiple sources and methods.** Adapters and engines rather than
   dependence on one scanner or feed.
4. **Human expertise remains essential.** Tools identify candidates;
   reviewers validate, challenge and prioritize.
5. **Preserve provenance and history.** Original artifacts, collection
   metadata, processing history and insert-only assessments.
6. **Separate fact, inference and hypothesis.** Communicate what is
   observed, independently corroborated, assessed, inferred or unknown.
7. **Risk is contextual.** Technical severity and exploit signals combine
   with device architecture, reachability, deployment context, controls
   and potential safety relevance.
8. **Responsible disclosure.** Protect source identities and restricted
   material; classify report content by section; require human approval
   before publication and release.
9. **AI assists; controls remain deterministic.** Matching,
   authorization, scoring inputs, independence, workflow state and
   publication gates never depend on an LLM.
10. **Medical safety boundary.** MedSecure does not control devices,
    alter therapy or make clinical decisions.

## 5. Product objectives

### Primary objectives

- Build a version-aware inventory of simulated medical devices,
  components, interfaces and architecture.
- Import and preserve SBOMs and other security artifacts with full
  provenance.
- Identify candidate vulnerabilities using component identity and
  version evidence.
- Enrich vulnerabilities with CVSS, EPSS and CISA KEV as separately
  sourced, time-stamped signals.
- Consolidate findings from multiple engines without losing source
  observations.
- Correlate device findings with multi-source threat intelligence and
  compute independent corroboration transparently.
- Support analyst validation, hypotheses and contradictions.
- Generate classified, reproducible reports from the same evidence base.
- Demonstrate an end-to-end workflow suitable for a technical portfolio.

### Non-goals for the first release

- Clinical use or patient-care recommendations.
- Connection to production CGMs or any real medical device.
- Collection or storage of real patient health information.
- Autonomous penetration testing of third-party systems.
- Covert access, unauthorized collection or evasion-oriented operations.
- Automated remediation, firmware modification, dosing changes or
  device control.
- Claims of regulatory certification or validated patient-safety risk
  quantification.
- Handling of live malware samples (hashes and metadata only).

## 6. Users and roles

### Target users

- Medical-device product security engineer
- Healthcare security analyst or SOC analyst
- Vulnerability management analyst
- Threat intelligence analyst
- Security researcher or penetration tester
- Product security leader or CISO (consumer of strategic output)

### System roles

| Role | Can |
| --- | --- |
| ANALYST | Model devices, upload artifacts, triage and validate findings, create claims and hypotheses, draft reports |
| REVIEWER | Everything an analyst can, plus approve reports, approve sanitized sections, accept significant hypotheses, second-review critical findings |
| ADMIN | Manage users, roles and clearance; cancel jobs; view audit |

Each user has a clearance (PUBLIC, INTERNAL, RESTRICTED). Separation of
duties is on by default: an author cannot approve their own report. The
demo seeds one analyst and one reviewer.

The product is organization-scoped from the start; the MVP runs with one
organization.

## 7. Core product capabilities

### 7.1 Device and attack-surface inventory

- Device records with manufacturer, model, category and lifecycle.
- Device versions (firmware and software builds). Components,
  interfaces and architecture are recorded per version and copied
  forward to new versions.
- Components: software, firmware and hardware, with global identities
  for publicly identifiable components and tenant-private identities for
  proprietary ones.
- Interfaces: BLE, Wi-Fi, cellular, USB, NFC, debug interfaces, APIs,
  mobile app, cloud endpoints and network services as applicable.
- Assets for non-device targets: endpoints, cloud services, app builds,
  hosts, gateways.
- Exposure and reachability observations, with method and time.

The CGM-100 is simulated, with two firmware versions in the fixture.

### 7.2 Assessment and multi-engine evidence intake

MedSecure supports a normalized observation model and adapters for
multiple authorized engines: SBOM matching, scanner exports, manual
penetration-test observations and device interface reviews. The SBOM
matcher is itself an engine. The first release ingests sample files;
direct commercial scanner integration is later.

### 7.3 Normalization, deduplication and correlation

Source-specific fields are normalized while the original is retained.
Observations are linked to persistent findings by deterministic
fingerprints; near matches are proposed for analyst decision. Each
observation belongs to at most one accepted finding. Deduplication never
erases an observation.

### 7.4 Human validation

A finding has three separate dimensions:

- **Workflow state:** NEW, TRIAGE, IN_VALIDATION, VALIDATED, CLOSED.
- **Validation verdict** (history of records): CONFIRMED, LIKELY,
  FALSE_POSITIVE, NOT_APPLICABLE, UNABLE_TO_DETERMINE, with
  exploitability (theoretical weakness, vulnerable configuration,
  demonstrated exploitability, exploited in the wild).
- **Remediation status** (M4): PLANNED, IN_PROGRESS,
  FIXED_PENDING_RETEST, VERIFIED, RISK_ACCEPTED, WONT_FIX.

Each validation records reviewer, time, method, evidence, rationale,
affected scope and limitations. Scanner confidence or severity is never
a substitute. Engines create findings in NEW only.

### 7.5 Vulnerability enrichment and prioritization

Enrich with CVE and other identifiers, CVSS (score, vector, version,
source), EPSS (score and date), KEV (membership and catalog date),
vendor advisories and affected-version statements, and exploit
reporting with source credibility. Combine with component identity,
version match quality, device presence, interface exposure,
reachability and compensating controls.

CVSS, EPSS, KEV, source credibility and device-specific risk are never
collapsed into one unexplained number. Any composite priority shows its
factors, rule-set version and missing data.

### 7.6 Threat intelligence lifecycle

1. **Requirements:** record bounded intelligence questions.
2. **Collection:** lawful, authorized, public, licensed or internally
   approved sources only.
3. **Preservation:** original artifact, metadata and SHA-256.
4. **Normalization:** structured and unstructured formats into common
   records and stored text segments.
5. **Technical validation:** identifiers, indicators, versions,
   timestamps and technical claims.
6. **Enrichment:** authoritative vulnerability, technique and context
   sources.
7. **Fusion:** claims across sources; lineage, ownership, shared evidence
   basis, contradictions and gaps.
8. **Analysis:** hypotheses with confidence, assumptions and gaps.
9. **Production:** classified report sections citing frozen records.
10. **Disclosure review:** section classification floors and sanitized
    sections approved by a reviewer.
11. **Publication and release:** immutable versions; releases filtered by
    classification ceiling with a TLP marking.
12. **Monitoring and feedback:** reopen conclusions as evidence changes;
    correct or retract published products.

This lifecycle is inspired by the user's description of iSIGHT-style
all-source practice. It preserves analytical discipline and source
protection without covert collection or any claim to reproduce
proprietary methods.

### 7.7 Intelligence source evaluation and independence

Separate dimensions:

- **Source reliability:** the source as a reporting channel (A–F).
- **Information credibility:** a specific claim (1–6), assessed without
  counting corroboration.
- **Technical validation:** whether the technical detail is correct.
- **Independent corroboration:** computed, not asserted.
- **Analyst confidence:** confidence in the resulting judgment.
- **Device applicability:** whether the claim applies to the device
  version.

Independence requires a different original artifact, a different source
owner and no shared known evidence basis. Derived reporting folds into
its original; multiple reports from one owner, or analysing the same
sample, count once. Unknown lineage is shown as "independence not
established". Every count comes with an explanation an analyst can read,
and analysts can override groupings with a recorded rationale.

### 7.8 Intelligence hypotheses and attribution

A hypothesis belongs to an intelligence question and has a statement,
scope, linked supporting, contradicting and contextual evidence (claims,
findings, enrichment), versioned assessments (confidence, assumptions,
gaps, collection requirements), status and owner.

Attribution must be evidence-driven and qualified. An IP address,
language, malware family, time zone or single technique does not
establish identity. The initial product prioritizes behaviour and device
risk over actor attribution.

### 7.9 Reporting

Three products from the same evidence base:

- **Tactical** (M3C+): machine-readable indicators, CVEs, techniques,
  confidence, validity and references.
- **Operational** (M2 for findings, M3C for intelligence): findings,
  affected components and versions, attack scenarios at the level of
  preconditions and impact, evidence, validation status, detection
  considerations, mitigations and uncertainty.
- **Strategic** (post-MVP): trends, exposure themes, supported
  judgments, business context, potential safety relevance and
  recommendations.

Reports consist of classified sections. A section's classification is
at least that of what it cites unless a reviewer approves a sanitized
version. Releases include only sections at or below their ceiling and
carry a TLP 2.0 marking. Reports never make stronger claims than the
evidence supports and never contain exploit code.

## 8. Key user workflows

### Workflow A — register and understand a device
1. Create a device and a device version.
2. Add architecture elements, interfaces and assets.
3. Add components and versions.
4. Review inventory and exposure, and compare versions.

### Workflow B — import an SBOM and identify candidate vulnerabilities
1. Upload a CycloneDX SBOM for a device version.
2. Original preserved; SHA-256 computed; processing runs as a job.
3. Components parsed and resolved to global or private identities.
4. Candidate matches with match rationale and uncertainty.
5. Enrichment for matched vulnerabilities.
6. Findings created in NEW; analyst reviews applicability.

### Workflow C — ingest and investigate threat intelligence
1. Record an intelligence question.
2. Register a source and its owner; ingest an artifact.
3. Extract observations, claims, indicators, CVEs and techniques.
4. Validate and enrich.
5. Record lineage, owners and evidence bases; review the independence
   explanation.
6. Create a hypothesis and link evidence.
7. Draft an operational assessment for review.

### Workflow D — validate and report a security finding
1. Observations from SBOM, scanner and manual engines.
2. Fingerprinting consolidates them; near matches are proposed.
3. Validate the issue and its scope.
4. Enrich and assess risk with an explainable rationale.
5. Draft, review, approve and publish a report.
6. (M4) Track remediation and retest.

## 9. Functional requirements

Priority meaning: **P0** is required for the MVP acceptance criteria;
**P1** is required within the MVP milestones; **P2** is post-MVP.

| ID | Requirement | Priority | Milestone |
| --- | --- | --- | --- |
| FR-001 | Local authentication with roles, clearance and separation of duties | P0 | M0 |
| FR-002 | Organization scoping on all tenant data | P0 | M0 |
| FR-003 | Audit of state changes and RESTRICTED reads | P0 | M0 |
| FR-004 | Artifact upload, storage and SHA-256 with idempotency | P0 | M0 |
| FR-005 | Background processing through the job queue, with status visible to users | P0 | M0 |
| FR-006 | Create, view, update and list devices and device versions | P0 | M1 |
| FR-007 | Model components, interfaces, architecture and assets per device version | P0 | M1 |
| FR-008 | Import a CycloneDX SBOM and retain source component evidence | P0 | M2 |
| FR-009 | Resolve global and tenant-private component identities | P0 | M2 |
| FR-010 | Match components to vulnerabilities with explicit status and rationale | P0 | M2 |
| FR-011 | Enrich with CVSS, EPSS and KEV as separately sourced, time-stamped signals | P0 | M2 |
| FR-012 | Persistent findings with fingerprinting and one accepted finding per observation | P0 | M2 |
| FR-013 | Record validation verdicts and workflow transitions | P0 | M2 |
| FR-014 | Transparent, versioned risk assessment | P0 | M2 |
| FR-015 | Classified report sections, review, approval and immutable publication | P0 | M2 |
| FR-016 | Ingest and normalize a second engine's findings with deduplication | P1 | M2b |
| FR-017 | Register intelligence sources, owners and reliability assessments | P0 | M3A |
| FR-018 | Ingest intelligence artifacts; parse STIX 2.1; extract text segments | P0 | M3A |
| FR-019 | Extract observations and claims linked to verifiable source spans | P0 | M3A |
| FR-020 | Record artifact lineage and evidence bases | P1 | M3A |
| FR-021 | Compute and explain independent corroboration | P0 | M3B |
| FR-022 | Record claim assessments independently of source reliability | P0 | M3B |
| FR-023 | Manage questions, hypotheses, assessments and evidence links | P0 | M3B |
| FR-024 | Correlate claims with device versions, components and interfaces | P0 | M3B |
| FR-025 | AI-assisted extraction and drafting as reviewable suggestions with verified citations | P1 | M3A–M3C |
| FR-026 | Disclosure review, sanitized sections, source descriptors and releases with TLP | P1 | M3C |
| FR-027 | Correction and retraction of published versions | P1 | M3C |
| FR-028 | Tactical machine-readable output | P2 | Post-MVP |
| FR-029 | Strategic reports | P2 | Post-MVP |
| FR-030 | Remediation, retest and risk acceptance with expiry | P2 | M4 |
| FR-031 | Coverage reporting per engine and scheduled feed refresh | P2 | M4 |

## 10. Non-functional requirements

| Area | Requirement |
| --- | --- |
| Security | Authentication, authorization on every request, least-privilege database roles, audit, secrets outside source control, input validation |
| Integrity | SHA-256 per artifact; insert-only assessments; immutable published reports enforced by the database; every stored link a real foreign key |
| Traceability | Every finding, judgment and report section links to evidence and processing history |
| Explainability | Match rationale, enrichment sources, scoring factors, independence explanation and uncertainty are visible |
| Reliability | Idempotent ingestion and job results; recovery from worker failure without duplicate data |
| Freshness | KEV refreshed daily and EPSS daily for linked vulnerabilities (M4 schedule; on-demand before then); stale data labelled with retrieval date |
| Limits | Upload limit 50 MB per artifact initially; job result limit 10 MB; both configurable |
| Retention | No ordinary deletion; audit retained for the life of the deployment; future purge per ADR-022 |
| Performance | Small demonstration dataset; targets set after baseline profiling |
| Privacy | No real patient data; synthetic data only |
| Maintainability | Modular services, OpenAPI and JSON Schema contracts, migration-managed schema, automated tests |
| Portability | Docker Compose with four services |

## 11. MVP acceptance criteria

The MVP is complete when an analyst can:

1. Sign in and see only their organization's data.
2. Register the simulated CGM-100 with two firmware versions and view
   architecture, interfaces and component inventory for each.
3. Upload a sample CycloneDX SBOM and follow its processing job.
4. View parsed components, their resolved identities and the original
   artifact metadata and hash.
5. See candidate vulnerability matches with version-match rationale.
6. See CVSS, EPSS and KEV values where they exist, with no fabricated
   values, and missing values shown explicitly as missing with the date
   checked.
7. Triage and validate findings, with history preserved.
8. See one finding supported by observations from two engines.
9. Ingest a sample threat report and see extracted claims linked to
   verifiable source spans.
10. See an independence explanation for a claim reported by several
    derivative articles and one independent source.
11. Correlate one supported claim to the CGM-100 device version.
12. Draft, review (by a different user), approve and publish an
    operational report with classified sections, citations, confidence
    and gaps.

## 12. Risks and assumptions

- Public vulnerability feeds and scanner formats change; adapters are
  versioned and tested.
- Package-to-CPE matching is ambiguous; PURL-native ranges are preferred
  and match confidence is preserved.
- Scanner outputs are noisy; raw observations and provenance are kept.
- AI extraction may misread claims; spans are verified and suggestions
  require acceptance.
- Medical-device safety impact cannot be inferred from CVSS alone.
- Direct scanner integrations require licensing, authorization and
  secure credential handling.
- The first release uses simulated device data and sample artifacts only.
