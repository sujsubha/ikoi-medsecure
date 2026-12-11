# MedSecure Operational Playbooks

**Baseline:** v0.2

## 1. Purpose

These playbooks turn practical security-assessment and
intelligence-production disciplines into repeatable MedSecure workflows.
They are inspired by the user's descriptions of work at NetSPI and
iSIGHT Partners. They do not represent proprietary manuals, tooling or
confidential processes from those organizations.

## 2. Playbook template

Every playbook uses the same fields so it can be implemented, tested and
audited.

| Field | Meaning |
| --- | --- |
| Trigger | The event that starts it |
| Roles | Who performs (P), reviews (R) and approves (A) |
| Entry criteria | Records and states required to start |
| Steps | Numbered; each marked **[Auto]** deterministic, **[AI]** AI suggestion requiring acceptance, or **[Human]** |
| Decision points | Branches and their criteria |
| State changes | Entities and transitions produced, in DATA_MODEL names |
| Exit criteria | Records created and the definition of done |
| Failure handling | What happens on bad input, missing data or outages |
| Audit and metrics | What is logged and measured |

## 3. Playbook index

| ID | Playbook | Milestone |
| --- | --- | --- |
| A | Device and attack-surface discovery | M1 |
| B | Multi-engine assessment intake | M2, M2b |
| C | Human validation and exploitability review | M2 |
| D | Vulnerability enrichment and prioritization | M2 |
| E | Intelligence collection and preservation | M3A |
| F | Technical validation of intelligence | M3A, M3B |
| G | All-source fusion and hypothesis development | M3B |
| H | Device-specific risk assessment | M2, M3B |
| I | Reporting, disclosure review and release | M2, M3C |
| J | Continuous monitoring and retesting | M4 |
| K | Intelligence requirements management | M3A |
| L | Source onboarding and periodic reliability review | M3A |
| M | Entity resolution and merging | M2b, M3B |
| N | AI suggestion review | M3A |
| O | Correction and retraction of published reports | M3C |
| P | Feed outage and stale data | M2 |
| Q | Data spill (real patient or confidential data uploaded) | M0 |
| R | Risk acceptance and exceptions | M4 |
| — | Scope breach and emergency stop; coordinated vulnerability disclosure | Future, before any active testing or real-device findings |

## Playbook A — Device and attack-surface discovery

| Field | Content |
| --- | --- |
| Trigger | New device or new device version in scope |
| Roles | P: Analyst · R: Reviewer |
| Entry criteria | Authorization and scope recorded in the assessment scope notes; simulated or lab environment confirmed |
| Exit criteria | Device version with components, interfaces, architecture, assets and a coverage-gap note |

1. **[Human]** Record authorization, scope, environment, time window and
   safety constraints.
2. **[Human]** Create the device version, or copy forward from the
   previous version.
3. **[Human]** Identify models, companion apps, APIs, cloud services,
   gateways and dependencies; record assets.
4. **[Human]** Enumerate interfaces: BLE, Wi-Fi, cellular, USB, NFC,
   debug ports, APIs, portals, network services.
5. **[Human]** Collect passive inventory and architecture first. Active
   discovery only in authorized lab environments (none in the MVP).
6. **[Human]** Record exposure observations with method, time and
   confidence (HIGH, MEDIUM, LOW).
7. **[Human]** Resolve duplicate assets and aliases without deleting
   observations (Playbook M).
8. **[Human]** Mark unknown ownership, versions and exposure explicitly.

**Decision points:** an asset that cannot be tied to the device version
is recorded without a version link and flagged. **Failure handling:** if
scope is unclear, stop and record the open question. **Audit and
metrics:** inventory changes audited; percentage of interfaces with an
exposure observation.

## Playbook B — Multi-engine assessment intake

| Field | Content |
| --- | --- |
| Trigger | SBOM or scanner export uploaded; manual observation recorded |
| Roles | P: Analyst · R: Reviewer for proposed links |
| Entry criteria | Assessment for a device version; assessment source registered with engine, tool version and declared scope |
| Exit criteria | Observations stored; findings created or linked; proposed links queued; coverage summary |

1. **[Auto]** Store the artifact with SHA-256 and enqueue the parse job.
2. **[Auto]** Parse and normalize; keep raw source values and record
   errors.
3. **[Auto]** Resolve assets and components to inventory.
4. **[Auto]** Compute fingerprints. Exact matches link as ACCEPTED to an
   existing finding; new fingerprints create findings in NEW.
5. **[Auto]** Near matches create PROPOSED links.
6. **[Human]** Decide proposed links (accept or reject).
7. **[Auto]** Produce a coverage and overlap summary from declared scopes.
8. **[Human]** Compare automated observations with manual evidence.

**Decision points:** similar titles alone never merge findings.
**State changes:** `assessment_observation` created; `finding` NEW;
`finding_observation` ACCEPTED or PROPOSED. **Failure handling:** FAILED
job shows its error; PARTIAL keeps good records and lists failures;
re-run creates a superseding job. **Metrics:** observations per engine,
proposed links pending, overlap between engines.

## Playbook C — Human validation and exploitability review

| Field | Content |
| --- | --- |
| Trigger | Finding in TRIAGE |
| Roles | P: Analyst · R: second Reviewer for critical priority (separation of duties) |
| Entry criteria | Finding with at least one accepted observation |
| Exit criteria | Validation record; finding VALIDATED or CLOSED |

1. **[Human]** Confirm the affected device version, asset and component
   identity.
2. **[Human]** Verify the version against the affected range.
3. **[Human]** Review proof; reproduce only in authorized, safe
   conditions.
4. **[Human]** Determine preconditions, access requirements and relevant
   interfaces.
5. **[Human]** Assess reachability and compensating controls.
6. **[Human]** Record exploitability: theoretical, vulnerable
   configuration, demonstrated, exploited in the wild.
7. **[Human]** Record verdict, method, evidence, limitations and
   rationale.
8. **[Human]** Transition: CONFIRMED or LIKELY → VALIDATED;
   FALSE_POSITIVE, NOT_APPLICABLE or UNABLE_TO_DETERMINE → CLOSED.

**Decision points:** a critical-priority finding needs a second
reviewer's validation before VALIDATED. **Rule:** never infer
exploitability from a scanner report or a package-name match.
**Metrics:** time to validate; false-positive rate per engine.

## Playbook D — Vulnerability enrichment and prioritization

| Field | Content |
| --- | --- |
| Trigger | New confirmed or possible match; enrichment refresh; device context change |
| Roles | P: Analyst · Auto: enrichment jobs |
| Exit criteria | Enrichment observations recorded; risk assessment with rationale and missing data |

1. **[Auto]** Resolve identifiers and authoritative references.
2. **[Auto]** Retrieve CVSS (score, vector, version, source).
3. **[Auto]** Retrieve EPSS (score, date) when available.
4. **[Auto]** Check KEV (membership, catalog date).
5. **[Human]** Review vendor advisories and affected-version statements.
6. **[Human]** Record exploit reporting with source credibility.
7. **[Human]** Assess device presence, exposure, reachability,
   privileges, deployment context and controls.
8. **[Human]** Record safety relevance using the fixed vocabulary, with
   assumptions.
9. **[Auto]** Apply the versioned rule set; **[Human]** confirm priority
   and rationale.

**Reassessment triggers (deterministic, M4 automation):** KEV addition;
EPSS change above a configured threshold; vendor advisory revision; new
device version; change in exposure or controls. **Rule:** CVSS, EPSS,
KEV and device risk answer different questions and stay separate;
missing values stay missing.

## Playbook E — Intelligence collection and preservation

| Field | Content |
| --- | --- |
| Trigger | New artifact for an intelligence question or routine collection |
| Roles | P: Analyst |
| Entry criteria | Source registered with owner, classification, licence and usage terms (Playbook L) |
| Exit criteria | Artifact stored; text segments or structured objects extracted; observations proposed |

1. **[Human]** Confirm the source is lawful, authorized and licensed for
   this use.
2. **[Auto]** Store the artifact with SHA-256, collection time,
   publication time and classification.
3. **[Auto]** Extract text segments (`TEXT_EXTRACT`) or parse STIX
   (`STIX_PARSE`).
4. **[Auto]** Deterministic extraction of CVEs, ATT&CK IDs and hashes.
5. **[AI]** Extraction assistant proposes observations and claims with
   spans (Playbook N).
6. **[Human]** Record lineage status (original, derived, unknown) and
   relationships to other artifacts.

**Rules:** no covert access or unauthorized collection; executable
samples are not accepted (hashes and metadata only). **Failure
handling:** unparseable artifacts stay stored with their error.

## Playbook F — Technical validation of intelligence

| Field | Content |
| --- | --- |
| Trigger | New or changed claim |
| Roles | P: Analyst |
| Exit criteria | Claim assessment with technical validation and credibility |

1. **[Human]** Identify the exact claim and its verified spans.
2. **[Auto]** Validate syntax of identifiers: CVE, CVSS vector, hash,
   domain, IP, ATT&CK ID, package identity.
3. **[Human]** Check authoritative references and vendor statements.
4. **[Human]** Determine whether the claim is current or superseded.
5. **[AI]** Validation assistant lists gaps and sources to check.
6. **[Human]** Record contradictory evidence as DENIES assertions.
7. **[Human]** Record technical validation and credibility (1–6,
   excluding corroboration). Source reliability is assessed separately.
8. **[Human]** Keep unknowns explicitly unresolved.

## Playbook G — All-source fusion and hypothesis development

| Field | Content |
| --- | --- |
| Trigger | An intelligence question needs an assessment |
| Roles | P: Analyst · A: Reviewer for significant hypotheses |
| Entry criteria | Question recorded (Playbook K) |
| Exit criteria | Hypotheses with assessments, linked evidence and identified gaps |

1. **[Human]** Confirm the bounded question.
2. **[Human]** Gather relevant claims, findings and enrichment.
3. **[Human]** Resolve entities cautiously (Playbook M).
4. **[Human]** Record lineage, source owners and evidence bases.
5. **[Auto]** Compute independence and show the explanation.
6. **[Human]** Create competing hypotheses for the question.
7. **[AI]** Analysis assistant proposes alternatives and missing
   contradictory evidence.
8. **[Human]** Link supporting, contradicting and contextual evidence.
9. **[Human]** Record a hypothesis assessment: confidence (LOW, MODERATE,
   HIGH), optional likelihood, assumptions, gaps, collection
   requirements.
10. **[Human]** Correlate with device versions, components and
    interfaces.
11. **[Human]** Reviewer accepts or rejects significant hypotheses.

**Example:** a report describes a weakness in a BLE library. MedSecure
checks whether the library is in the CGM-100 version's inventory,
whether the version is affected, whether BLE is present and exposed,
whether a vendor advisory confirms it, how many independent lines
support it, and whether exploitation is reported. The output states what
is established and what remains hypothetical.

## Playbook H — Device-specific risk assessment

1. **[Human]** Identify device version, component and interface.
2. **[Auto/Human]** Establish applicability (evaluation and validation).
3. **[Human]** Establish exposure and reachability.
4. **[Human]** Identify exploit preconditions and evidence.
5. **[Human]** Review mitigations and compensating controls.
6. **[Human]** Assess operational context.
7. **[Human]** Record safety relevance with assumptions.
8. **[Auto]** Apply the versioned scoring rule set.
9. **[Human]** Record confidence, unknowns and next validation steps.

**Exit criteria:** an insert-only risk assessment with the exact
enrichment observations used.

## Playbook I — Reporting, disclosure review and release

| Field | Content |
| --- | --- |
| Trigger | A finding set or hypothesis is ready to report |
| Roles | P: Analyst (author) · R/A: Reviewer, not the author |
| Exit criteria | Published version; (M3C) releases with ceilings and TLP |

1. **[Human]** Create a report version and its sections.
2. **[AI]** Reporting assistant drafts sections citing approved records
   (M3C).
3. **[Human]** Cite records for each section; set section
   classification.
4. **[Auto]** Check each section's classification against its citation
   floor; verify citations (M3C).
5. **[Human]** Check claim strength: no key judgment stronger than its
   weakest essential evidence; summaries do not overstate.
6. **[Human]** Replace source identities with source descriptors where
   needed; request sanitization for sections below their floor.
7. **[Human]** Reviewer performs technical and disclosure review,
   approves sanitized sections, and approves the version.
8. **[Auto]** Publish; content freezes.
9. **[Human]** Create releases with a ceiling, TLP 2.0 marking and
   audience; the renderer includes only eligible sections.

**Product types:** tactical (machine-readable, post-MVP); operational
(findings and investigations); strategic (post-MVP). **Rule:** AI never
decides that sensitive source information is safe to disclose.

## Playbook J — Continuous monitoring and retesting (M4)

1. **[Auto]** Refresh feeds on schedule (KEV and EPSS daily for linked
   vulnerabilities).
2. **[Auto]** Re-evaluate matches when ranges or advisories change.
3. **[Auto]** Detect new device versions and inventory changes.
4. **[Auto]** Apply reassessment triggers (Playbook D) and reopen
   affected findings to TRIAGE.
5. **[Human]** Retest remediation within authorized scope; record result
   (PASS, FAIL, PARTIAL).
6. **[Auto]** Produce "what changed since the last report".
7. **[Human]** Decide whether published reports need a new version.

## Playbook K — Intelligence requirements management

1. **[Human]** Record a bounded question with owner, priority and due
   date.
2. **[Human]** Identify collection requirements and candidate sources.
3. **[Human]** Track hypotheses and products against the question.
4. **[Human]** Close the question with a summary, or revise it.

## Playbook L — Source onboarding and periodic reliability review

1. **[Human]** Register source owner and source; record licence, usage,
   retention terms, classification and collection authorization.
2. **[Human]** Record an initial reliability assessment (A–F, or F
   "cannot be judged") with rubric version and rationale.
3. **[Human]** Create a publishable source descriptor if the source may
   be referenced externally.
4. **[Human]** Review reliability on a schedule (initially every 6
   months) or after a notable error; each review is a new assessment.

## Playbook M — Entity resolution and merging

1. **[Auto]** Propose duplicates (assets, components, claims, actors) by
   identifier.
2. **[AI]** Propose duplicates by similarity (M3B), as suggestions only.
3. **[Human]** Decide. Merges are recorded as links or aliases, never as
   deletions, and are reversible.
4. **[Auto]** Audit every merge decision.

## Playbook N — AI suggestion review (M3A)

1. **[Auto]** Only suggestions that passed verification appear in the
   review queue.
2. **[Human]** Read the suggestion with its citations highlighted in the
   source text.
3. **[Human]** Accept, edit and accept, or reject with a reason.
4. **[Auto]** Acceptance creates the canonical row with
   `created_by_type = AI` and a link to the suggestion; edits are
   recorded.

**Metrics:** acceptance rate, edit rate and rejection reasons per
capability, fed back into evaluation.

## Playbook O — Correction and retraction of published reports (M3C)

1. **[Human]** Identify the error and its effect on judgments.
2. **[Human]** Decide: correct (new version) or retract.
3. **[Human/A]** Reviewer approves; the old version becomes SUPERSEDED or
   RETRACTED with a visible reason.
4. **[Human]** Notify recipients of affected releases.

## Playbook P — Feed outage and stale data

1. **[Auto]** A failed retrieval leaves previous enrichment untouched.
2. **[Auto]** Values older than the freshness target are labelled stale
   with their retrieval date.
3. **[Human]** Risk assessments made on stale data state it.
4. **[Auto]** Retrieval resumes with backoff; no value is synthesized.

## Playbook Q — Data spill

Trigger: real patient data, real device data or third-party confidential
material is found in MedSecure, which accepts synthetic data only.

1. **[Human]** Restrict the artifact (classification RESTRICTED) and stop
   further processing.
2. **[Human]** Notify the project owner and follow company policy.
3. **[Human]** Record the incident outside the affected records.
4. **[Human]** Until the purge process exists, remove the deployment's
   data volume if required by policy; afterwards use the purge process
   (ADR-022).
5. **[Human]** Review how the data entered and add a control.

## Playbook R — Risk acceptance and exceptions (M4)

1. **[Human]** Analyst proposes RISK_ACCEPTED with rationale and expiry.
2. **[Human/A]** Reviewer, not the proposer, approves.
3. **[Auto]** On expiry the finding returns to TRIAGE.
