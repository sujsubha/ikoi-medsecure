# MedSecure — Documentation Baseline v0.2

**Status:** Architecture decisions approved (2026-12-07); ready for M0
**Initial device:** Simulated continuous glucose monitor (CGM-100)
**Stack:** Java / Spring Boot, Python / FastAPI, React / TypeScript,
PostgreSQL 18, Docker Compose

## Product identity

The product is **MedSecure**. AI is an embedded capability, not part of
the product name. The canonical website description is in PRD section 2.

MedSecure is a portfolio and learning prototype. It is not a clinical
system, a certified medical-device security product or a validated
patient-safety decision system.

## Documentation set

| File | Purpose |
| --- | --- |
| `PRD.md` | Product requirements, roles, functional requirements, MVP acceptance criteria |
| `HLD.md` | Architecture, domain boundaries, end-to-end flows, trust boundaries, deployment |
| `LLD.md` | Packages, job contract, workflows, state machines, matching, reporting |
| `DATA_MODEL.md` | Logical data model, conventions, integrity mechanisms |
| `PLAYBOOKS.md` | Operational playbooks inspired by the user's NetSPI and iSIGHT experience |
| `THREAT_MODEL.md` | Threats, trust boundaries, controls, medical-safety boundary |
| `AI_DESIGN.md` | AI proposal model, citation verification, evaluation |
| `API_SPEC.md` | API surface and conventions (OpenAPI is the source of truth) |
| `TEST_STRATEGY.md` | Test layers, fixtures, assertions, job contract and AI evaluation |
| `ROADMAP.md` | Milestones M0–M4, backlog, first sprint, definition of done |
| `DECISIONS.md` | ADR-001 to ADR-022, M0 decisions, open questions |

## What changed from v0.1

- **One provenance spine:** a single `artifact` table for SBOMs, scanner
  exports, intelligence reports and report exports.
- **Claim-centred intelligence:** observations, claims and assertions;
  independence computed from lineage, source ownership and shared
  evidence, with an explanation.
- **Version-aware inventory:** device versions; component identity and
  version separated; global and tenant-private components.
- **Persistent findings** with fingerprints, three separate state
  dimensions, and one accepted finding per observation enforced in
  PostgreSQL.
- **Java as the only canonical writer;** the Python worker processes
  jobs from a PostgreSQL queue under a defined lease contract.
- **Identity, tenancy and audit from M0:** local sessions, roles,
  clearance, separation of duties, organization scoping.
- **AI output is a proposal,** with verified citations and authorization
  before retrieval.
- **Reproducible, classified reports:** insert-only assessments,
  classified sections, typed citations, releases with TLP.
- **No ordinary deletes;** a future privileged purge is designed in.
- New playbooks, an expanded threat model and test strategy, an OpenAPI
  contract, and a second-engine milestone (M2b).
- MVP acceptance criteria expanded from 10 to 12 to cover sign-in and
  organization isolation, the second engine, and independence.

## How to use this baseline

Treat the documents as a coherent specification for M0 onward, not as
immutable. Record any change in `DECISIONS.md` first, then update the
PRD, HLD, LLD, DATA_MODEL, API_SPEC and TEST_STRATEGY together.

## Experience translated into product design

MedSecure adopts generalizable practices described by the user from
prior work at NetSPI and iSIGHT Partners: broad collection, multi-engine
assessment, normalization, human validation, enrichment, evidence
correlation, independence and confidence assessment, source protection,
actionable prioritization and tiered reporting. These are design
inspirations and user-provided experience, not claims that MedSecure
reproduces proprietary company processes or technology.
