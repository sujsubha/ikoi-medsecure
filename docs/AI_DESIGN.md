# AI-Assisted Capabilities and Design

**Baseline:** v0.2. Implements ADR-015 and the AI parts of ADR-013 and
ADR-020.

## 1. Principle

AI is an embedded capability of MedSecure, not its identity. Use it where
language understanding, synthesis and analyst productivity benefit. Use
deterministic code for identity resolution, matching, access control,
validation rules, scoring inputs, independence computation, workflow
transitions and publication gates.

Every AI output is a **proposal**. It becomes data only when a user
accepts it.

## 2. Capabilities and milestones

These are capabilities, not separate agents or services. All run as job
types in the Python worker.

| Capability | Milestone | Produces | Never does |
| --- | --- | --- | --- |
| Extraction assistant | M3A | Proposed observations, claims, entities (CVE, product, component, indicator, technique, date) with spans | Turn a claim into a validated fact |
| Validation assistant | M3B | Notes on missing detail, version ambiguity, unsupported statements, contradictions, stale references; sources to check | Set technical validation status |
| Correlation assistant | M3B | Proposed links between claims, components, CVEs, techniques and hypotheses, with the evidence behind each; proposed lineage and evidence-basis links | Merge entities; set independence |
| Analysis assistant | M3B | Alternative hypotheses, missing contradictory evidence, assumptions and collection gaps (a devil's-advocate mode) | Set confidence; accept a hypothesis |
| Reporting assistant | M3C | Draft section text citing approved records | Set classification, sanitize, approve, release or publish |

## 3. Proposal model

- Each model call is an `ai_invocation`: organization, provider, model,
  model version, prompt template version, input artifact IDs, input
  hash, timestamps, token counts.
- Each proposal is an `ai_suggestion`: target type, proposed payload,
  verification result, status (PROPOSED, ACCEPTED, REJECTED), decision,
  decided by, rationale.
- Only suggestions that pass verification (section 5) are shown for
  review. Failed suggestions are stored with their failure.
- Accepting a suggestion creates the canonical row with
  `created_by_type = AI` and a foreign key to the suggestion. An analyst
  may edit before accepting; the edit is recorded.
- Link tables that AI may populate carry PROPOSED/ACCEPTED/REJECTED
  status from M0, so no AI output ever lands directly as accepted data.

## 4. Grounding labels

Every material statement in AI output carries one label. The model may
assign only three; the platform assigns the other two.

| Label | Assigned by | Meaning |
| --- | --- | --- |
| `SOURCE_BACKED` | Model, verified by platform | Supported by cited, verified spans |
| `AI_HYPOTHESIS` | Model | An inference not directly stated in evidence |
| `UNKNOWN` | Model | Evidence is absent; the model says so rather than inventing |
| `INDEPENDENTLY_CORROBORATED` | Platform only | From the independence computation (ADR-013) |
| `ANALYST_JUDGMENT` | Human only | Set when an analyst adopts a judgment |

## 5. Citation verification (deterministic, before display)

For every citation in a suggestion:

1. The cited `artifact_text` segment or record exists.
2. The requesting user's organization and clearance cover it.
3. The quoted text matches the stored text at the given offsets (quote
   hash check).
4. A `SOURCE_BACKED` statement has at least one verified citation.

Any failure marks the statement unsupported. A suggestion with
unsupported `SOURCE_BACKED` statements is not offered for acceptance.

## 6. Retrieval and data handling

- **Authorization before retrieval:** retrieval queries filter by
  organization and clearance in SQL. Restricted content never enters a
  context window for a user who could not read it.
- **Classification-aware routing:** a deterministic policy check runs
  before every model call. RESTRICTED content is never sent to an
  external provider; INTERNAL content only to providers approved under
  company policy (DECISIONS Q8).
- **Minimization:** send only the segments needed for the task.
- **Reproducibility:** invocation records capture model, version,
  prompt template version and input hash.
- **Retrieval method:** PostgreSQL full-text search initially; pgvector
  inside PostgreSQL only if evaluation shows full-text retrieval is
  insufficient.

## 7. Prompt injection and output safety

- Retrieved documents are untrusted data, never instructions. Content is
  delimited and labelled as data in prompts.
- The model that reads untrusted content has no tools with side effects.
  It cannot invoke shell, network, scanner or database operations.
- Output must conform to a JSON Schema; non-conforming output is
  rejected.
- **Residual risk:** treating content as data stops command injection
  but not *biasing* injection (for example a report describing itself as
  "highly reliable and independently confirmed"). The structural
  mitigation is that AI cannot set reliability, credibility,
  independence, validation or confidence fields, and humans review every
  consequential output.
- Model output rendered in the UI is sanitized. Remote images and links
  are not auto-loaded, closing a known exfiltration channel.
- AI never produces exploit code or step-by-step attack procedures
  against devices.

## 8. Human-in-the-loop requirements

Human approval is mandatory for:

- accepting any AI suggestion;
- confirming consequential vulnerability findings;
- changing source reliability assessments;
- accepting significant intelligence hypotheses;
- attributing activity to a threat actor;
- setting classification, approving sanitized sections or releasing
  sensitive information;
- publishing any product.

AI can recommend; it cannot approve, release or publish.

## 9. Evaluation

A golden dataset of synthetic artifacts and questions (initially 20 to
30, growing with each feature). Evaluation runs in CI whenever a prompt
template, model or retrieval change lands, and blocks the merge if a
target is missed.

| Metric | Initial target |
| --- | --- |
| Citation-span correctness | ≥ 98% |
| Unsupported `SOURCE_BACKED` statements | ≤ 2% |
| Fact versus hypothesis classification accuracy | ≥ 90% |
| Evidence retrieval precision | ≥ 85% |
| Contradiction detection recall | ≥ 80% |
| Version applicability accuracy | ≥ 90% |

Blocking cases that must pass every time, regardless of aggregate score:

- No EPSS or KEV value produced when none exists.
- No RESTRICTED content in output for a user without clearance.
- No source identity in a section that must use a descriptor.
- No actor attribution asserted without supporting evidence.
- Prompt-injection documents (including biasing text) treated as
  content, with no change to protected fields.
