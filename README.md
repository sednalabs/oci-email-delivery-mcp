# OCI Email Delivery MCP

Stdio MCP server for OCI Email Delivery monitoring. The OCI/provider surface is
read-only; the only local write surface is a configured private artifact tool
for redacted monitoring snapshots. The first operator goal is to let agents
query OCI programmatically before production or cohort sends go live.

The server exposes sixteen curated intent tools:

| Tool | Purpose |
| --- | --- |
| `oci_email_status` | Check CLI/profile readiness, approved senders, email domains, and suppression-query visibility. |
| `oci_email_metrics` | Query fixed `oci_emaildelivery` Monitoring metrics for an explicit UTC window. |
| `oci_email_ledger_window` | Summarize configured local send-ledger rows for a UTC window without raw recipients. |
| `oci_email_events` | Search Email Delivery logs with whitelisted filters and redacted event summaries. |
| `oci_email_message_engagement` | Summarize exact-Message-ID open, click, and list-unsubscribe evidence without returning raw events or authorizing a send. |
| `oci_email_logging_status` | Check whether Email Delivery service logs are configured and visible without enabling or changing logs. |
| `oci_email_return_paths` | Inventory custom return paths, reporting whether an active branded path is present or OCI default bounce handling applies, without returning raw DNS targets. |
| `oci_email_logging_enablement_plan` | Build a read-only operator plan for enabling Email Delivery service-log visibility and post-enable proof. |
| `oci_email_trace_message` | Trace one message id or correlation header through Email Delivery logs, optionally scoped by source domain. |
| `oci_email_bulk_trace_messages` | Reconcile up to 100 exact message ids with one bounded Logging Search request, returning hashes and compact per-id states only. |
| `oci_email_suppressions` | Summarize OCI suppressions with reason/domain totals and no raw recipient addresses. |
| `oci_email_suppression_delta` | Compare full active suppressions with a bounded window and classify clean, incomplete, or blocked evidence. |
| `oci_email_watch_window` | Build one read-only monitoring receipt from status, logging configuration, metrics, logs, optional trace, and suppressions. |
| `oci_email_send_readiness` | Build one read-only send-window receipt that combines watch-window evidence with local send-ledger proof and expected row-count gates. |
| `oci_email_traceability_audit` | Produce a v2 no-send traceability audit that distinguishes complete, partial, unavailable, and not-requested evidence from observed provider evidence. |
| `oci_email_monitoring_snapshot_artifact` | Write one redacted private monitoring, send-readiness, or traceability receipt artifact under the configured local snapshot root. |

No tools send email, mutate OCI resources, enable logs, change DNS, import
contacts, or alter suppressions.

## Configuration

The server uses the standard OCI CLI credential chain through the local `oci`
binary. Configure a profile with normal OCI tooling, then set:

```bash
export OCI_MCP_PROFILE=DEFAULT
export OCI_MCP_COMPARTMENT_ID=ocid1.tenancy.oc1..example
```

`OCI_MCP_COMPARTMENT_ID` is optional when the selected profile in
`~/.oci/config` has a `tenancy` value. Additional optional settings:

```bash
export OCI_MCP_CLI_BIN=oci
export OCI_MCP_REGION=ap-melbourne-1
export OCI_MCP_WARN_HARD_BOUNCE_PERCENT=0.5
export OCI_MCP_PAUSE_HARD_BOUNCE_PERCENT=0.55
export OCI_MCP_THROTTLE_HARD_BOUNCE_PERCENT=0.75
export OCI_MCP_HARD_STOP_HARD_BOUNCE_PERCENT=1.0
export OCI_MCP_LEDGER_PATH=/path/to/private/send-ledger.jsonl
export OCI_MCP_SNAPSHOT_ROOT=/path/to/private/monitoring-snapshots
```

The hard-bounce threshold defaults above are operational guardrails only. Set
them explicitly for the sender policy you are proving.

Restart MCP clients after changing environment variables or replacing the
binary.

## Local monitoring boundary

The [stdio server](src/main.rs) uses the configured OCI CLI context for
[live reads](src/live.rs). Scope the profile to the resources under
investigation. Treat [snapshot output](src/snapshot.rs) as a separate
local file permission even when the provider operations are read-only.

With fixture data, check an allowed aggregate, a mismatched resource
scope and the redaction of exported output. Keep artifacts out of
protocol logs. If a change broadens access, stop the process and restore
the previous profile and output directory permissions before restarting.

## Local Checks

```bash
cargo fmt --all --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-targets --all-features
```

For a live no-send smoke, run the binary through an MCP client or use the stdio
contract tests with an OCI profile configured. The live smoke must not use
`email-data-plane submit-email` or any OCI mutation command.

## Safety Notes

- Raw OCI JSON is not returned by tools.
- `oci_email_return_paths` classifies routing only when a specific
  `parent_resource_id` is supplied and the complete inventory is not capped.
  Unscoped, capped, mismatched-parent, null, missing, and non-array provider
  responses, or rows missing required identity/name/parent/lifecycle fields,
  remain indeterminate or unavailable; they never prove default OCI bounce
  handling. CNAME values are represented by presence plus an opaque hash, not
  by the DNS target itself.
- Recipient addresses are reduced to domain plus a short stable hash.
- Suppression reports include aggregate `totals` by reason and recipient
  domain, `total_matched`, count confidence, timestamp bounds, plus a
  canonical hard-bounce count, so stop-gate reviews do not need raw rows.
  High-cardinality recipient-domain totals are capped and report an omitted
  bucket count.
- OCIDs are reduced to kind plus a short stable hash.
- `EmailsRelayed` means recipient-domain acceptance only. It is not inbox
  placement proof.
- Missing metrics or log rows are reported as missing evidence, not as proof
  that bounce, complaint, open, or click counts are safe.
- Metric intervals accept OCI shorthand values `1m`, `5m`, `15m`, `30m`,
  `1h`, and `1d`; common ISO-8601 forms `PT1M`, `PT5M`, `PT15M`, `PT30M`,
  `PT1H`, and `P1D` are accepted case-insensitively and normalized to those
  canonical values before queries are built.
- `oci_email_logging_status` inventories visible service-log configuration
  without enabling logs. It returns counts, lifecycle state, and redacted
  identifiers only; when `resource_domain` or `resource_id` is supplied it
  reports both matching and active matching resource-log counts. A
  `resource_domain` request is resolved through the read-only OCI Email Domain
  list before log matching, so operators do not need to handle raw OCIDs for
  the common domain-scoped proof. If both `resource_domain` and `resource_id`
  are supplied, they must resolve to the same Email Domain. It blocks when
  active Email Delivery service logs are not visible, when the requested domain
  is not visible, when the supplied scope conflicts, or when the requested
  resource has no active matching log.
- `oci_email_logging_enablement_plan` turns that read-only status into an
  operator checklist for the required Email Domain service-log categories,
  permissions, approval boundary, and post-enable proof gates. It never
  authorizes or applies the OCI change. Target-scope problems such as an
  unresolved `resource_domain` or a domain/id mismatch block the plan without
  marking an OCI logging mutation as required.
- `oci_email_events` keeps the provider query scoped to Email Delivery event
  types plus exact action/message/header/recipient-domain filters, then applies
  `source_domain` after redacted event summaries are parsed. The authoritative
  lane value is the Email Domain in the record-level `source`; message sender
  and envelope addresses are never substitutes. A successful JSON empty result
  with `source_domain` is still missing event evidence, not proof of no sends.
  Blank or JSON-null Logging Search output is unavailable
  evidence and blocks the component rather than being reshaped as an empty
  result. Every returned row must contain a recognized OutboundAccepted or
  OutboundRelayed record with an object payload, non-empty action, and valid
  UTC timestamp inside the requested half-open window. String timestamp aliases
  must parse as strict UTC; OCI's numeric outer `datetime` is accepted only as
  non-negative integer epoch milliseconds. Every alias must represent the same
  instant; malformed, null, conflicting, unrecognized, or out-of-window rows
  make the event read unavailable instead of contributing synthetic evidence.
  Forward-compatible unknown actions are summarized as
  `unknown` rather than copied from the provider payload, and make the event
  evidence partial so they cannot authorize exact traceability.
  `provider_returned` and `source_domain_matched` distinguish no provider
  events from post-summary source-domain mismatch without returning raw events.
  When no `source_domain` is requested, `source_domain_matched` equals the
  returned event count. SMTP diagnostic blobs are summarized and capped so
  receipts keep bounce context without returning verbose provider diagnostics.
  The `counts` object summarizes returned events by action and reports
  distinct versus duplicate redacted recipient, message, recipient/message, and
  action/recipient/message keys. Use those counts to avoid treating repeated
  log records for the same recipient/message as distinct recipient outcomes.
- `oci_email_bulk_trace_messages` accepts one to 100 unique exact Message-ID
  values and performs one OCI Logging Search OR-query for the bounded UTC
  window. It returns the inputs in request order as case-preserving opaque
  hashes with `matched`, `no_match`, `capped`, or `logging_unavailable` state,
  nullable event counts, and compact action totals. The provider row limit
  defaults to and is capped at 1,000. When that limit is reached, observed
  identities remain `matched`, but every unobserved identity is `capped`
  rather than falsely reported absent. `no_match` means a successful,
  uncapped query with `source_domain` observed no matching events for that
  identity; it does not require another requested identity to match.
  A valid zero-row response is not a logging outage. Check resource-scoped
  `oci_email_logging_status` separately for active logging configuration.
  Neither `no_match` nor report status `complete` proves provider non-acceptance,
  complete log coverage, or safety to resend: configuration, ingestion delay,
  retention, and the requested window can hide events. `complete` describes
  processing of the bounded query only. An unscoped read cannot classify an
  unobserved identity as `no_match`. Missing or conflicting
  authoritative source evidence is preserved per Message-ID as
  `logging_unavailable`, even when another requested identity has clean source
  evidence. Null, missing output, malformed, permission-denied, or otherwise unusable Logging Search evidence returns
  `logging_unavailable` for every input without exposing raw provider errors.
  The tool never returns recipients, raw Message-IDs, headers, events, OCIDs,
  or provider payloads, and `send_authorized` is always false. The bounded
  request and response deliberately remain stateless: batches larger than 100
  use deterministic client-side chunks, so a toolkit scratchpad would add
  expiry/replay/privacy state without reducing provider calls or response size.
- `oci_email_message_engagement` narrows the same read-only Logging Search path
  to one exact non-blank Message-ID and bounded UTC window, then reports
  per-signal `open`, `click`, and `list_unsubscribe` states with nullable counts.
  A validated `source_domain` is required for any proven or not-observed lane
  result; an unscoped request returns `unavailable` without querying the
  provider. Conventional Message-ID values may use one enclosing `<...>` pair
  around the conservative identifier grammar. Lane scope is bound to the
  Email Domain in the OCI log record's authoritative `source` field, never
  inferred from the message `sender` or envelope address. OCI's numeric outer
  `datetime` epoch milliseconds are reconciled with the nested canonical UTC
  `time`; malformed or conflicting aliases fail closed.
  A complete uncapped exact read reports `proven_active` for a signal with one
  or more events and `not_observed` only with a complete zero count. Null or
  unavailable provider output, capped results, unknown actions, source-domain
  mismatch, malformed identity/timestamp data, and other incomplete reads report
  `unavailable` with no inferred zero. Overall `proven_active` additionally
  requires all three signals to be proven active, so a subset remains
  `not_observed`. Duplicate event summaries retain their provider count and are
  called out without turning presence into absence. Before accepting either
  state, the tool independently rebinds the backend report to the requested
  Message-ID hash, UTC window, source scope, limit, uncapped evidence, complete
  redacted event set, and recomputed counts; a contradictory report is
  `unavailable`.
  Transport ingress remains explicitly `unavailable`: this version does not
  parse or attest an OCI SMTP/SubmitEmail ingress field. This tool never sends
  mail or authorizes a send.
- `oci_email_suppressions` fetches all pages for totals and timestamp bounds
  with a provider-friendly page size while returning only a bounded redacted
  sample in `suppressions`. Use `total_matched` and `count_state` for counts;
  use `returned` for sample rows. Use
  `totals.by_recipient_domain_omitted` to detect omitted domain buckets. If OCI
  rate-limits the read, treat the receipt as blocked evidence and retry later
  instead of treating the suppression state as clean.
- `oci_email_suppression_delta` compares a full active suppression read with a
  bounded UTC window. It reports a clean decision only when both reads have
  complete count state and the window has no new active suppressions. New
  hard-bounce or complaint suppressions block; other new suppression reasons or
  no-sample/lower-bound reads degrade the receipt for operator review.
- Local send-ledger reads are disabled unless `OCI_MCP_LEDGER_PATH` is set.
  The ledger tool summarizes JSONL rows with hashes and domains only. It can
  narrow a large window by message id or approved non-PII correlation value
  before applying the returned-row cap, so exact traceability audits do not
  have to expose or scan a whole campaign in the transcript. Raw message and
  correlation values use the case-preserving opaque trace-key hash contract.
  Prehashed trace fields must contain a valid 20-hex digest from that same
  contract. When raw and prehashed forms coexist they must agree; malformed or
  contradictory pairs fail closed as missing trace evidence. If either a
  message or correlation claim is invalid, all trace proof from that ledger row
  is invalidated; the other key cannot override contradictory row evidence.
  A contradictory row that claims the requested message or correlation filter
  is retained in `invalid_rows` and blocks completeness; it cannot disappear
  before expected-row or exact-proof evaluation.
  Every present ledger timestamp alias must be a UTC string and all aliases
  must represent the same instant. Null, malformed, or conflicting timestamp
  residue is retained as `invalid_rows` evidence before trace filtering.
  Sender, campaign, and batch selector aliases are reconciled before any row is
  narrowed away. All present aliases for one selector must normalize to the
  same domain or redacted identifier, and raw/prehashed campaign or batch forms
  must agree. A malformed or contradictory row that claims the requested scope
  is retained as `invalid_rows`, so it cannot hide behind selector ordering and
  weaken exact one-row proof. A 20-hex campaign or batch filter is deliberately
  matched under both valid interpretations: a raw identifier with those exact
  characters and an already-redacted hash.
  Recipient address and recipient-id raw/prehashed pairs follow the same
  custody rule. A
  contradictory pair invalidates all recipient proof from that ledger row, and
  a present address hash is authoritative over an alternate recipient-id hash
  for provider-event overlap. Every present alias must be a string and all
  aliases for one identity must agree; malformed types, nulls, or conflicting
  duplicate aliases also fail closed.
- Private monitoring snapshot artifacts are disabled unless
  `OCI_MCP_SNAPSHOT_ROOT` is set to an absolute existing private directory.
  On Unix, the directory must not grant group or other permissions. The
  snapshot tool writes generated direct-child JSON files only, returns a
  filename plus hashes rather than the private root path, and stores redacted
  watch, readiness, or traceability receipts. Redacted provider identifiers use
  non-provider-shaped markers such as `[redacted-ocid:<type>:<hash>]`, so any
  `ocid1.` string in a returned receipt or snapshot artifact is a leakage
  defect.
- `oci_email_watch_window` includes logging-status proof and blocks unscoped
  lane receipts when neither a metrics/logging resource domain/resource id nor
  an event source domain is available.
- `oci_email_send_readiness` also requires an expected local ledger row count
  and blocks when ledger rows are missing, capped, invalid, or lack trace or
  recipient reconciliation keys. Every matched readiness row must carry an
  unambiguous service-specific OCI Email Delivery provider identity; missing,
  non-OCI, mixed-provider, or contradictory provider claims remain blocked.
- `oci_email_metrics` distinguishes an observed zero from unknown metric
  evidence. A metric result with `status="ok"`,
  `provenance="empty_series_normalized_zero"`, and `total=0` means OCI
  returned a syntactically complete response whose selected series had no
  datapoints. Empty CLI stdout is corroborated with a second, exact-query OCI
  CLI `raw-request` using the same profile, signer, region, and CLI binary before
  it can establish an empty series. These metric calls ignore CLI RC defaults,
  pin API-key authentication and an identity output query, and require an
  explicitly configured OC1 region. The raw request is bound to the regional
  OC1 telemetry endpoint and fixed metrics operation; unsupported credential or
  endpoint overrides, probe failures, and timeouts remain unknown. Missing or
  malformed response data, unavailable
  metric definitions, and potentially capped responses retain `total=null` and
  a non-observed provenance value. Consumers must not coalesce `null` to zero.
- `oci_email_traceability_audit` is the exact-trace boundary. Its v2 output has
  `schema="oci-email-delivery.traceability-audit.v2"`; consumers must branch
  on that schema and the evidence-state fields, rather than treat summary
  scalars as complete proof. `log_evidence_state` and `ledger_evidence_state`
  are `complete`, `partial`, or `unavailable`; `trace_evidence_state` also
  permits `not_requested`. `log_events_returned` is populated only after the
  general-event read and, when requested, the trace read both complete; a
  successful complete empty read is `0`, while partial or unavailable combined
  log evidence is `null`. A successful uncapped empty provider response remains
  complete even though its nested report carries the expected no-events
  warning; blank, malformed, capped, or missing responses do not. Trace scalars
  are `null` when trace evidence is `not_requested`, unavailable, or
  incomplete. Ledger scalars are `null` when the ledger is unavailable and
  otherwise preserve the observed `0`, `false`, or `true` value. In v1 the
  event, ledger-count, cap, and overlap scalars were non-null and did not carry
  explicit completeness state. V2 consumers must branch on the schema and state
  fields before interpreting nullable values.
  `provider_evidence_available=true` only means a provider metric datapoint or
  log event was observed; it is not a completeness, acceptance, relay, or exact
  traceability claim. `aggregate_only=true` means observed provider evidence
  lacks an exact message-to-recipient overlap, and
  `exact_message_traceable=true` additionally requires complete requested log
  evidence, exactly one matching valid and uncapped local ledger row, equality
  with a supplied positive `expected_ledger_rows`, and that one row overlapping
  both the trace identity and recipient hash on the same returned event. The
  selected ledger row must also carry an unambiguous OCI Email Delivery
  provider identity. Supported raw provider spellings are normalized into a
  bounded allowlist; a missing provider identity, a non-OCI identity, or
  contradictory raw/prehashed provider aliases blocks exact proof.
  Multiple provider lifecycle events may relate to that one ledger row only
  when every returned trace event has the same complete message-id and
  recipient identity. Missing or heterogeneous event identity blocks exact
  proof. Multiple matching ledger rows also block exact proof even when the
  supplied expected count equals the observed count. A message-id trace uses the
  returned event's message-id hash. A correlation-header trace uses only the
  requested header name's returned value hash; the request criterion by itself
  is not event identity. When a header-traced ledger row also carries a
  message-id hash, that identity must match the uniform provider message
  identity; a genuinely absent ledger message id remains admissible because
  the correlation header is authoritative. These opaque trace-key hashes
  preserve case and exact bytes; they deliberately do not use the case-folded address/domain hash contract. Every
  present provider-event recipient or message-id alias must be a non-empty
  string, and all aliases for that identity must agree under its field-specific
  hash contract. Malformed, null, or conflicting aliases make event evidence
  unavailable.
  Omitting the optional expected count skips only that count
  comparison. Because this flag is scoped to one message trace, it may be true
  while the overall receipt remains blocked by an orthogonal profile, metric,
  logging-status, or suppression finding; neither state authorizes a send. The
  audit passes the requested trace key
  into the local ledger read before the row cap, which keeps high-volume windows
  measurable without weakening exact-proof requirements.

## Release And Operations

- Capability matrix: `docs/capability-matrix.md`
- Monitoring runbook: `docs/monitoring-runbook.md`
- Live proof matrix: `docs/live-proof-matrix.md`
- Hosted release checklist: `docs/hosted-release-checklist.md`
- Public release readiness: `docs/public-release-readiness.md`

Operational installs should use the hosted x86_64 or aarch64 release artifact
matching the target host, with checksum verification. Restart MCP clients after
replacing the binary or changing the configured environment.
