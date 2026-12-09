# Machine contract

The command surface is this project's public API. Its consumers are AI agents
that cannot notice a silent change, so treat every item here as breaking unless
it is purely additive.

**Precedence:** this file is the specification. `internal/errx` is the
implementation of record, and `docs/contract.md` plus
`assets/skills/youtrack-agent/reference/contract.md` are generated from `internal/errx`
by `go generate`. When the generated output disagrees with this file, this file
wins and `internal/errx` is the thing that gets fixed.

## Envelope

```json
{"ok":true,"v":1,"data":{},"meta":{"count":3,"truncated":false,"next_cursor":"opaque"}}
{"ok":false,"v":1,"error":{"code":"PROFILE_REQUIRED","message":""},"hint":"pass --profile"}
```

- `ok`, `v`, `data`, `meta`, `error.code`, `error.message`, `hint` keep their
  names, types, and nullability.
- Adding a field is additive. Renaming, removing, or changing the type of one
  requires bumping `v`.
- **`v` describes the shape of the envelope, and it must be true of the binary
  that printed it.** What froze at `v0.1.0` is the shape, not the counter: from
  that tag on the shape is published, so any change to it bumps `v` in the same
  commit. A `0.x` series buys freedom in the flags and the command surface,
  never in the truthfulness of `v`.
- `v` and the binary's version are independent counters, coupled in one
  direction only. A `v` bump is a breaking change to published output, so it
  takes the largest bump the series allows — minor while `0.x`, major from
  `1.0.0`. The reverse does not hold: renaming a flag breaks the command
  contract and leaves `v` untouched.
- The envelope key set is pinned by `TestJSONEnvelopeKeySetsArePinned` in
  `internal/output`. It fails on any rename, removal, or addition, so an
  envelope change cannot happen by accident: editing that list is the moment to
  decide about `v`.
- `error.code` is a stable `SCREAMING_SNAKE_CASE` string. It is where new
  granularity goes — prefer a new code over a new exit code.
- `hint` is written for a machine reader: it states the next action
  (`pass --profile work`), not an apology.

## Ordered consumer parsing

Machine consumers capture stdout and stderr separately under fixed byte limits
and apply this order:

1. Stdout is valid only as exactly one complete top-level JSON object, followed
   only by whitespace, with a boolean `ok` and a JSON integer `v` whose value is
   exactly `1`. Decimal, exponent, string, null, boolean, or any other version
   representation is unsupported. Empty output, parse failure, premature EOF,
   multiple values, or a missing or wrongly typed required member is invalid.
   The remaining v1 shape is selected by `ok`:

   - `ok: true` requires present, non-null `data`; `error` and `hint` must be
     absent.
   - `ok: false` requires a present, non-null `error` object with string `code`
     and `message`, plus a present string `hint`; `data` must be absent.

   A forbidden member makes the envelope invalid even when its value is null.
   On either branch, `meta` may be absent. When present it must be a non-null
   object and may be empty. Every present known metadata member is non-null and
   has its exact v1 type: `count` is a nonnegative JSON integer written without
   a fraction or exponent, `truncated` is boolean, and `next_cursor`, `profile`,
   `instance`, `account_id`, and `account_login` are strings. A present null,
   number, boolean, array, or object is invalid for any of those string fields.
   Unknown additive metadata members are tolerated.
   They never repair a missing, null, wrongly typed, forbidden, or conflicting
   known member. Malformed `meta` makes the entire stdout envelope invalid.
2. A valid v1 stdout envelope is authoritative; stderr is ignored. This
   includes a valid `WRITE_OUTCOME_UNKNOWN`, which remains unknown and must be
   reconciled, never retried automatically.
3. Every malformed or unsupported envelope makes stdout invalid. Stderr remains
   diagnostic and cannot establish whether a mutation applied.
4. A confirmed `mutation apply` with invalid stdout or
   `WRITE_OUTCOME_UNKNOWN` is reconciled by bounded reads for the same receipt.
   It is never replayed automatically and inconclusive evidence becomes
   `operator_resolution_required`.

## Exit codes

Each code maps to a **distinct recovery action**. That is the test for whether a
new one is justified; if the caller's next move is the same, it is a new
`error.code`, not a new exit code.

| Code | Meaning | Caller's next move |
| --- | --- | --- |
| 0 | ok | proceed |
| 1 | internal failure | report, do not retry |
| 2 | usage / validation | fix flags |
| 3 | not found | check the name; `did_you_mean` is in the envelope |
| 4 | ambiguous | pick from `candidates` |
| 5 | auth | re-authenticate |
| 6 | retryable (rate limit, network) | back off, retry |
| 7 | confirmation required | obtain human confirmation using the operation's approval mode |
| 8 | permission, scope, or local state access denied | stop and request permission, scope, or local access |
| 9 | conflict / stale state | re-read the YouTrack object before retrying |

Two hazards that are easy to reintroduce:

- **A compiled Go binary exits `2` when it panics.** `main` must install a
  `recover()` that maps panics to `1`. Never assign a semantic meaning to `2`
  that would make a crash look like a retryable result.
- **Cobra returns a bare `1` on flag-parse errors** unless the root command sets
  `SilenceUsage` and a `SetFlagErrorFunc` that routes through `errx`.

## Flags

- Names, shorthands, and defaults are contract. A rename ships with a hidden
  alias for the old spelling.
- `inspect` reads and `operator-write snapshot|prepare|apply|reconcile` accept
  an explicitly saved user-scoped read/write default. Explicit `--profile NAME`
  overrides it without reading defaults; an explicitly empty flag is invalid.
  Missing selection is `PROFILE_REQUIRED`; missing or identity-changed saved
  targets are `PROFILE_DEFAULT_STALE`, never another profile. No environment,
  repository, first-profile, or sole-profile inference is allowed.
- `profile defaults show|set|clear` manages independent read/write slots. Set
  and clear require `--yes` except network-free, non-mutating `--dry-run`.
  Saving a default changes neither credentials nor capability/project grants.
  Auth, profile administration, project policy, and native `mutation` retain
  explicit-profile requirements. No-profile `capabilities` stays build-only;
  `operator-write status` is local and never consults defaults.
- `profile capabilities set --profile NAME --capability CAP...` replaces one
  profile's complete capability list (repeat `--capability`; the CLI neither
  sorts nor dedupes, and an invalid list is `PROFILE_CAPABILITIES_INVALID`,
  exit 2). `--profile` is explicit only; saved defaults are never consulted.
  It requires `--yes` except network-free `--dry-run`, and it touches no
  credential. A partial failure that cannot be restored is
  `PROFILE_CAPABILITIES_INCOMPLETE` (exit 9): re-run the same command. A
  post-commit durability failure is returned as an error, like
  `profile defaults set`, though the change is applied.
- Capability-only drift between a profile and its stored credential is no
  longer `CREDENTIAL_BINDING_MISMATCH`; the credential binding covers the
  instance/account/OAuth topology, generation, executor, and assurance.
- A capability change takes effect for invocations that start after the
  command returns. Existing plans and snapshots of the profile become
  `OPERATOR_BINDING_STALE`, or `OPERATOR_CAPABILITY_REQUIRED` when their kind
  was removed.
- Output is `-o/--output {text,json,raw}` plus `--fields`. `--json` is a
  retained hidden alias.
- **Output defaults to `json` when stdout is not a TTY.** Do not make an agent
  remember a flag to get parseable output.
- `mutation prepare --offline` performs no network, browser, OAuth, or
  secret-store access. `mutation confirm` has no noninteractive bypass.
- `mutation apply` requires a valid receipt and accepts no `--yes` substitute.
- `operator-write apply` uses a separate operator-assertion mode with
  `--confirm-intent SHA256 --yes` for the authoritative stored plan. Missing or
  mismatched consent is `OPERATOR_CONFIRMATION_REQUIRED` before credentials or
  network, not an independently verified receipt.
- Never apply a consumed operator plan again. Unknown results use bounded
  `operator-write reconcile`; verified-write local/output failure is
  `WRITE_APPLIED_LOCAL_FAILURE`, never an invitation to repeat the write.
- `operator-write` comment deletion requires exact issue and immutable comment
  IDs, explicit `comment-delete` capability and the bound project policy.
  Deletion alone uses plan v3; historical kinds retain v1/v2 bytes and hashes.
  Show the full frozen comment as untrusted data. Consume before one DELETE;
  reconciliation is GET-only and absence/404 never proves hard deletion.
- `operator-write` `issue.create` plans may set or clear (`--clear-field`,
  `--clear-field-id`) a single-user field under the separate
  `issue-create-user-fields` capability (`OPERATOR_CAPABILITY_REQUIRED`, exit 8,
  at prepare and apply); v2 create plans stay accepted but refuse user or null fields.
- `operator-write` `issue.create` and `comment.add` plans are `plan_version` 5
  (read `kind`, not `plan_version`): the operator's text is sent verbatim, with no
  visible footer or marker. A prepared v5 comment text must have no surrounding
  whitespace and no carriage return (`OPERATOR_WRITE_INVALID`, exit 2, never
  normalised). An empty create description is omitted from the request and
  `null` or `""` from YouTrack both match. Plans prepared before v5 (v1/v2/v4
  `issue.create`, v1/v2 `comment.add`) keep their footer, bytes, hashes and the
  marker reconciliation path; an older binary refuses v5 plans and records.
  Reconciliation of a v5 write whose own response did not keep a remote ID
  matches by content and is never `reconciled`: a single match leaves
  `operator_resolution_required` with evidence
  `matching_issue_observed[_fields_differ]_without_causal_proof` or
  `matching_comment_observed_without_causal_proof`, records no `remote_id`, and
  never replays. `issue.create` searches one bounded page
  `project: KEY reporter: me created: DAY-1 .. DAY+1` and compares the frozen
  project, bound reporter, exact summary and description and `created` at or
  after the claim on the client; `comment.add` reads only the first comments
  page (`--offset` other than 0 is exit 2) and compares exact text, bound author,
  unlimited visibility and `created`. More than `--limit`, none, or two or more
  candidates (a deleted or restricted identical comment counts) is
  `inconclusive`.
- `operator-write snapshot --clear-value` (additive) empties one field of an
  `issue.update`; it takes exactly one field selector and never `--value` or
  `--value-id`. Single-user fields are set by exact login (`--value`) or ID
  (`--value-id`). `issue.update` and `issue.edit` plans are `plan_version` 4 (read `kind`, not
  `plan_version`, to tell them apart); previously prepared v2
  `issue.update` plans stay accepted but cannot carry user fields or a null
  `target_value` (v3 is `comment.delete` only).
- `operator-write` kind `issue.edit` (additive) replaces summary and/or
  description under the new `issue-edit` capability; `capabilities` lists it and
  its plan is `plan_version` 4. New reasons: `OPERATOR_TEXT_UNCHANGED` (exit 2,
  prepare only, including `--dry-run`) and `OPERATOR_ISSUE_STALE` (exit 9) for a text-hash mismatch.
- `operator-write` kind `issue.link` (additive) adds one link between two
  existing issues under the new `issue-link` capability (canonical rank 7: after
  `issue-edit` and `issue-create-user-fields`); `capabilities` lists it and its plan is `plan_version` 4. Both
  issue projects must be allowlisted. Snapshot flags `--target-id`,
  `--link-type`, `--link-type-id` and `--direction` are additive and usage
  errors for other kinds. New reasons: `OPERATOR_LINK_ALREADY_PRESENT`,
  `OPERATOR_LINK_PARENT_EXISTS`, `OPERATOR_LINK_DIRECTION_AMBIGUOUS`,
  `OPERATOR_LINK_ENTRY_UNAVAILABLE` and `OPERATOR_LINK_TYPE_UNSUPPORTED` (exit 2),
  `OPERATOR_LINKS_TRUNCATED` and `OPERATOR_LINK_STALE` (exit 9); reused:
  `NOT_FOUND_LINK_TYPE` (3, `did_you_mean`), `AMBIGUOUS_LINK_TYPE` (4),
  `OPERATOR_SCHEMA_TRUNCATED`, `OPERATOR_ISSUE_STALE`, `OPERATOR_PROJECT_CHANGED`.
  Reconcile reports `operator_resolution_required` with evidence
  `desired_link_observed_without_causal_proof`, `linked_issue_unavailable` (a
  linked issue answers 404 or an auth/permission refusal) or `inconclusive`,
  never a reconciled result. Older binaries refuse `issue.link` records.
- `operator-write` kind `attachment.add` (additive) uploads one local file under
  the new `attachment-add` capability (canonical rank 8: after `issue-link`); `capabilities` lists it
  and its plan is `plan_version` 4. Snapshot flags `--file` and `--name` are
  additive. New reasons: `OPERATOR_ATTACHMENT_TYPE_UNSUPPORTED`,
  `OPERATOR_ATTACHMENT_SOURCE_INVALID`, `OPERATOR_ATTACHMENT_TOO_LARGE`,
  `OPERATOR_ATTACHMENT_NAME_INVALID` and `OPERATOR_ATTACHMENT_NAME_EXISTS`
  (exit 2); `OPERATOR_ATTACHMENT_SOURCE_STALE`, `OPERATOR_ATTACHMENT_STALE` and
  `OPERATOR_ATTACHMENTS_TRUNCATED` (exit 9); reconcile code `ATTACHMENT_OBSERVED`.
- `operator-write` kind `issue.unlink` (additive) removes one link under the new
  `issue-unlink` capability (canonical rank 9: after `attachment-add`);
  `capabilities` lists it and its plan is `plan_version` 4. Snapshot flags are
  those of `issue.link`. New reason `OPERATOR_LINK_ABSENT` (exit 2); drift is
  `OPERATOR_LINK_STALE`/`OPERATOR_ISSUE_STALE` (exit 9). Plan views gain the
  additive `disclosures` list (`aggregation_parent_removed`,
  `duplicate_link_removed`). Reconcile evidence `desired_link_absence_observed_without_causal_proof`,
  `link_still_present`, `linked_issue_unavailable` or `inconclusive`, never a
  reconciled result. Older binaries refuse `issue.unlink` records.
- `operator-write` kinds `issue.tag` and `issue.untag` (additive) add or remove
  one tag under the new `issue-tag` capability (canonical rank 10: after
  `issue-unlink`); `capabilities` lists both and their plans are `plan_version` 4.
  Snapshot flags `--tag` and `--tag-id` are additive; plan views gain the
  additive info fields `tag_id`, `tag_name` and `disclosures` (`shared_tag`,
  `untag_on_resolve`). New reasons: `OPERATOR_TAG_ALREADY_PRESENT`,
  `OPERATOR_TAG_ABSENT`, `OPERATOR_TAG_STAR_UNSUPPORTED`,
  `OPERATOR_TAG_TYPE_UNSUPPORTED` and `INEXACT_TAG` (exit 2), `NOT_FOUND_TAG`
  (exit 3), `AMBIGUOUS_TAG` (exit 4), `OPERATOR_TAG_STALE`,
  `OPERATOR_TAGS_TRUNCATED` and `OPERATOR_TAG_UNREADABLE` (exit 9); the existing
  `OPERATOR_SCHEMA_TRUNCATED` (more than 100 tags match the name) and
  `OPERATOR_ISSUE_STALE` (exit 9) keep their meaning on these paths. Reconcile
  evidence `desired_tag_observed_without_causal_proof`, `tag_still_absent`,
  `desired_tag_absence_observed_without_causal_proof`, `tag_still_present`,
  `tagged_issue_unavailable` or `inconclusive`. No exit code is renumbered and
  the envelope and `v` are unchanged. Older binaries refuse these records.
- Operator-write refusals with exit 2 carry stable `error.code` values
  `OPERATOR_FIELD_UNSUPPORTED`, `OPERATOR_FIELD_REQUIRED`,
  `OPERATOR_FIELD_ALREADY_EMPTY` and `OPERATOR_FIELD_ALREADY_SET`.
  `OPERATOR_FIELD_UNSUPPORTED` replaces the former `USAGE` `error.code` for
  unsupported field schemas (exit stays 2; the hint changed): callers matching
  `error.code == "USAGE"` for this case must migrate.
- `inspect issues` reports YouTrack's HTTP 400 `invalid_query` answer as
  `error.code` `QUERY_REJECTED` at exit 2; it used to be `INTERNAL` at exit 1.
  The server's text is not echoed. Any other 400 on discovery, and every 400 on
  other reads (which send only CLI-built parameters), stays `INTERNAL` at exit 1.
- Apply-time re-freeze refusals for `issue.update` now all report `error.code`
  `OPERATOR_FIELD_STALE` at exit 9. Cases that previously reported
  `OPERATOR_FIELD_VALUE_INVALID`, `OPERATOR_BUNDLE_INVALID` or
  `OPERATOR_FIELD_MAPPING_INVALID` at exit 9 changed code with the same exit;
  cases that previously exited 2 moved to 9. A stored plan whose target already
  equals the current value is now refused at apply as `OPERATOR_FIELD_STALE`
  instead of sending a no-op POST.
- `capabilities` describes local configuration, not Keychain availability or
  verified server permissions.

## Output economy

Context is the scarce resource. Default output is one compact line per entity
with a minimal field set. A command that dumps unfiltered API responses is a bug.

`-o raw` prints the payload without the envelope and without projection. It is
**not** a passthrough of YouTrack's response: the client decodes into its own
types first, so a field the tool does not model never reaches the renderer.
Documenting it as a passthrough would send a caller looking for a field that
cannot appear. A real passthrough would require the client to retain the
response bytes; that is a deliberate non-goal, not an oversight.

Invocation identity (`profile`, `instance`, `account_id`, `account_login`) is
part of JSON v1 `meta`. It must not add a header row to text output or wrap raw
output; those formats retain their one-line-per-entity and payload-only shapes.
