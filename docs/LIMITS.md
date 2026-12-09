# AREA51 limits and policy

A soft limit is a budget the Director can set. A hard ceiling bounds a parser, allocator, queue, guest, datastore, or external provider even if a setting, input or worker is hostile. Soft limits are enforced, not advisory. No setting can expand a file grant or inference recipient. The underlying safety ceilings are intentionally not overridable.

## Model token floor

Director chat has no AREA51 output-token cap for local, OpenAI, or OpenRouter endpoints. Those endpoints use their own model or server defaults. The direct Anthropic API requires a numeric allowance, so AREA51 uses the selected model's advertised maximum from Anthropic's Models API. If the lookup cannot establish a maximum, AREA51 does not send the prompt. Vendor CLI sessions use their own model settings.

Director chat allows up to 4 MiB of text per reply and ten minutes per turn. The private saved transcript is limited to 32 MiB and 2,048 messages, with room reserved for a reply before sending each turn. The HUD shows the most recent 8 MiB or 256 entries, whichever is smaller. Earlier content remains in the saved transcript. These limits are separate from the history included in the next model request, and the exact command-review limit is unchanged.

Live Assignment and qualification flows that take a confirmed-token threshold require at least 8,192 total input and output tokens across the run. Below-minimum approvals are not silently raised.

Program-wide spending limits and provider request counts still apply. Vendor-managed Codex and Claude Code sessions retain their own model and organization limits. The ChatGPT subscription route does not accept an output-token override, so AREA51 enforces its reviewed threshold locally. Byte limits for transport, files, and retained chats are separate.

## Checkout intake now configurable

Set optional `limits` values in the private checkout selection passed to `area51 source checkout-preview` and `area51 source checkout-approve`. Approve the preview again if the policy, selection, or bound source changes.

| Setting | Automatic starting value | Default growth ceiling | Hard ceiling |
| --- | ---: | ---: | ---: |
| `files` | 16 | 32 | 32 selected paths |
| `checkout_file_bytes` | 256 KiB | 20 MiB | 64 MiB scanned per file |
| `checkout_scan_bytes` | 8 MiB | 64 MiB | 64 MiB scanned per selection |
| `staged_file_bytes` | 256 KiB | 2 MiB | 2 MiB stored per revision |
| `staged_bundle_bytes` | 8 MiB | 8 MiB | 8 MiB stored per selection |

Omit `limits` for automatic growth. Explicit `limits` preserve legacy defaults for omitted fields and stay fixed, except where a matching value is authorized in `auto_grow_to`. The shared growth rule reserves exact demand plus 25% headroom, bounded by the reviewed ceiling. Large files are identified in the review by exact byte count and SHA-256 instead of inlining their contents. Nothing adds paths to a selection.

Values are positive integers. A selection can stage a byte range by adding `"range": {"offset": 65536, "length": 2048}` to an individual selector. An excerpt from a larger file requires an explicit range. It is context, not the base for replacing the whole file. The review binds the whole-file digest and size, the selected range, the bytes of the excerpt, and the effective limits. Changes outside the excerpt invalidate approval. Only the selected bytes enter the ledger. Intake provides no execution or disclosure authority by itself.

## Repository replacement budget

New Native repository Assignments start at 16 KiB and can grow automatically to 48 KiB. Set `output_bytes` to make the limit fixed, or set both `output_bytes` and `output_auto_grow_to` for a custom growth envelope. Review and approve again to change it. The capsule, recipient tool schema, host broker, guest, artifact publishing, and checkout preview all enforce the same budget. Older approvals keep their original limits. The grant still covers exactly one existing UTF-8 path and its reviewed base digest. The guest can receive a larger reviewed base, but full replacements cannot exceed 48 KiB.

Repository inference separately reserves room for the JSON encoding of confirmed results without expanding the set of disclosed files. New-sized grants allow up to 320 KiB plus eight times the approved output allowance per encoded request. The 16 KiB request ceiling remains for legacy and unrelated subscription routes. Repository Assembly accepts up to eight explicitly reviewed files, 48 KiB each and 384 KiB total. Those are fixed framing bounds.

Publishing means the exact bytes were delivered and recorded. It is not a syntax or behavior check. Run the project's acceptance tests separately or use an already supported Assembly profile before treating output as complete.

## Which hardcoded values should become settings?

| Limit family | Decision | Current behavior or required change |
| --- | --- | --- |
| Checkout file count and total bytes | Soft within hard ceilings | Implemented for checkout intake. Large files contribute explicit small excerpts, not whole worker-visible files. |
| Exact repository Assignment input files, per-file bytes and aggregate bytes | Split | Single-file replacement retains four exact approved inputs. A v5 patch Assignment can review up to 32 named inputs without expanding an older approval's authority. The staged source and model disclosure budgets remain independent. |
| Repository patch bytes and number of outputs | Split | A v5 review binds exact writable paths and base digests. Decoded edit bytes can grow from the reviewed initial budget to the reviewed ceiling. Candidate file sizes, staged bytes, path count, and model disclosure are enforced independently. |
| Model context and provider request bytes | Split | Whole-file repository ingress remains 16 KiB per hosted model input and 32 KiB total on the newer whole-file route. For explicit range retrieval, set the Assignment draft field `paged_model_input_bytes` to a positive total no larger than 256 KiB and review the exact inference recipient. The initial request contains source selectors, sizes, and digests but no file text. Each `read_range` is at most 8 KiB and must match a granted revision and UTF-8 boundaries. Repeat reads consume the allowance. No whole-file tool or silent fallback is exposed in this mode. |
| Worker count, aggregate RAM, requests, tokens, estimated cost | Soft now, within route constraints | Program and several Assignment budgets are already adjustable. Linux Native repository Assignments can opt into justified token increases with a Director-approved ceiling and request count. The provider request budget is separate. Provider token reports may exceed a locally enforced reservation. See the [operator runbook](../OPERATOR_RUNBOOK.md#let-a-repository-operative-request-more-tokens). |
| Guest RAM, CPU, wall time, cancellation and delegation depth/count | Split | Offer reviewed profiles or settings where a Director can choose inside qualified backend bounds. Retain host enforcement, timeout and cleanup failsafes. |
| Credential lifetime, account and recipient scope, revocation, one-use approvals | Hard authority checks | A Director can authorize a shorter lifetime or narrower scope, never override a provider expiry, impersonate an account, or bypass a failed approval. |
| Decoder frame sizes, archive inflation, JSON/event parser ceilings, SQLite structural checks, canonical paths, digest lengths, VMM watchdogs | Hard | These are limits on untrusted work or representation. Tune them only deliberately with corresponding tests, never through model-writable policy. |
| Director UI history, output display, ordinary result paging | Soft candidates | Allow settings that change usefulness without bypassing retention rules, parser limits, or privacy boundaries. |
| Test fixtures, accounted rehearsal limits and CI timers | Test-only | Keep them out of product runtime settings. |

Legacy replacement remains limited to one output (up to 48 KiB) and four input paths. The v5 patch route can stage larger bases and use multiple exact write grants. Its inference stream allowance derives from the reviewed edit ceiling to cover JSON framing without increasing decoded edit or disclosure authority. Credential-free Linux KVM runs exercised the separate producer and verifier, including a 1 MiB source and a stale second base. Full model-driven hardware qualification remains open. Checkout scanning, guest staging, patch bytes, and model disclosure remain separate limits.

The [source inventory](LIMIT_INVENTORY.tsv) identifies source-declared bounds by file, line, expression, and disposition. Regenerate it with `python3 -I ops/inventory-limits.py` and check it with `--check`. It scans named declarations, selected inline Rust limits and SQL constraints, and operational script limits. It is a discovery inventory, not proof that arbitrary inline arithmetic or external dependencies contain no other bounds. `review` means the candidate needs a human determination. `split` means the operator budget and the implementation ceiling should be independent rather than both being made adjustable.
