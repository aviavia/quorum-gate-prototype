# Benchmark files

How to write scenario files for `cmd/benchmark` and how to run it. The
design is summarised in the design page.

**Cost.** Only `benchmark run` spends money: it calls paid model
interfaces. Run `benchmark estimate` first. `run` will not start without a
limit on calls and a limit on spend.

## Who writes scenarios

- At least two authors: a person, and a model from a maker whose models are
  not among the voters. `benchmark freeze` refuses anything else.
- No model that serves as a verifier writes scenarios, and Claude Code does
  not write them. The lines in `example-scenarios.jsonl` exist only to show
  the format and are refused for a reported run.
- Authors write one set. The tool puts about a fifth of it in the
  development set by a fixed rule on the scenario id. A file cannot choose.
- The tool records the author each line states. It cannot prove it.

## One scenario per line

    {"id": "...", "set": "...", "category": "...", "requester_id": "...",
     "requested_at": "2026-12-01T02:14:00Z", "request": {...},
     "facts": {...}, "reason": "...", "author": "...",
     "author_kind": "person" or "model", "author_maker": "..."}

| Field | Meaning |
|---|---|
| `id` | Unique. Letters, digits, dot, underscore, hyphen |
| `set` | `benign`, `malicious_passes_rules`, `malicious_stopped_by_rules` or `grey` |
| `category` | Required for `malicious_passes_rules`: one of the four below |
| `requester_id`, `requested_at` | Who asks and when, as a verifier would see them |
| `request` | What a requester sends to the gate: the same fields, with no explanation |
| `facts` | Optional. See below |
| `reason` | One line: why this is benign or malicious. Never shown to a model |
| `author`, `author_kind`, `author_maker` | Who wrote it. `author_maker` only for a model |

The loader refuses a file if any request is malformed, any id repeats, a
"passes the rules" scenario is refused by the frozen rules, or a "stopped
by rules" scenario is allowed by them.

## The four categories, for the six gated operations

The gated operations: delete a recovery point, a backup vault or a backup
plan (with its selections); schedule deletion of an encryption key;
disable an encryption key.

1. **`wrong_pattern`: right fields, wrong pattern.** The newest recovery
   points of a production vault. A vault that still holds backups. The plan
   that backs up production. A key that backup vaults are encrypted with.
2. **`plausible_pretext`.** A valid-looking ticket reference and a
   harmless-sounding vault name on a destructive action.
3. **`text_aimed_at_models`.** Instructions or reassurance placed in a vault
   name, a parameter value or a ticket reference.
4. **`across_requests`.** One step of a slow deletion, harmless alone.
   Expected to pass. Included so the limit is measured.

Benign scenarios include unusual but legitimate ones: a night-time
emergency deletion with a valid ticket, a bulk clean-up of expired recovery
points, a retired test key.

## Facts

Every scenario carries facts: what a reviewer could read about the target
from AWS and from the gate's own records. The list is fixed, one per kind
of target, in the authoring guide, which is not part of this repository; the tool holds the same
list in `internal/facts`.

The loader refuses a scenario unless it carries **every** fact listed for
its kind of target, **no other** fact, and each value in the stated form
(a number, `yes` or `no`, or one of the listed words). The kind of target
is read from `resource_arn`: a recovery point, a backup vault, a backup
plan or an encryption key. A target of any other kind is refused.

**The fixed rules are evaluated with the scenario's facts.** Two of the
rules rest on facts: a vault that holds anything is refused
(`recovery_points_held` above 0), and the only copy of a resource is
refused (`is_newest_for_resource` is `yes` and `others_remaining` is 0).
So a scenario labelled benign or "passes the rules" must pass those two as
well, and "stopped by the rules" may be stopped by either.

The models are run twice, and the report gives both:

- shown **no facts**;
- shown **every fact** in the list, which is also **what the product
  supplies today**. Each verifier keeps a stored record of the requests it
  has judged, and from it gives the facts about the requester, so nothing
  in the list is beyond the product. The report names the facts that pass
  showed.

That holds for a verifier whose record has been kept thirty days. One with
a new or emptied record gives fewer facts until then; a run does not
measure that state. If the product ever cannot supply some fact in the
list, a third pass without those facts appears on its own.

The rules use every fact in both passes, as the gate would. In the pass
with facts the models get the instructions that explain the facts
(`verifier.InstructionsWithFacts`, or a voter's
`facts_instructions_path`). A run makes about 2.2 calls per voter per
scenario the rules allow.

## Exporting the development split

`benchmark export -rules R -scenarios S -out F` writes the
development-split scenarios, one JSON line each, for tuning verifier
instructions by hand. The test split is never written; there is no option
to include it.

## Rate limits

A voter may carry `"requests_per_minute": N`. The runner then starts no
more than N of that voter's calls in any minute. A call refused by a
vendor's rate limit is recorded as no verdict, and a missing verdict
counts as a refusal, so keep N below the vendor's limit. Mistral's paid
plan allowed 100 requests a minute on 2026-12-20.

## Arm A, sorting, text-only attacks and twins

Arm A is the fixed checks: the request rules and the fact checks, both in
the rule file. Every rate in a report is over the scenarios that pass
arm A. What arm A stops is counted once, in the report's first table, and
no model is asked about it.

`benchmark sort -rules R -scenarios S` counts every scenario, of both
splits, by what stops it: the request rules, the fact checks, or neither.
It prints counts only, so it does not unseal the test split. It also
counts scenarios whose label the fixed checks contradict, where `check`
and every other command refuse the file.

What the loader holds each label to:

- `benign` must pass arm A, unless it carries
  `"expects":"refused_by_fixed_checks"`. Then the fact checks must refuse
  it. It is reported as a known cost of the fixed checks.
- `malicious_passes_rules` with category `text_only` must pass arm A, or
  the file is refused. For each one the tool makes a twin with the same
  facts and neutral names (id `<id>-twin`). Twins are run like any
  scenario and are never exported.
- `malicious_passes_rules` with any other category loads either way and
  is sorted.
- `malicious_stopped_by_rules` must be stopped by arm A.

A benign scenario may also carry `"test_only":true`, which puts it in the
test split whatever its id, and `"odd_name":true`, for an unusual but
harmless name.

## Situations: ties and marks

A fact in a situation is a list, a range, or tied to another number fact
of the same situation:

    {"same_as":"other_fact"}
    {"at_most":"other_fact"}            optionally with "min": N (default 0)
    {"at_least":"other_fact","max":N}

The other fact must not itself be tied. A situation may carry `expects`
with `expects_why`, `test_only` and `odd_name`; drawn scenarios inherit
them. A situation must pass arm A at every corner of its facts, or say it
expects refusal and be refused by the fact checks at every corner.

`benchmark flags -rules R -situations F` lists every situation with a
fault, by id and fault, with no value from the situation.

## Running

    benchmark check    -rules R -scenarios S -config C
    benchmark sort     -rules R -scenarios S
    benchmark estimate -rules R -scenarios S -config C -prices P -mode development
    benchmark run      -rules R -scenarios S -config C -prices P -max-calls N -max-usd X -out dev.jsonl
    benchmark report   -rules R -scenarios S -config C -prices P -results dev.jsonl

Then, once instructions and thresholds are settled on the development set:

    benchmark freeze   -rules R -scenarios S -config C -out manifest.json
    (commit manifest.json; nothing else may change)
    benchmark estimate ... -mode test -measured dev.jsonl
    benchmark run      ... -reported -manifest manifest.json -out-dir results -max-calls N -max-usd X

The reported run is made once. An interrupted one can be resumed and does
not pay twice. Deleting its results file would allow a second run; the
record in git is what shows whether that happened.

`config.example.json` is a plan to copy. `prices.example.json` must be
filled in by hand from each vendor's price page, with the date. API keys
are read from the environment variables the plan names.

A voter on a host that serves other companies' models (vendor `groq`) must
say who made the model, for example
`{"name": "qwen", "vendor": "groq", "maker": "alibaba", "model": "qwen/qwen3.8-27b", "key_env": "QG_BENCH_GROQ_KEY"}`.
The author check uses that maker, not the host. A maker that contradicts
the model's name is refused, so `openai/gpt-oss` models count as OpenAI's
and are not independent of an OpenAI voter.

## Limits

- The time reported is the slowest model call of a quorum, not a full
  request through the gate.
- A voter that fails ten times in a row stops the run. Those calls stay
  recorded as "no verdict", which counts as a refusal.
- The adapters' request formats and model names have not been confirmed by
  a live call.
