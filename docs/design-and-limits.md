# Design and limits

A short account of how Quorum Gate is put together and where it stops. It is a
research prototype.

## The parts

- **The gate** receives a request, reduces it to structured fields (who, which
  operation, which target, which account and region), runs the fixed rules and
  asks the verifiers. Free-text explanations from the requester are dropped
  and never reach a model.
- **The policy engine** holds the rules, written in Cedar, and a small set of
  refusals fixed in code. It contains no model calls. The gate and every
  verifier run the same code.
- **Three verifiers** are separate services, each with its own key and its own
  configuration. A verifier does not trust the gate: it checks the gate's
  signature, checks the requester's AWS identity token, reads the facts about
  the target from AWS with read-only rights, and runs the rules. It signs its
  verdict over a fingerprint of the exact action.
- **The checker** runs in an AWS Nitro Enclave. It trusts only what is inside
  its measured image. It counts two valid verdicts of three for the same
  action and signs a 60-second token.
- **The connector** exchanges the token with AWS for a 15-minute session. The
  operation, target and region travel inside the token as session tags, and
  the role's own policy enforces them.
- **The decision log** is append-only and hash-chained.

## Facts an administrator cannot arrange

A rule is only as good as the facts under it, so a fact is used only if the
requester cannot set it up.

- Copies count only if a backup plan made them, they are complete, and they
  are older than a day. Hand-made copies do not count.
- Tags and aliases are never used.
- Whether an account is production is an account setting, not a tag.
- A copy's age comes from the creation date AWS records.
- A fact that cannot be read is a refusal.

## Timing

- One deletion per resource at a time, held by each verifier.
- After any restart a verifier refuses deletions of copies and plans for 30
  minutes.
- The allowance for clock differences is capped at five minutes, and an
  approval is usable for at most 21 minutes.
- A copy about to expire does not count as remaining.

## Trust assumptions

- AWS behaves as documented, and its identity tokens, enclave attestation and
  organisation-wide rules can be relied on.
- At least two of three verifiers are not taken over.
- The head account of the AWS organisation is held by people the customer
  trusts. Nothing here constrains it.

## What a taken-over part can do

| Taken over | Result |
|---|---|
| A requester's login | It can ask. The rules decide on the facts |
| The gate | It can refuse everything. It cannot approve: it has no verdicts and no token-signing key. With real approvals in hand it can carry out only the approved operation on the approved target |
| One verifier | One bad verdict. Two honest ones are still needed |
| Two verifiers | The protection is lost |
| The head account | The protection can be removed |

## Limits

- Member accounts only.
- Six operations on backups and keys.
- Slow attacks across many requests are bounded by the rules, not detected.
  In production only copies past retention can go; elsewhere no copy younger
  than 14 days; never fewer than four others.
- It does not look inside a backup.
- The 30-day wait on a key deletion helps only if someone can still cancel it.
- Failing closed can block legitimate work during an outage.
- The alarms need an AWS activity trail, and setup does not yet check for one.
- The rules added last have not been run against a live account.
- The models' vote is still in the code, although the decision is that AI
  advises only.
- No independent security review has been done.

## The benchmark

The tool under `cmd/benchmark` measures what the fixed rules stop and what a
model adds beyond them. The scenario files are not part of this repository.
The method: benign requests are drawn from hand-written situations with ranges
for each fact; attacks are written to pass the request rules; attacks that
work only through text get a neutral twin made by the tool, so that a refusal
of both is not counted as catching the text; about four fifths of the set is
sealed, to be run once. It was never run.
