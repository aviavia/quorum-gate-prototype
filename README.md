# Quorum Gate

**A research prototype. Not for production use.**

Quorum Gate is an experiment in protecting backups and encryption keys on AWS
from someone who already holds administrator rights: an attacker with a stolen
login, or an insider. Six destructive operations can be carried out only
through the gate, and the gate applies fixed rules to facts it reads from AWS.

> The gate does not stop someone becoming an administrator by another route.
> It is built so that even an administrator in a member account cannot delete
> backups or keys, or change the gate, except through the gate.

Development is paused on purpose. The prototype is published to share its
design, what the experiments found, how it was built and tested, and its known
limits, including what did not work.

**One thing to know before reading on.** The design below says fixed rules
decide and AI only advises. That is the decision the experiments led to. The
code in this repository is one step behind it: each verifier still asks an AI
model, and that model's vote still counts. See
[What we learned about AI reviewers](#what-we-learned-about-ai-reviewers).

## What it does

1. **Nobody holds the permission.** An organisation-wide rule denies six
   operations to everyone except one role, and only a signed token can obtain
   that role.
2. **Fixed rules decide.** No AI. The rules read facts from AWS, for example
   whether a backup copy is the newest and how many others remain.
3. **Three independent verifiers check.** Each one checks the request's
   signature and the requester's identity, reads the facts from AWS itself and
   runs the same rules. Two of three must agree.
4. **A checker in an AWS Nitro Enclave signs a 60-second token** that names
   one operation on one target.
5. **AWS enforces it.** The session AWS issues can do that one thing for 15
   minutes and nothing else.
6. **Every decision is written to a hash-chained log.**

Everything fails closed: an error, a timeout or a missing signature is a
refusal.

```mermaid
sequenceDiagram
    participant R as Requester
    participant G as Gate
    participant V as Three verifiers
    participant C as Checker in a Nitro Enclave
    participant A as AWS
    R->>G: Request with an AWS identity token
    G->>G: Fixed rules on facts read from AWS
    G->>V: Signed request
    V->>A: Each reads the facts itself, read-only
    V-->>G: Signed verdicts
    G->>C: Verdicts
    C-->>G: 60-second token if 2 of 3 agree
    G->>A: Token exchanged for a session
    A-->>G: 15 minutes, one operation, one target
    G->>A: The one approved operation
    Note over R,A: A direct call by anyone else is denied by an organisation-wide rule
```

## The six operations

Five can be requested: `backup:DeleteRecoveryPoint`,
`backup:DeleteBackupVault`, `backup:DeleteBackupPlan`,
`kms:ScheduleKeyDeletion` (always with the 30-day wait) and `kms:DisableKey`.
The sixth, `backup:DeleteBackupSelection`, is denied to everyone like the
others and is carried out only as part of an approved plan deletion.

## The rules, in short

- A backup copy is deleted only if it is not the newest, at least four others
  remain, and it is past retention in production or older than 14 days
  elsewhere.
- A vault is deleted only when it is empty, unlocked and no plan writes to it.
- A backup plan is deleted only if another plan covers the same resources at
  least as often and keeps copies at least as long, or the plan has not run
  for 30 days.
- A key is disabled or scheduled for deletion only if no vault and no backup
  copy is encrypted with it.
- One deletion per resource at a time.

Four refusals are fixed in code and no rules file can loosen them: never the
only copy, a vault only when empty, never a key a backup vault is encrypted
with, never a key a backup copy is encrypted with.

## What was shown, and what was not

**Shown against a live AWS sandbox account**

- AWS holds a session to the one approved operation, target and region.
- An administrator who goes around the gate is refused by AWS.
- A taken-over gate holding real approvals could not use them for another
  target, operation or session.
- A test enclave received its signing key only when running the measured
  program.

**In code and covered by tests, not yet run live**

- The rules added last: one deletion per resource at a time, the key rule for
  backup copies, the stricter test for another plan, the 14-day window.
- Two alarms defined in setup: a deletion outside the gate, and many deletions
  in a day.

**Not built**

- Approval by a person, and an emergency procedure for a legitimate request
  the rules refuse.
- A setup check that an AWS activity trail exists. The alarms do not fire
  without one.
- AI as an adviser. See the next section.

## What we learned about AI reviewers

The first design had three AI models from different vendors vote on each
request. We built a benchmark to measure that: attacks and legitimate requests
written by a model from a vendor that was not on the panel, with about four
fifths of the set sealed for a final test.

On the development part, once the fixed rules had done their part, two of
three models:

- caught 20 of 24 attacks that work only through text aimed at a reviewer;
- caught 0 of 14 slow attacks spread across many requests;
- wrongly refused 7 of 142 legitimate requests (4.9%).

The fixed rules alone stopped every attack in the set that works through the
facts. One of the three models approved almost everything.

So the decision was that AI advises and approves nothing. **That change is
not built: this code still counts the models' votes.** The samples are small
and the sealed part was never run, so treat the numbers as a first look.

## Things about AWS that surprised us

- Backup copies of disks and databases are encrypted with the source's key,
  not the vault's. A rule that looks only at vault keys misses them.
- Several deletion requests arriving together can each pass "not the only
  copy" and together delete every copy.
- A copy that is about to expire still counts as a remaining copy unless you
  check.
- A weak backup plan can stand in for a good one if "covered by another plan"
  only counts plans.
- Metric alarms on account activity fire only where an activity trail is
  switched on.
- Organisation-wide rules do not apply to the organisation's head account.

Each was found by our own testing and each has a rule or a stated limit.

## Limits

- It protects member accounts. Whoever administers the head account of the
  AWS organisation can remove the gate.
- It covers six operations. It does not stop data being read, copied or
  encrypted in place.
- Slow attacks are bounded by the rules, not detected.
- It cannot see inside a backup. Backups of corrupted data look healthy.
- Failing closed is an availability risk.
- AWS's own features, such as AWS Backup Vault Lock and logically air-gapped
  vaults, cover much of this for many organisations at no cost. This project
  is for the cases where backups must still be deleted legitimately, under
  rules and with evidence.

More in [docs/design-and-limits.md](docs/design-and-limits.md).

## How it was built

One person directed the work over a few days, with AI doing the writing:

- A planning conversation with Claude decided scope and design and wrote the
  design documents.
- Claude Code wrote all the code and tests, and reported findings back in
  files it owned.
- Each file had exactly one writer, so the two never overwrote each other.
- Written ground rules came first: no home-made cryptography, no secrets in
  the repository, treat every input as hostile, fail closed, spend nothing on
  AWS without approval.
- The benchmark scenarios were written by a model from another vendor, because
  a model on the panel should not write its own exam.
- Claims were checked against a real AWS account where possible, and marked
  as unverified where not.

## Running it

Go 1.26 or later.

```
make check
```

runs the checks and the tests. As run this way, nothing in the tests calls
AWS or a model; one test file calls AWS only when `QG_LIVE_AWS=1` is set. The
tools under `cmd/` that do touch AWS need a sandbox account and are described
in `deploy/README.md`. Do not point them at an account that holds anything
real.

## About the author

I'm Avi Abramovich, an independent developer. I build custom software and
automation with AI doing most of the writing, and I treat security and testing
as part of the build, not an extra.

This repository shows how I work: written ground rules before code, a list of
what could go wrong, tests that attack the result, checks against the real
system, and a plain account of the limits. No independent security review of
this code has been done, and I say so wherever that matters.

I'm available for custom development, integrations and technical
collaboration.

- LinkedIn: [linkedin.com/in/aviabramovitch](https://www.linkedin.com/in/aviabramovitch/)
- Portfolio: [avia-portfolio.netlify.app](https://avia-portfolio.netlify.app/)
- One of my products: [botsai.app](https://botsai.app), AI chatbots for businesses

## Licence

Apache 2.0. See `LICENSE`. No warranty.
