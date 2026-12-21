# deploy

Example settings, and notes on the tools under `cmd/` that touch AWS.

**Run these against a sandbox AWS account only.** Never point them at an
account that holds anything real. Several create resources AWS bills for;
each of those says so at the top of its file and refuses to run without a
flag that states the cost was approved.

## What is here

| Path | What |
|---|---|
| `examples/rules.cedar` | An example rules file for the policy engine |
| `checker/Dockerfile` | The image of the checker that runs in the enclave |
| `stage3/` | Notes for the live enclave test |
| `benchmark/` | The benchmark tool's guide, example settings and two tuning rounds. The scenario files are not part of this repository. |

## Tools that touch AWS

| Command | What it does | Cost |
|---|---|---|
| `cmd/qgsetup` | Prepares one member account for the gate: the roles, the token issuer's registration, the organisation-wide rules and the alarms. Removes them again with `destroy`. | Free, except the optional signing key |
| `cmd/stage1check` | Live checks that AWS holds a session to one approved operation on one approved target | Free; two options cost a few cents |
| `cmd/stage3check`, `cmd/stage3enclave` | The checker's key policy and the live enclave test | Rents a server and a key |
| `cmd/stage5check`, `cmd/stage5tool` | The full run in a member account with the gate, checker and verifiers | Rents a server; calls paid models unless stand-in approvers are used |
| `cmd/factcheck` | Five points about AWS that the fact readers rest on. Prepared, never run. | A few cents |

## Tools that do not touch AWS

`cmd/gate`, `cmd/verifier` and `cmd/checker` are the services.
`cmd/simulator` fires test requests at a gate, `cmd/report` writes the
evidence report from the decision log, and `cmd/benchmark` is the
benchmark tool. `cmd/verifier` and `cmd/benchmark` call a model vendor
when given a key. `cmd/standinverifier` is a stand-in approver for one
kind of test and is only built with the `qg_standin_run` tag.

Settings are read from the environment. `.env.example` at the top of the
repository lists them.
