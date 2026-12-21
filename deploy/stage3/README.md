# Stage 3 kit: live enclave test and key policy check

Prepared, never run. **It spends money and needs Avi's yes for each run.**
The cost, the steps and the environment are stated at the top of
`cmd/stage3check/main.go`. In short:

| Command | What it rents | Expected cost (prices from memory, unconfirmed) |
|---|---|---|
| `stage3check key` | One encryption key for a few minutes | Under one US cent |
| `stage3check enclave up`, `token`, `down` | One `m6g.large` server with a 30 GB disk, one key, one private bucket | About 9 US cents an hour; about 30 cents for a three-hour session |

The server terminates itself six hours after it starts. The key and the
bucket are removed only by `enclave down`. Run `down` the same day.

What it answers:

- **Question 18.** A key created with the generated policy refuses every
  closed route (policy change, grant, copy to another region, tag, alias)
  to an administrator and to both roles; deletion with the fixed wait,
  cancelling and re-enabling work for the deletion role only.
- **Question 14.** The measured enclave image gets the key; a different
  image does not; debug mode does not; AWS accepts a token signed inside
  the enclave; and which randomness source the enclave reports.

Parts:

- `internal/stage3/keypolicy.go`: the key policy.
- `internal/stage3/on-instance.sh`: what runs on the server.
- `cmd/stage3enclave`: the test program inside the enclave, and its
  caller outside. **Not the checker.** It signs whatever it is handed.

Known weak points, to expect in the first live session:

- AWS command arguments, the server's package names and the build and
  flags of AWS's enclave tool are from memory.
- AWS's enclave tool is built from its source at whatever commit is
  current. Fine for a test. The product must pin it.
- The test obtains the signing key by making a key pair that is never
  returned in the clear and decrypting the stored copy inside the enclave.
  The architecture describes asking for the key pair from inside the
  enclave. Both keep the key out of reach outside the enclave; the kit uses
  the first because AWS's own tool supports it.
