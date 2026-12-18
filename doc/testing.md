# Testing

How jose is tested, the command that runs each kind of test locally, and the CI job that runs it.

| Technique | Files | Local command | CI |
|---|---|---|---|
| Unit tests | `internal/cmd/*_test.go` | `make test` | `unit_test.yml` (Linux, macOS, Windows; Go 1.27.5 and stable; race detector) |
| End-to-end tests | `e2e/atago/*.atago.yaml` | `make e2e` | `e2e_test.yml` (Linux, macOS, Windows) |
| Property-based tests | `internal/cmd/property_test.go` | `go test -run Property ./internal/cmd` | `unit_test.yml` |
| Metamorphic tests | `internal/cmd/metamorphic_test.go` | `go test -run Metamorphic ./internal/cmd` | `unit_test.yml` |
| Differential tests | `internal/cmd/differential_test.go` | `go test -run Differential ./internal/cmd` | `unit_test.yml` |
| Snapshot tests | `e2e/atago/snapshot.atago.yaml`, `e2e/atago/snapshots/` | `make e2e` (`atago snapshot update e2e/atago/snapshot.atago.yaml` rewrites them) | `e2e_test.yml` |
| Fuzzing | `internal/cmd/fuzz_test.go`, `internal/cmd/testdata/fuzz/` | `make test-fuzz FUZZ_TIME=1m` | `fuzz.yml` (20s per target on pull requests, 5m nightly) |
| Mutation testing | `.github/workflows/mutation.yml` | `gomagi run --workers 4 --include-mutators all --min-score 80 ./...` | `mutation.yml` (every package with every kind of mutant, on pull requests and weekly) |
| Benchmarks | `bench/himorime.yaml` | `make bench`, `make bench-compare` | `bench.yml` (`himorime ci` against the base of the pull request) |

## Property-based tests

The properties use [rapid](https://pkg.go.dev/pgregory.net/rapid). Each one draws 100 inputs per run with a new seed. A failure is shrunk to a small input and prints the seed; `go test -run <Name> ./internal/cmd -rapid.seed=<seed>` replays it, and `-rapid.checks=10000` searches longer.

- Signing then verifying, and encrypting then decrypting, returns the payload for every key type jose generates.
- A token jose signs is recognized as an inline token (`looksLikeCompactJWS`), so `jose jws verify <token>` never reads it as a file name. Three base64url segments are a token only when the first one decodes to JSON.
- `isBase64URL` accepts every unpadded base64url encoding and rejects a string with any other character.

## Differential tests

[go-jose](https://github.com/go-jose/go-jose) is a second JOSE implementation that shares no code with jwx, which jose is built on. It is a test-only dependency.

- go-jose verifies what jose signs and jose verifies what go-jose signs (RS256, RS512, PS256, PS384, ES256, ES384, ES512, EdDSA, HS256, HS512), for payloads drawn by rapid.
- go-jose decrypts what jose encrypts and jose decrypts what go-jose encrypts (RSA-OAEP, RSA-OAEP-256, ECDH-ES, ECDH-ES+A128KW, ECDH-ES+A256KW with GCM and CBC-HMAC content encryption, with and without DEFLATE).
- Both sides read the key from the JWK file jose wrote, and the public key `jose jwk public` derives has the same RFC 7638 thumbprint as the one go-jose derives.

## Snapshot tests

The snapshots pin the whole output of the commands whose output depends only on their input: the `jose jwa` lists, `jose jwk public` of fixed keys, `jose jws sign` with EdDSA and HS256 (both deterministic, so the same key and payload give the same token) and `jose jws parse --all`. The keys are throwaway fixtures written by the spec. `.gitattributes` keeps the snapshots LF on Windows, and `.gitleaks.toml` and `trivy-secret.yaml` allow the signed tokens in them.

## Mutation testing

[gomagi](https://github.com/nao1215/gomagi) changes one expression at a time and checks that a test fails. Every pull request that touches Go code and the weekly run mutate every package with all 42 kinds of mutant (`--include-mutators all`); the full run takes about three minutes on 8 CPUs with `--workers 4`. The job fails below 80% and posts the report on the pull request. Install it with `go install github.com/nao1215/gomagi/cmd/gomagi@latest`.

| Date | Killed | Lived | Not covered | Efficacy (killed / (killed + lived)) |
|---|---|---|---|---|
| 2026-11-19, gremlins v0.6.0 | 242 | 17 | 25 | 93.44% |
| 2026-12-01, gomagi v0.1.0 | 276 | 23 | 2 | 92.31% |
| 2026-12-18, gomagi v0.9.0, all kinds | 2396 | 631 | 181 | 79.15% |
| 2026-12-18, gomagi v0.9.0, all kinds, with the tests of this change | 2586 | 481 | 141 | 84.32% |

In the gremlins run, six of the 17 lived mutants negate the check of an output file's `Close` error, which no test can make fail on a regular file; four are in `man.go` (the man page directory and file checks) and one in `version.go` (the build information fallback), which need a real install. The CI job fails below 80%, the lowest gate these repositories use; a drop below the recorded value is a reason to look at the new lived mutants.
