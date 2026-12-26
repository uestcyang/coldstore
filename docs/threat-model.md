# Threat model

## Protected
- plaintext asset content (GPG AES-256 symmetric, key never in repo)
- passphrase / credentials / account identifiers
- local private paths and runtime ledgers (git-ignored, excluded from release)

## Not protected (by design — say so, do not over-claim)
- object size and count
- upload timing and coarse access pattern
- cloud directory shape (`v2/<bucket>/<random-id>.blob`)
- provider account-level metadata

Blobs are **content-encrypted, opaque objects**. Do not describe the cold tier as
"zero-semantic": the provider still sees traffic shape. Restore integrity relies on the
snapshot manifest and full re-hash, not on the provider.

## Eviction trust boundary
Ordinary eviction relies on the current cloud-confirmed version and matching
local evidence. The v2 metadata comparator cannot detect a byte change that
preserves every recorded attribute. The v3 batch executor additionally checks
file sizes and content digests. Neither executor requires a fresh cloud download
by default. Deployments that require extra proof for a batch must withhold that
batch until the requested check succeeds.

Provider loss after confirmation may surface only during recovery. A successful
restore from cached blobs demonstrates local recoverability of those blobs.
Use fresh downloads to test cloud retrieval and compare the result with the
expected manifest. Independent copies protect against loss of the only replica.
Pager SQL dumps and full databases contain private metadata in plaintext.
