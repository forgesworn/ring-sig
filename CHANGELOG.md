## Migrating from v2 to v3

The public API surface (exports, function signatures) is unchanged between v2 and v3.0; 3.1.0 adds two exports, `MAX_MESSAGE_BYTES` and `MAX_ELECTION_ID_BYTES`. What changed is input validation, so code that passed hand-built values may now be rejected:

- **Scalar hex is strict** (3.0.0, tightened in 3.0.3). Private keys, `c0` and `responses` must be exactly 64 lowercase hex characters and below the curve order N. v2 accepted 1 to 64 hex characters in either case and reduced values at or above N modulo N; 3.0.0 started rejecting values at or above N, and 3.0.3 requires the full 64-character lowercase form. Lowercase and left-pad any private key you store in another form. Signing functions throw `ValidationError`; the verify functions return `false`.
- **Signatures made by this library still verify.** The library has always emitted 64-character lowercase scalars, so stored signatures are unaffected. Only hand-encoded or re-encoded scalars (upper-cased, or with a stripped leading zero) are rejected.
- **Length caps** (3.0.3). `message` is limited to 65536 UTF-8 bytes and `electionId` to 512 UTF-8 bytes in `lsagSign` and `lsagVerify`. Earlier versions were unbounded, so a signature over longer inputs no longer verifies.
- **Verifiers check field types, and key images are lowercase** (3.1.0). `ringVerify` and `lsagVerify` return `false` where `c0`, `message`, `keyImage`, `electionId`, a `domain` other than `null`, or an entry of `ring` or `responses`, is not a string, and `lsagVerify` returns `false` for a `keyImage` holding an upper-case hex digit. Earlier versions read a one-item list holding a scalar as that scalar, and a key image in either case. `lsagSign` has always written lowercase strings, so stored signatures are unaffected; lower-case any key image you stored in another form.
- **Dependencies.** v2 moved to `@noble/curves` v2 and `@noble/hashes` v2. If your own code imports from them, import paths need the `.js` suffix (for example `@noble/curves/secp256k1.js`).

Public keys remain case-insensitive x-only hex. Verification does not check which ring, message, `electionId` or domain you expect; see the README for the checks a verifier should make.

## 3.1.1 (2026-12-25)

### Bug Fixes

- speed up SAG verification with public scalars
- speed up LSAG verification with public scalars



## 3.1.0 (2026-12-24)

### Features

- export the message and election id limits

### Bug Fixes

- reject signature fields of the wrong type and upper-cased key images



## 3.0.4 (2026-10-18)

### Bug Fixes

- make usage examples runnable and document verifier behaviour (#34) (docs)


## 3.0.3 (2026-07-19)

### Bug Fixes

- enforce canonical scalar hex (exactly 64 lowercase hex characters) and cap message (65536 bytes) and electionId (512 bytes) length (#22)

## 3.0.2 (2026-07-18)

### Security

- publish the validated LSAG provider used by the shared Toll protocol

## 3.0.1 (2026-04-12)

### Bug Fixes

- bump vite to 7.3.2 and picomatch to 4.0.4 (security) (deps)

# [3.0.0](https://github.com/forgesworn/ring-sig/compare/v2.0.0...v3.0.0) (2026-03-30)


* fix!: reject non-canonical scalars >= curve order N in hexToScalar ([8eddf4f](https://github.com/forgesworn/ring-sig/commit/8eddf4f6255b6d4a1bd0d16e42772c2bf0c53b82))


### BREAKING CHANGES

* hexToScalar now throws for values >= N instead of
silently reducing. Prevents non-canonical signature encodings.

# [2.0.0](https://github.com/forgesworn/ring-sig/compare/v1.0.2...v2.0.0) (2026-03-25)


* feat!: upgrade to @noble/curves v2 and @noble/hashes v2 ([8d9346f](https://github.com/forgesworn/ring-sig/commit/8d9346fec0353b8a765c425a032e365e8a2be147))


### BREAKING CHANGES

* @noble/curves upgraded from v1 to v2. Import paths now require .js suffix if consuming from source. Published dist/ is unaffected.

## [1.0.2](https://github.com/forgesworn/ring-sig/compare/v1.0.1...v1.0.2) (2026-03-20)


### Bug Fixes

* correct copyright to ForgeSworn ([74d4aa3](https://github.com/forgesworn/ring-sig/commit/74d4aa3c590cfab412cf25f394df4d40f702e00d))

## [1.0.1](https://github.com/forgesworn/ring-sig/compare/v1.0.0...v1.0.1) (2026-03-18)


### Bug Fixes

* correct broken URLs in SECURITY.md and CONTRIBUTING.md ([803beaa](https://github.com/forgesworn/ring-sig/commit/803beaaba20dd9311817bc9e60e5673b2515ca6c))
* harden input validation — case-normalise ring, type guards, key pair check ([c2ce9ce](https://github.com/forgesworn/ring-sig/commit/c2ce9ce71003edf5f846f8359e51bac3e1d8fad9))
* pin GitHub Actions to commit SHAs for supply chain integrity ([3c3688a](https://github.com/forgesworn/ring-sig/commit/3c3688a2938a01dd35101f011806e7cd9a538241))
* regenerate lockfile to match renamed package ([0b72e48](https://github.com/forgesworn/ring-sig/commit/0b72e48613463dbe45dc840cf063ec77d42ff9cb))
* resolve merge conflict — correct package name with released version ([b3c1a4d](https://github.com/forgesworn/ring-sig/commit/b3c1a4deaaba723d65c647c89c68474e24f38c62))

# 1.0.0 (2026-03-18)


### Bug Fixes

* security audit — domain handling, input validation, length-prefixed hashing ([b5815ce](https://github.com/forgesworn/ring-sig/commit/b5815cee52d0c1dc8ac0fec9c076786ec76366f5))


### Features

* add crypto utilities and error classes ([910ec23](https://github.com/forgesworn/ring-sig/commit/910ec23456121b6a871a18a1b9caa3917a3d4a63))
* add LSAG linkable ring signatures with tests ([170ac17](https://github.com/forgesworn/ring-sig/commit/170ac17f82c5b98de46a8d23578857a76f79dcc1))
* add SAG ring signatures with tests ([bf25cda](https://github.com/forgesworn/ring-sig/commit/bf25cda0a82d7112832755b64e9ada34b9bf3d69))
* expose public API ([8a73a6b](https://github.com/forgesworn/ring-sig/commit/8a73a6b2ce7cfe3869d9918cd4c98a92177b8e85))
