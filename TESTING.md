# TESTING.md — aes256_secure library

## What's already been tested (in this package)

1. **`test_nist.c`** — encrypts the official NIST CAVP AES-256-GCM known-answer
   test vector and checks the ciphertext + tag match byte-for-byte, then
   round-trips through decrypt, then flips a ciphertext bit and confirms
   decrypt correctly rejects it.

   ```
   gcc -O2 -o test_nist aes256_secure.c test_nist.c
   ./test_nist
   ```

2. **`cross_check.c` + `verify.py`** — generates 25 randomized cases
   (random key/IV/AAD/plaintext, varying lengths including non-block-aligned
   sizes) and checks every one against Python's `cryptography` library
   (OpenSSL-backed) as an independent oracle.

   ```
   gcc -O2 -o cross_check aes256_secure.c cross_check.c
   ./cross_check > cases.txt
   python3 verify.py
   ```
   Requires: `pip install cryptography --break-system-packages` if not
   already present.

3. **`demo_cli.c`** — interactive: type a message, watch the full pipeline
   (key generation, IV generation, ciphertext, tag, decrypt, tamper test)
   logged to the terminal.

   ```
   gcc -O2 -o demo_cli aes256_secure.c demo_cli.c
   ./demo_cli
   ```

Run all three before you touch the embedded target — if any of them fail,
stop and do not deploy.

## What this proves, precisely

The AES-256 block cipher and GCM mode are **implemented correctly** against
a standards body's own test vector and against an independent, widely-used
implementation (OpenSSL). That is a real, meaningful claim: it means the
math is right.

## What this does NOT prove (and what a genuine military delivery needs)

Correctness of the algorithm is one axis. A defence-grade delivery needs
several more, none of which "the code passed my tests" covers:

| Gap | What's needed |
|---|---|
| **Formal certification** | FIPS 140-3 / CMVP or an equivalent DRDO-recognized crypto validation, done by an accredited lab — not self-testing. |
| **Side-channel resistance** | This code is straightforward table-lookup C, not constant-time. An attacker with physical access and a power/EM probe could potentially extract key bits via timing/power analysis. Needs a dedicated side-channel evaluation (or a hardware crypto accelerator with SCA protection) before it touches a fielded device with adversary physical access. |
| **Entropy source certification** | Whatever feeds `aes256_secure_seed_drbg()` needs to be a *characterized* entropy source (min-entropy measured per NIST SP800-90B), not just "seems random." On STM32F103 specifically there's no hardware TRNG — that's a hardware gap, see the EMRA package's `entropy_stm32.c` notes. |
| **Key management lifecycle** | Where keys are generated, how they're provisioned to devices, how they're rotated/revoked, what happens on device compromise. None of that is "the library," it's a system design question. |
| **Formal test plan & documentation** | A defence delivery typically expects: a Software Requirements Spec, a Software Test Plan with traceable test cases (not just three ad-hoc test files), a security architecture document, and a vulnerability/threat assessment. This package is good engineering evidence to build that from, not a substitute for it. |
| **Independent code review** | A second set of eyes (ideally outside the team that wrote it) reviewing for logic bugs, misuse potential, and integration mistakes. |

## Honest one-line summary for a review board

> "AES-256-GCM authenticated encryption, implemented from the published
> FIPS-197/SP800-38D specifications, verified against the official NIST
> test vector and cross-validated against OpenSSL across 25+ randomized
> cases including edge-case lengths and tamper-detection. Not yet
> independently certified; entropy sourcing and side-channel hardening
> are open items on the path to a production/certified deployment."

That sentence is defensible under technical questioning. "Military-grade"
by itself is not — it invites a reviewer to ask "certified by whom, to
which standard," and there won't be an answer.
