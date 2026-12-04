---
type: Reference
title: MigTD static SymCrypt integration (PoC)
description: Where MigTD selects its crypto providers, which native interfaces the bridge exposes, and which runtime services the firmware must supply.
tags: [crypto, symcrypt, ffi, firmware, spdm, tls, td-shim]
timestamp: 2026-12-04T22:19:20+00:00
---

# MigTD static SymCrypt integration (PoC)

The POC replaces the patched `ring` backend in selected MigTD firmware and native
image/signing-tool paths with a separate `no_std` Rust SDK. **No upstream
SymCrypt C or assembly source is patched.** The [SDK build][native-build]
statically links new C code alongside it: the `sc_*` bridge lets Rust call
native cryptographic operations, and the [environment adapter][native-env]
lets native SymCrypt call back for platform services.

Start with [provider selection](#where-migtd-selects-the-crypto-library) to
find the code that differs from ring. The [forward interface](#forward-interface-rust-calls-the-bridge-the-bridge-calls-symcrypt)
lists what Rust calls; the [reverse interface](#reverse-interface-what-native-code-needs-from-migtd)
lists what firmware must supply. Intel QVL/SGXSSL is outside this replacement.
This proof of concept is neither a production qualification nor a FIPS-validation claim.

## 1. Source revisions

| Source | Revision described |
| --- | --- |
| MigTD implementation | `89460b2623e3533ce3aa1fb86410bcce0aa2b401` |
| MigTD ring baseline used for comparison | `1a1d940550e4ce47863e48610be651305208829a` |
| [Shared Rust SDK][sdk], pinned in the [workspace manifest](../../Cargo.toml) | `52a32af1703584dd0bcd688ed38cf561d470b9ef` |
| [Native SymCrypt][native], pinned by the SDK | `286762b7730e2b780678f5ab11fef2b1bad639e0` |
| spdm-rs, with the [provider patch][spdm-patch] | `2ff535b36d583190efc08d030e648b82ca9b839a` |
| td-shim, with the [firmware and tools patch][shim-patch] | `ca8b24845b9b476ec9569b9adac20e5123e6b2e4` |

## 2. Layers of abstraction

```mermaid
flowchart TB
    accTitle: MigTD callers, SDK adapters, native SymCrypt and firmware services
    subgraph APP["MigTD firmware"]
        MIG["Migration key exchange"]
        SPDM["SPDM session logic"]
        POLICY["Policy / CoRIM verification"]
        TLS["Optional RA-TLS path"]
        SHIM["td-shim measurements / boot verification"]
        FACADE["MigTD crypto facade"]
    end

    subgraph SDK["Separate rust-symcrypt-static SDK"]
        SPROV["spdm-crypto-symcrypt"]
        TPROV["rustls-symcrypt"]
        PKI["symcrypt-pki"]
        CORE["symcrypt-core<br/>Rust ownership, validation, encoding"]
        SYS["symcrypt-static-sys<br/>handwritten extern C declarations"]
    end

    subgraph NATIVE["Statically linked native code"]
        BRIDGE["Our C bridge: sc_*"]
        SC["Unmodified upstream SymCrypt<br/>C / assembly"]
        ENV["Our C environment adapter"]
    end

    RUNTIME["td-shim Platform + firmware allocator<br/>CPUID, entropy, fatal handling"]

    MIG -->|"spdm_attestation on"| SPDM
    MIG -->|"off"| TLS
    SPDM -->|"protocol crypto callbacks"| SPROV
    SPDM -->|"private-key signing callback"| FACADE
    POLICY --> FACADE
    TLS --> TPROV
    SHIM --> CORE
    FACADE --> CORE
    SPROV --> CORE
    SPROV --> PKI
    TPROV --> CORE
    TPROV --> PKI
    PKI --> CORE
    CORE --> SYS
    SYS -->|"C ABI"| BRIDGE
    BRIDGE --> SC
    SC -.->|"environment callbacks"| ENV
    ENV -.->|"via SDK symcrypt_rs_* shims"| RUNTIME

    classDef caller fill:#DBEAFE,stroke:#1D4ED8,color:#172554,stroke-width:2px;
    classDef adapter fill:#CCFBF1,stroke:#0F766E,color:#134E4A,stroke-width:2px;
    classDef upstream fill:#FEF3C7,stroke:#92400E,color:#451A03,stroke-width:2px;
    classDef platform fill:#EDE9FE,stroke:#6D28D9,color:#2E1065,stroke-width:2px;
    class MIG,SPDM,POLICY,TLS,SHIM,FACADE caller;
    class SPROV,TPROV,PKI,CORE,SYS,BRIDGE,ENV adapter;
    class SC upstream;
    class RUNTIME platform;
```

Blue marks firmware callers, teal the SDK-owned adapters (including the C
bridge), amber unmodified SymCrypt, and violet firmware services. Solid arrows
follow calls into crypto; dotted arrows show native requests back to the
environment. This is not a binary link map: a supported algorithm need not be
used by the selected protocol, and an unused path need not be absent from an image.

| SDK crate | Responsibility |
| --- | --- |
| `symcrypt-static-sys` | Build native SymCrypt and the C adapters; declare the `sc_*` C ABI; keep native object layouts opaque to Rust. |
| `symcrypt-core` | Own native handles, validate inputs, manage secret lifetimes, translate errors, and expose hashing, HMAC/HKDF, AEAD, ECC, RSA, randomness, and key/signature encodings. |
| `symcrypt-pki` | Adapt native ECDSA/RSA verification to the Rust PKI signature-verification interfaces. It does not decide which identities to trust. |
| `spdm-crypto-symcrypt` | Supply SPDM crypto callbacks, transcript state handling, ECDHE export/import, raw-key verification, and certificate operations. MigTD retains its application-specific signing callback. |
| `rustls-symcrypt` | Supply a TLS 1.3 AES-256-GCM/SHA-384/P-384 provider, key loading/signing, and ECDSA/RSA verification. MigTD retains attestation and certificate-policy decisions. |

### Where MigTD selects the crypto library

**There is no run-time ring/SymCrypt switch or fallback.** The baseline selected
patched ring; the POC [pins the SDK](../../Cargo.toml) and changes the adapters
below. The `spdm_attestation` Cargo feature selects a **protocol**, not a
primitive library. In [`exchange_msk`](../../src/migtd/src/migration/session.rs),
transport setup is common; conditional compilation selects the SPDM requester /
responder when the feature is on, or the RA-TLS client / server when it is off.
Both use SymCrypt on this branch.

| Path | What stays common | Where the implementation changes |
| --- | --- | --- |
| MigTD primitives and policy | Policy/CoRIM, measurements and signing callers use `crypto::hash` and `crypto::ecdsa`; MigTD still decides which signer or peer to trust. | The baseline re-exported ring-backed modules from `rustls_impl`. The [facade](../../src/crypto/src/lib.rs) now exposes [hash](../../src/crypto/src/hash.rs) and [ECDSA](../../src/crypto/src/ecdsa.rs) independently of TLS and sends `get_random` to `symcrypt_core::random::fill`. The [crypto manifest](../../src/crypto/Cargo.toml) requires `symcrypt-core`; `rustls_impl` enables TLS, not another primitive backend. |
| SPDM | `spdmlib` owns negotiation, transcripts and the crypto callback interfaces. MigTD owns the private signing key and its [sign callback](../../src/migtd/src/spdm/spdm_rsp.rs). | The baseline enabled `spdmlib/spdm-ring`. The [payload manifest](../../src/migtd/Cargo.toml) disables upstream defaults and selects `spdm-crypto-symcrypt` with `spdm_attestation`. Before first use, [`init_crypto`](../../src/migtd/src/spdm/mod.rs) calls the [SDK registration routine][sdk-spdm] for hash, HMAC, HKDF, AEAD, DHE, random, certificate operations and signature verification. It registers MigTD's `secret::asym_sign` separately. A registration failure stops startup; it does not select ring. |
| RA-TLS | rustls owns the TLS state machine. MigTD supplies its certificate resolver, time provider and peer-attestation verifier. | The baseline built a provider from `rustls::crypto::ring::default_provider`. With rustls `custom-provider` and default features off, the [client and server builders](../../src/crypto/src/rustls_impl/tls.rs) both pass `rustls_symcrypt::provider()` via `builder_with_details`. The resolver uses its `key_provider`; handshake signatures use the SDK's `SUPPORTED_SIG_ALGS`. |
| td-shim measurement and boot | `CcEventLogWriter` records the event and calls the RTMR extender regardless of how SHA-384 is computed. | The [image build](../../xtask/src/build.rs) selects `symcrypt-hash`; the [shim patch][shim-patch] injects `td_shim::crypto::digest_sha384` at `CcEventLogWriter::new_with_hash`. With `symcrypt-hash` off, `new` can use `ring-hash` or `sha2-hash` for **measurement only**. Secure boot separately uses `secure-boot` (ring in the baseline, `symcrypt` in the patch). |
| Native tools | `migtd-hash` and `json-signer` call the same MigTD hash/signature facade as firmware. | Their Linux build enables the SDK's `std` platform, not a different algorithm library. Patched td-shim image/signing tools call `symcrypt-core` directly; changing only the MigTD facade would miss them. |

To run the ring configuration today, build the MigTD baseline in section 1
with its matching dependency preparation; enabling `spdm-ring` alongside the
SDK is not a switch. To port another library, replace the facade primitives,
select matching SPDM and rustls providers, and adapt the shim/tool paths. Keep
the wire encodings, error behavior and trust decisions.

SPDM registration must use the **same `spdmlib` instance** as the
protocol code; the workspace patches the SDK's Git dependency to the local
submodule for this reason. To verify the POC configuration, run
`python3 sh_script/check_crypto_dependencies.py` from the MigTD root.
The [guard](../../sh_script/check_crypto_dependencies.py) checks the selected
normal dependencies of both protocols, shim boot profiles and native tools.
A `ring` entry in a lockfile is not evidence that ring is active.

### What `no_std` means here

The firmware side uses Rust `core` and `alloc`, without an implicit OS standard
library. Heap allocation is still used; the embedding firmware supplies its
allocator. The host configuration can enable `std` and use OS entropy.
`build.rs`, CMake, and the compiler run on the build host and may use host OS
services even when their output is freestanding firmware.

The POC supports `x86_64-unknown-none` and `x86_64-unknown-linux-gnu`. Windows,
AArch64, and other runtime environments are not implemented SDK targets.

### Relationship to Microsoft's other Rust interfaces

This POC does **not** use the `symcrypt-sys` crate from
[`microsoft/rust-symcrypt`][official-bindings]. Its Rust FFI declarations target
our small `sc_*` C bridge, rather than directly exposing all SymCrypt structures
and APIs. Concrete native layouts stay in C, compiled against the pinned headers.
Reusing/adapting the upstream bindings remains an option; it would not, by
itself, supply the required TD environment or qualification.

It also does **not** use [SymCRust][symcrust]. The native build explicitly sets
`SYMCRYPT_SYMCRUST=OFF`. At the inspected native revision, SymCRust is a genuine
`no_std` Rust implementation of a subset of algorithms, but does not cover the
SHA-384 and P-384 ECDSA/ECDH functionality required by this profile.

## 3. How native SymCrypt APIs are used

### Forward interface: Rust calls the bridge; the bridge calls SymCrypt

MigTD uses Rust APIs, not `symcrypt.h`. The [Rust `extern "C"` declarations][sdk-ffi]
are the complete interface to the SDK's [C adapters][sdk-native]. The `sc_*`
names below belong to **the bridge**, not to Microsoft SymCrypt. The last column
shows the upstream operations used behind them; it is not an inventory of
everything available in [the native library][native-header].

| Operation / Rust API | Bridge exports called by Rust | Upstream native operations used by the bridge |
| --- | --- | --- |
| Initialize / inspect CPU support | `sc_init`, `sc_aes_available` | `SymCryptInit` and algorithm self-tests; `SYMCRYPT_CPU_FEATURES_PRESENT` checks accelerated AES support. |
| Wipe / compare buffers | `sc_wipe`, `sc_equal` | `SymCryptWipe`, `SymCryptEqual` |
| SHA-256/384/512: `hash::Algorithm::digest` or streaming `hash::Context` | `sc_hash`, `sc_hash_new`, `sc_hash_update`, `sc_hash_finish`, `sc_hash_free` | `SymCryptHash` with the selected algorithm (e.g. `SymCryptSha384Algorithm`); `SymCryptHashInit`, `SymCryptHashAppend`, `SymCryptHashResult` |
| Transcript: `Context::try_clone`, `export`, `import` | `sc_hash_copy`, `sc_hash_export_size`, `sc_hash_export`, `sc_hash_import` | `SymCryptHashStateCopy`; algorithm-specific export sizes and routines such as `SymCryptSha384StateExport` / `SymCryptSha384StateImport` |
| HMAC: `hmac::Context` | `sc_hmac_new`, `sc_hmac_update`, `sc_hmac_finish`, `sc_hmac_free` | For SHA-384: `SymCryptHmacSha384ExpandKey`, `SymCryptHmacSha384Init`, `SymCryptHmacSha384Append`, `SymCryptHmacSha384Result` |
| HKDF: `hkdf::extract`, `hkdf::expand` | `sc_hkdf_extract`, `sc_hkdf_expand` | `SymCryptHkdfExtractPrk`, `SymCryptHkdfPrkExpandKey`, `SymCryptHkdfDerive` |
| AEAD: `aead::Key` | `sc_aead_new`, `sc_aead_encrypt`, `sc_aead_decrypt`, `sc_aead_free` | `SymCryptGcmExpandKey`, `SymCryptGcmValidateParameters`, `SymCryptGcmEncrypt`, `SymCryptGcmDecrypt`; the SDK also supports `SymCryptChaCha20Poly1305Encrypt` / `SymCryptChaCha20Poly1305Decrypt`. |
| EC key generation / import / export | `sc_ec_generate`, `sc_ec_import`, `sc_ec_export`, `sc_ec_free` | `SymCryptEcurveAllocate`, `SymCryptEckeyAllocate`, `SymCryptEckeySetRandom`, `SymCryptEckeySetValue`, `SymCryptEckeyGetValue`, and matching frees |
| ECDSA / ECDH: `Key::sign_digest`, `Key::verify_digest`, `Key::agree` | `sc_ec_sign`, `sc_ec_verify`, `sc_ec_agree` | `SymCryptEcDsaSign`, `SymCryptEcDsaVerify`, `SymCryptEcDhSecretAgreement` |
| Random bytes: `random::fill` | `sc_random` | `SymCryptRngAesInstantiate`, `SymCryptRngAesGenerate`, `SymCryptRngAesUninstantiate` (fresh platform seed; see section 4) |
| RSA keys (wider SDK) | `sc_rsa_generate`, `sc_rsa_import`, `sc_rsa_export`, `sc_rsa_export_private`, `sc_rsa_check_private_exponent`, `sc_rsa_free` | `SymCryptRsakeyAllocate`, `SymCryptRsakeyGenerate`, `SymCryptRsakeySetValue`, `SymCryptRsakeyGetValue`, `SymCryptRsakeyGetCrtValue`, integer checks, `SymCryptRsakeyFree` |
| RSA signatures (wider SDK) | `sc_rsa_sign`, `sc_rsa_verify` | `SymCryptRsaPkcs1Sign` / `SymCryptRsaPkcs1Verify` and `SymCryptRsaPssSign` / `SymCryptRsaPssVerify` |

**ABI rules for the bridge and its Rust caller:**

- **Build and ownership:** [Build the bridge and native library together][native-build]
  against the pinned headers and link them statically. The firmware build is
  freestanding with no red zone. Native objects stay at stable addresses. Rust owns opaque `Hash`,
  `Hmac`, `Aead`, `Ec` or `Rsa` handles, not copies of C structs. Release each
  owned handle with its matching free; use the export/import APIs for checkpoints.
- **Buffers and errors:** Rust validates selectors, lengths and output capacity
  before passing pointers (`usize` lengths correspond to C `size_t`). Status
  functions return `0` on success; pointer-returning constructors can return
  null, while EC/RSA constructors return a status plus an output handle.
  `sc_equal` and `sc_aes_available` are predicates, not status functions.
- **Encodings:** The EC bridge signs a *digest*, not a message. For P-384 it
  exchanges a 48-byte private scalar, a 96-byte big-endian `X || Y` public
  point, and a 96-byte `r || s` signature. Rust handles the SEC1 point prefix,
  PKCS#8/SPKI keys and DER signatures where callers require them. AEAD takes a
  12-byte nonce and a separate 16-byte tag; the caller must not reuse a nonce
  with a key, and the Rust wrapper wipes candidate plaintext on failure.

The selected Azure SPDM profile uses P-384 ECDSA/ECDH, SHA-384, HMAC/HKDF and
AES-256-GCM. CoRIM signatures and the configured signer chains use
ECDSA-P384/SHA-384; **RSA is not required**. The wider SDK also supports P-256,
SHA-256/512, AES-128-GCM, ChaCha20-Poly1305 and RSA PKCS1/PSS for other
providers/tools. It does not implement an Ed25519, PQC, TLS 1.2, QUIC or HPKE
provider. Optional RA-TLS no longer advertises Ed25519.

### SPDM handshake signing

This source-derived sequence omits key-import details and error returns.
Both message hashing and ECDSA arithmetic are performed by native SymCrypt.

```mermaid
sequenceDiagram
    accTitle: SPDM signing hashes the message once before native ECDSA
    box rgba(59,130,246,0.14) Protocol and caller
        participant S as spdmlib
        participant M as MigTD sign callback
    end
    box rgba(20,184,166,0.14) SDK adapters
        participant R as symcrypt-core
        participant F as Rust FFI / C bridge
    end
    box rgba(245,158,11,0.16) Upstream
        participant N as Native SymCrypt
    end

    S->>M: secret::asym_sign::sign -> spdm_rsp::asym_sign
    Note over M,R: sign_ecdsa_asym_algo calls<br/>crypto::ecdsa::ecdsa_sign_fixed
    M->>R: Key::sign(Sha384, message)
    R->>F: sc_hash(384, message)
    F->>N: SymCryptHash(SymCryptSha384Algorithm, ...)
    N-->>F: SHA-384 digest
    F-->>R: digest
    Note over R: Key::sign_digest(digest)
    R->>F: sc_ec_sign(key, digest)
    F->>N: SymCryptEcDsaSign(...)
    N-->>F: ECDSA signature
    F-->>R: fixed-width r || s
    R-->>M: signature bytes
    M-->>S: SpdmSignatureStruct
```

The concrete boundary is:

```text
symcrypt_core::ecc::Key::sign_digest()
  -> symcrypt_static_sys::sc_ec_sign()   Rust extern "C" declaration
  -> native/ecc.c: sc_ec_sign()         our C adapter
  -> SymCryptEcDsaSign()                upstream SymCrypt
```

See the [MigTD signing callback](../../src/migtd/src/spdm/spdm_rsp.rs),
[Rust ECC wrapper][sdk-ecc], and [C ECC adapter][native-ecc].

### CoRIM verification

```text
servtd_corim::verify_and_extract_payload()
  -> crypto::verify_cose_sign1_es384_x5chain()
       -> certificate-chain integrity and issuer-CA checks
       -> crypto::ecdsa::ecdsa_verify_with_algorithm()
            -> symcrypt_core::ecc::Key::verify(Sha384, ...)
                 -> SHA-384 through native SymCrypt
                 -> Key::verify_digest()
                      -> sc_ec_verify()
                      -> SymCryptEcDsaVerify()
  -> application signer-anchor checks
policy caller
  -> authoritative CRL/revocation checks before trusting the CoRIM
```

The backend replacement does not replace the existing CoRIM, root/Subject/EKU
signer-anchor, certificate, CRL, or attestation policy. Those decisions remain in
MigTD. See [CoRIM verification](../../src/policy/src/v2/servtd_corim.rs) and the
[crypto facade](../../src/crypto/src/lib.rs).

## 4. Firmware runtime integration

Initialization happens before measurements or cryptographic operations. The
early td-shim and MigTD payload initialize their respective linked instances.
MigTD then registers protocol callbacks before any SPDM session:

```text
td-shim boot / MigTD runtime_main()
  -> td_shim::crypto::initialize()
  -> platform::initialize_with_platform(&PLATFORM)
  -> ensure_initialized()
       -> check CPU prerequisites
       -> seed the private native stack guard
       -> sc_init() -> SymCryptInit() + algorithm self-tests

MigTD spdm::init_crypto()
  -> spdm_crypto_symcrypt::register(crypto::unix_time)
  -> register MigTD's private-key signing callback
```

### Reverse interface: what native code needs from MigTD

There are two distinct steps. **SymCrypt calls named C functions; it never
receives a Rust callback table.**

1. **At link time, the SDK supplies the C functions.** Its [environment
   adapter][native-env] uses the [upstream macro][native-env-macro]
   `SYMCRYPT_ENVIRONMENT_DEFS(RustStatic)` to route calls such as `SymCryptFatal`
   to `SymCryptFatalEnvRustStatic`. The same adapter defines other hooks, such
   as `SymCryptCallbackRandom`, directly. The linker resolves these names
   without changing the native callers.
2. **At boot, firmware supplies the Rust functions.** The [td-shim
   patch][shim-patch] calls `initialize_with_platform(&PLATFORM)` before
   `sc_init()`. The [SDK][sdk-platform] stores that static table for the
   lifetime of the linked instance. It contains exactly three function
   pointers: `cpuid`, `entropy`, and `fatal`. The adapter calls the SDK's
   `symcrypt_rs_*` C ABI entry points, which use those functions when needed.
   Reinstalling the same table is idempotent; replacing it is an error.
   No callback may re-enter initialization or unwind through C.

| Service | Native hook and SDK implementation | Firmware obligation / failure behavior |
| --- | --- | --- |
| CPU features | `SymCryptCpuidExFuncEnvRustStatic` calls `symcrypt_rs_cpuid`. | Supply `cpuid: fn(u32, u32) -> [u32; 4]`: return EAX, EBX, ECX, EDX for the requested leaf/subleaf. Report the TD's actual features. Initialization requires SSE2/SSSE3; AES-GCM and the DRBG also require AES-NI and PCLMULQDQ. No software AES fallback. |
| Randomness | `SymCryptCallbackRandom` calls `symcrypt_rs_random` (example below). | Supply `entropy: fn(&mut [u8]) -> Result<()>`. Each nonempty request needs a fresh 48-byte DRBG seed: at least 256 bits of entropy plus a fresh 128-bit nonce. td-shim checks RDSEED success per word, retries a bounded number of times, then wipes and fails; no RDRAND, VMM or software fallback. The SDK wipes the seed/state. |
| Fatal error | `SymCryptFatalEnvRustStatic` calls `symcrypt_rs_fatal`. | Supply `fatal: fn(u32) -> !`; td-shim disables interrupts and halts without returning to native code. |
| Memory | `SymCryptCallbackAlloc` / `SymCryptCallbackFree` call `symcrypt_rs_alloc` / `symcrypt_rs_free`. | Provide a working Rust global allocator **before** initialization, not two extra `Platform` callbacks. The SDK requests aligned, zeroed storage, returns null on allocation failure and wipes the allocation before freeing it. |
| Locking | `SymCryptCallbackAllocateMutexFastInproc`, `SymCryptCallbackAcquireMutexFastInproc`, `SymCryptCallbackReleaseMutexFastInproc`, `SymCryptCallbackFreeMutexFastInproc` | No firmware mutex callback. The C adapter implements an atomic spin lock using SDK-allocated storage. Interrupt handlers must not call crypto. |
| SIMD state | `SymCryptSaveXmmEnvRustStatic` / `SymCryptRestoreXmmEnvRustStatic` are no-ops; the environment masks AVX and rejects YMM/ZMM save/restore. | Enable SSE and preserve XMM across the ABI, interrupts, exceptions and context switches. The td-shim handler saves x87/MXCSR/XMM in an aligned 512-byte FXSAVE area, restores it and wipes the save area. |
| Native stack guard | Freestanding archive references use `symcrypt_rs_stack_chk_guard` / `symcrypt_rs_stack_chk_fail`; failure calls the SDK fatal hook. | Even hash-only startup needs entropy: the SDK obtains 48 bytes and installs a nonzero private guard **before** the first native call. This does not seed or replace QVL/SGXSSL's guard. |

**Example: native EC key generation requests random bytes.** The native caller
supplies the output buffer. Firmware supplies the *seed*, not the output:

```text
SymCrypt key generation requests randomness
  -> SymCryptCallbackRandom(buffer, length)       SDK C environment adapter
     -> symcrypt_rs_random -> random::fill        SDK Rust
        1. platform.entropy(seed)                 td-shim fills 48 bytes via RDSEED
        2. sc_random(seed, buffer, length)        native AES-CTR DRBG fills the original buffer
```

On failure, the [Rust fill operation][sdk-random] wipes the output and returns
an error. A direct Rust caller can handle that error. On the native callback
path, however, some arithmetic routines do not check the random callback's
status. The C adapter therefore calls `SymCryptFatal`, which reaches firmware's
`fatal` handler rather than letting key generation continue.

The clock (`crypto::unix_time: fn() -> Option<u64>`) and MigTD's SPDM private-key
signer are **protocol callbacks**, not native environment hooks. Missing required
trusted time fails certificate validation; the application authorizes the signer
or peer. Linux `std` tools instead use the SDK's host `Platform` (host CPUID, OS
entropy, abort on fatal). Hardware entropy guarantees, interrupt/context-switch
behavior, stack/heap use and performance still need real-TD qualification.

## 5. Preparing and building MigTD

From the MigTD root, run `bash sh_script/preparation.sh` after a fresh checkout
or submodule update. It applies the [td-shim][shim-patch] and [SPDM][spdm-patch]
patches idempotently; it does not reset local changes or patch the old ring
sources. The SPDM patch keeps optional `std` dependencies from pulling in ring,
constrains the shared `spin` ABI, and rejects duplicate verifier registration.
AzCVMEmu's tracked measurement and mock-report code uses the same hash backend
without changing its test-only attestation rules.

The native build needs CMake, Clang and binutils. Use the shared CI compiler
setup (Clang 18.1.8 at the documented revision) rather than disabling
speculative-load hardening. `cargo image` uses a symbol-stripped
`td-shim-for-image.elf` to fit the fixed IPL limit and retains the unstripped
shim for debugging. See [dependency preparation](../../doc/dependency_preparation.md)
for build details and the [notices](../../doc/SymCrypt-NOTICES.txt) for
redistribution of the statically linked code.

## 6. Compatibility and scope limits

| Boundary | Consequence |
| --- | --- |
| Protocol versus checkpoint compatibility | SPDM wire algorithms/raw public-key formats remain unchanged. Transcript checkpoints now use a versioned `SCH1` envelope around a native state blob, not ring object bytes. Old in-flight ring checkpoints cannot simply be resumed by this backend. |
| Secret checkpoints | ECDHE export contains a private scalar. The SPDM interface returns a plain `Vec`; the enclosing checkpoint owner must protect and wipe it. A hash-state checksum is not authentication. |
| Firmware measurements | Matching hash primitives does not preserve the measurement of a changed binary. Rebuilt images need their own validated hashes and endorsements. |
| Dependency detection | The new guard checks selected normal Rust dependency graphs for firmware, shim, and native tools. Optional lockfile entries or vendored source alone do not prove linkage. It does not audit QVL's native dependency graph or establish policy compliance. |
| Parsing versus crypto | Parsing-only DER/PKCS1/PKCS8/SEC1 dependencies remain. Native cryptographic operations are a separate question from those encodings. |
| Quote verification | Intel QVL still uses SGXSSL. Switching MigTD's SPDM/TLS and primitive providers does not change the quote verifier's native crypto. |
| FIPS and approval | `SYMCRYPT_FIPS_BUILD`, native self-tests, or use of the SymCrypt name do not validate this new embedding. Provider FIPS-reporting interfaces return `false`; deployment/crypto approval remains outstanding. |

## 7. What the verification covers

| Check | What it establishes |
| --- | --- |
| [SDK CI][sdk-ci] | Checked and optimized native builds, primitive and encoding tests, OpenSSL interoperability, certificate verification, mutual TLS records/key updates, and entropy and missing-AES failure behavior. |
| [Selected dependency guard](../../sh_script/check_crypto_dependencies.py) | Both firmware protocols, both shim boot profiles and the native image/signing tools select `symcrypt-static-sys` without a forbidden Rust crypto backend. This is a dependency-graph check, not an audit of every linked native object. |
| [MigTD source gauntlet](../skills/migtd-review/scripts/run-ci-gauntlet.sh) | Preparation, format, advisory checks, library tests, the 32-image firmware matrix and serial EMU scenarios exercise the integration. A standalone `cargo test` does not replace these checks. See the [verification checklist](verification-and-checklist.md) for invocation and prerequisites. |

The SDK freestanding smoke test is a static `x86_64-unknown-none` executable
without libc, a dynamic loader, or unresolved symbols; it uses explicit Linux
syscalls as its driver. It is **not** real TD execution, a full SPDM migration,
or a complete `no_std` TLS handshake.

## 8. Maintenance going forward

The main ongoing burden is maintaining **adapters and runtime contracts**, not
maintaining a private implementation of SHA, AES, or elliptic-curve arithmetic.
Keeping the native SymCrypt checkout unmodified limits algorithm-fork drift,
but does not eliminate integration or qualification work.

### Ownership and recurring work

| Maintained surface | What changes trigger work | Required follow-through |
| --- | --- | --- |
| Native SymCrypt pin and C bridge | Upstream security fixes, API/environment changes, compiler changes | Review native changes; compile against pinned headers; rerun checked/optimized and independent interoperability tests; confirm the native tree remains unmodified. |
| Rust SDK wrappers | New algorithms, key formats, ownership or FFI changes | Keep the opaque ABI small; test malformed input, secret lifetimes, allocation/RNG failures, and synchronization. Keep host and freestanding configurations working. |
| SPDM/rustls adapters | Upstream trait/feature changes and security releases | Review callbacks, provider registration, algorithm advertisement, shared crate identity, and serialization. Rerun protocol interoperability and selected-dependency checks. |
| MigTD dependency patches | Every td-shim/SPDM/MigTD baseline update | Rebase/adapt maintained patches rather than relying on dirty submodule edits. Preserve upstream fixes, measurement semantics, interrupt frames, and existing image/policy behavior. |
| Firmware platform | CPU/compiler/ABI, interrupt, exception, context-switch, or entropy changes | Requalify XMM preservation, stack-guard isolation, RDSEED failure handling, CPU dispatch, and stack/heap/performance budgets on target hardware. |
| Checkpoint compatibility | Backend or serialized-state changes | Version the format and define a transition policy. Drain/restart old sessions unless an explicit, tested conversion is provided. |
| SDK provenance and notices | SDK or native revision changes | Keep the MigTD workspace dependencies, lockfiles, td-shim patch and redistribution notices consistent with the tested revisions. |

### Verifying a backend update

```mermaid
flowchart TB
    accTitle: Checking a SymCrypt update in MigTD
    UP["Review upstream changes<br/>SymCrypt / rustls / SPDM / MigTD"]
    SDK["Update SDK pin or adapters<br/>native + host + freestanding checks"]
    MIG["Update MigTD pins, patches and notices"]
    CHECK["Run MigTD gauntlet<br/>and checkpoint-transition checks"]
    GATE{"Do all source checks pass?"}
    TD["Qualify measured image and runtime on a real TD"]
    FIX["Fix the failure and rerun affected checks"]

    UP --> SDK --> MIG --> CHECK --> GATE
    GATE -->|"yes"| TD
    GATE -->|"no"| FIX --> CHECK

    classDef change fill:#DBEAFE,stroke:#1D4ED8,color:#172554,stroke-width:2px;
    classDef gate fill:#FEF3C7,stroke:#92400E,color:#451A03,stroke-width:2px;
    classDef qualify fill:#CCFBF1,stroke:#0F766E,color:#134E4A,stroke-width:2px;
    classDef repair fill:#FCE7F3,stroke:#9D174D,color:#500724,stroke-width:2px;
    class UP,SDK,MIG,CHECK change;
    class GATE gate;
    class TD qualify;
    class FIX repair;
```

### Ways to reduce long-term maintenance

Prefer contributing generic SPDM/td-shim fixes upstream and shrinking the local
patch set. Keep one version-pinned SDK rather than copying its implementation
into multiple MigTD dependency trees. Reassess the official Rust bindings and
SymCRust as their freestanding support and required algorithm coverage evolve;
do not replace the current runtime contracts merely because an upstream crate
adds `#![no_std]`.

## References

- [MigTD dependency preparation and runtime contracts](../../doc/dependency_preparation.md)
- [MigTD setup and verification checklist](verification-and-checklist.md)
- [td-shim integration patch][shim-patch] and [SPDM integration patch][spdm-patch]
- [Selected crypto dependency guard](../../sh_script/check_crypto_dependencies.py)
- [Redistribution notices](../../doc/SymCrypt-NOTICES.txt)
- [SDK README and validation limits][sdk-readme]
- [Native build configuration][native-build] and [environment adapter][native-env]

[sdk]: https://github.com/haitaohuang/rust-symcrypt-static
[native]: https://github.com/microsoft/SymCrypt/tree/286762b7730e2b780678f5ab11fef2b1bad639e0
[official-bindings]: https://github.com/microsoft/rust-symcrypt/tree/main/symcrypt-sys
[symcrust]: https://github.com/microsoft/SymCrypt/blob/286762b7730e2b780678f5ab11fef2b1bad639e0/SymCRust/README.md
[sdk-readme]: https://github.com/haitaohuang/rust-symcrypt-static/blob/52a32af1703584dd0bcd688ed38cf561d470b9ef/README.md
[sdk-ecc]: https://github.com/haitaohuang/rust-symcrypt-static/blob/52a32af1703584dd0bcd688ed38cf561d470b9ef/crates/symcrypt-core/src/ecc.rs
[sdk-ffi]: https://github.com/haitaohuang/rust-symcrypt-static/blob/52a32af1703584dd0bcd688ed38cf561d470b9ef/crates/symcrypt-static-sys/src/lib.rs
[sdk-native]: https://github.com/haitaohuang/rust-symcrypt-static/tree/52a32af1703584dd0bcd688ed38cf561d470b9ef/crates/symcrypt-static-sys/native
[sdk-platform]: https://github.com/haitaohuang/rust-symcrypt-static/blob/52a32af1703584dd0bcd688ed38cf561d470b9ef/crates/symcrypt-core/src/platform.rs
[sdk-random]: https://github.com/haitaohuang/rust-symcrypt-static/blob/52a32af1703584dd0bcd688ed38cf561d470b9ef/crates/symcrypt-core/src/random.rs
[sdk-spdm]: https://github.com/haitaohuang/rust-symcrypt-static/blob/52a32af1703584dd0bcd688ed38cf561d470b9ef/crates/spdm-crypto-symcrypt/src/lib.rs
[native-header]: https://github.com/microsoft/SymCrypt/blob/286762b7730e2b780678f5ab11fef2b1bad639e0/inc/symcrypt.h
[native-env-macro]: https://github.com/microsoft/SymCrypt/blob/286762b7730e2b780678f5ab11fef2b1bad639e0/inc/symcrypt_internal.h#L3242
[shim-patch]: ../../sh_script/patches/td-shim-symcrypt.patch
[spdm-patch]: ../../sh_script/patches/spdm-symcrypt-provider.patch
[native-ecc]: https://github.com/haitaohuang/rust-symcrypt-static/blob/52a32af1703584dd0bcd688ed38cf561d470b9ef/crates/symcrypt-static-sys/native/ecc.c
[sdk-ci]: https://github.com/haitaohuang/rust-symcrypt-static/blob/52a32af1703584dd0bcd688ed38cf561d470b9ef/.github/workflows/ci.yml
[native-build]: https://github.com/haitaohuang/rust-symcrypt-static/blob/52a32af1703584dd0bcd688ed38cf561d470b9ef/crates/symcrypt-static-sys/native/CMakeLists.txt
[native-env]: https://github.com/haitaohuang/rust-symcrypt-static/blob/52a32af1703584dd0bcd688ed38cf561d470b9ef/crates/symcrypt-static-sys/native/environment.c
