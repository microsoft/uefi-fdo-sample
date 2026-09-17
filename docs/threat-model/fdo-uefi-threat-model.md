<!-- Version 1 -->
# UEFI FDO Sample — Threat Model

> **Version:** 1
> **Repository:** `uefi-fdo-sample` (x86 UEFI FIDO Device Onboarding sample)
> **Companion Doc:** [`fdo-uefi-dfd.md`](./fdo-uefi-dfd.md)
> **Deployment Model:** Pre-OS UEFI boot services environment (sample / lab)
> **Applications in scope:**
> - `fdo-manufacturing-client.efi` — Device Initialize (DI) + DIUN
> - `fdo-client.efi` — Onboarding (TO1 + TO2 + ServiceInfo)
>
> ⚠️ **Sample / educational model.** This code has received **lightweight security review**
> (e.g., code scanning and threat modeling) but **not** the depth of review, hardening, or
> validation expected of production software. This document is an illustrative STRIDE threat
> model intended to help readers reason about the design — it is **not** a production security
> assurance artifact. Findings describe deliberate "dev/lab only" constructs in the sample that
> **must not ship to production**.

## Contents
- [1. Method](#1-method)
- [2. Scope and trust boundaries](#2-scope-and-trust-boundaries)
- [3. Data flow diagram](#3-data-flow-diagram)
- [4. STRIDE-per-Element analysis with mitigations](#4-stride-per-element-analysis-with-mitigations)
- [5. Per-flow STRIDE matrix](#5-per-flow-stride-matrix)
- [6. Consolidated findings (T1–T13)](#6-consolidated-findings-t1t13)
- [7. Notes and conventions](#7-notes-and-conventions)
- [8. References](#8-references)

---

## 1. Method

This model follows the Microsoft
[Threat Modeling Tool](https://learn.microsoft.com/en-us/azure/security/develop/threat-modeling-tool)
approach, which provides **"STRIDE per Element: guided analysis of threats and mitigations"**:

1. **Decompose** the system into a Data Flow Diagram (DFD): processes, external entities,
   data stores, and the flows between them.
2. **Draw trust boundaries** where trust assumptions change.
3. **Enumerate threats with STRIDE per element.** Each interaction is
   **(source element, data flow, target element)**, and STRIDE is applied to **each of the three
   elements** according to its type — consistently, for every flow.
4. **Assign a mitigation** to each threat.
5. **Rank by risk** and track each item to a resolved state.

**STRIDE Categories**:

| Category | Affects | Description |
|---|---|---|
| **S**poofing | Process, External | Pretending to be something/someone else |
| **T**ampering | Process, Data Store, Flow | Unauthorized data modification |
| **R**epudiation | Process, Data Store, External | Denying an action occurred |
| **I**nformation Disclosure | Process, Data Store, Flow | Unauthorized data exposure |
| **D**enial of Service | Process, Data Store, Flow | Degrading or denying service availability |
| **E**levation of Privilege | Process | Gaining unauthorized capabilities |

**STRIDE applicability per element type** (which categories are analyzed for each element):

| Element type | Categories analyzed |
|---|---|
| **Process** | S, T, R, I, D, E (all six) |
| **External entity** | S, R |
| **Data flow** | T, I, D |
| **Data store** | T, I, D (+ R if it is a log/audit store) |

Each interaction = **(source element, data flow, target element)** → **3 element-analyses per flow**.
Every element is analyzed against **all** categories that apply to its type, so the analysis is
**consistent across all flows** (no category is silently skipped).

---

## 2. Scope and trust boundaries

| ID | Boundary | What changes across it |
|---|---|---|
| **TB1** | Network | Device ↔ Manufacturing / Rendezvous / Owner / OS-image servers. Remote peers are untrusted. |
| **TB2** | Platform persistence | Apps ↔ UEFI variables / ESP. OS or physical attacker may read/write. |
| **TB3** | TPM | Apps ↔ TPM via EDK II FFI. Key-use policy must be justified by auth/policy. Crossed by **both** clients (DF2 manufacturing key creation; DF8 onboarding sign/HMAC-verify). |
| **TB4** | Build / supply chain | Cargo features & git submodules decide compiled crypto/trust code. **No runtime flow**; tracked as **T12**. |

**Assumptions**
- Applications run in the UEFI boot services environment (pre-OS, high privilege).
- Network peers are untrusted (TB1); transport may be plaintext HTTP during bring-up.
- UEFI variables / ESP may be read or written by the OS or a physical attacker (TB2).
- The TPM is reached through the EDK II FFI (TB3) by **both** the manufacturing and onboarding clients.
- The build/supply chain (TB4) governs which crypto/trust code is compiled in.

---

## 3. Data flow diagram

The DFD, element inventory, and trust boundaries are maintained in
[`fdo-uefi-dfd.md`](./fdo-uefi-dfd.md) (Mermaid).

**Interactions analyzed (7 active + 1 disabled):**

| # | Interaction | Source | Target | Boundary | Status |
|---|---|---|---|---|---|
| DF1 | DI/DIUN exchange | `fdo-manufacturing-client.efi` | Manufacturing Server | TB1 | Active |
| DF2 | Create TPM keys | `fdo-manufacturing-client.efi` | TPM 2.0 | TB3 | Active |
| DF3 | Persist device credential | `fdo-manufacturing-client.efi` | Device Credential → UEFI Vars / ESP | TB2 | Active |
| DF4 | TO1 exchange | `fdo-client.efi` | Rendezvous Server | TB1 | Active |
| DF5 | TO2 exchange | `fdo-client.efi` | Owner Onboarding Server | TB1 | Active |
| DF6 | Read/write onboarding state & CA store | `fdo-client.efi` | UEFI Variables / Device Credential | TB2 | Active |
| DF7 | OS image fetch+boot | `fdo-client.efi` | HTTPS OS Image Server | TB1 | **Disabled in code** |
| DF8 | TPM sign/verify (TO1/TO2 sign, OV HMAC verify) | `fdo-client.efi` | TPM 2.0 | TB3 | Active *(TPM backend)* |

- **7 active interactions × 3 elements = 21 element-analyses.**
- **DF8** applies when the device credential uses the **TPM backend**; with the `Plain` backend the
  same operations run in software (see **T5**).
- **TB4** is excluded from flow analysis and tracked as standalone threat **T12**.

---

## 4. STRIDE-per-Element analysis with mitigations

> Each flow analyzes **three elements** (source, data flow, target). For every element, **all STRIDE
> categories that apply to its type** are listed — **Process**: S,T,R,I,D,E · **External**: S,R ·
> **Data flow**: T,I,D · **Data store**: T,I,D(+R). `n/a` = category does not apply to that element
> type. Findings map to T1–T13 (see §6).

### DF1 — Manufacturing client ↔ Manufacturing Server (TB1)

**Element: `fdo-manufacturing-client.efi` (Process)**

| STRIDE | Analysis | Mitigation | Status |
|---|---|---|---|
| **S** | Trusts an unauthenticated manufacturing server; accepts any cert chain (**T1**) | Implement DIUN `Hash`/`Certs` verification; remove `insecure_diun` from prod | ⛔ Not implemented |
| **T** | Acts on MITM-tamperable provisioning data over plaintext HTTP (**T1/T4**) | Authenticated channel + restore SHA-384/ECDH-384 | ⚠️ Partial |
| **R** | No tamper-evident log of provisioning decisions (**T11**) | Emit attestable onboarding events | ⚠️ Partial |
| **I** | Secrets held in heap not zeroized (**T13**) | Zeroize secret buffers on drop | ⚠️ Partial |
| **D** | Blocks if server unreachable; unbounded behavior | Bounded retry; controlled manufacturing network | ⚠️ Partial |
| **E** | Pre-OS high privilege; mis-provisioning could taint later trust | Constrain provisioning to verified inputs | ⚠️ Partial |

**Element: DI/DIUN exchange (Data flow)**

| STRIDE | Analysis | Mitigation | Status |
|---|---|---|---|
| **T** | Plaintext HTTP, no server auth → message tampering (**T1/T4**) | Authenticated channel (cert pinning); restore SHA-384 | ⛔ Not implemented |
| **I** | Provisioning data observable on the wire (**T1**) | Encrypt transport (TLS with real trust anchor) | ⚠️ Partial |
| **D** | Connection loss blocks provisioning | Bounded retry with backoff | ⚠️ Partial |

**Element: Manufacturing Server (External entity)**

| STRIDE | Analysis | Mitigation | Status |
|---|---|---|---|
| **S** | Identity assumed, never verified (**T1**) | Pin/verify manufacturer trust anchor (`Hash`/`Certs`) | ⛔ Not implemented |
| **R** | Can deny issuing credentials/key params | Log session cert identity | ⚠️ Partial |

### DF2 — Manufacturing client ↔ TPM 2.0 (TB3)

**Element: `fdo-manufacturing-client.efi` (Process)**

| STRIDE | Analysis | Mitigation | Status |
|---|---|---|---|
| **S** | Trusts the FFI/TPM path; no caller authentication modeled | Validate TPM command/response handling | ⚠️ Accepted (lab) |
| **T** | Creates keys with empty userAuth / no PCR policy (**T7**) | Set key `userAuth` and/or bind to PCR policy | ⛔ Not implemented |
| **R** | No record of key-creation parameters | Log key-creation events | ⚠️ Partial |
| **I** | Plaintext key buffers marshaled across FFI (**T13**) | Minimize/zeroize marshaled material; keep material in TPM | ⚠️ Partial |
| **D** | TPM failure aborts provisioning | Handle TPM errors without leaking partial secrets | ⚠️ Partial |
| **E** | Unbound keys usable by any boot-env code (**T7**) | Enforce policy/auth session on key use | ⛔ Not implemented |

**Element: Create TPM keys (Data flow)**

| STRIDE | Analysis | Mitigation | Status |
|---|---|---|---|
| **T** | Key-use unbound → effectively tamperable trust assumption (**T7**) | Enforce policy/auth session on key use | ⛔ Not implemented |
| **I** | Private/HMAC blobs cross FFI in clear (**T13**) | Keep material in TPM; zeroize transient buffers | ⚠️ Partial |
| **D** | TPM error mid-creation aborts flow | Graceful error handling | ⚠️ Partial |

**Element: TPM 2.0 (Process with shielded key storage)**

| STRIDE | Analysis | Mitigation | Status |
|---|---|---|---|
| **S** | Relies on genuine TPM; no spoof detection modeled | Use platform-provisioned TPM; verify presence | ⚠️ Accepted (lab) |
| **T** | Policy enforcement unjustified under empty auth (**T7**) | PCR-sealed / auth-bound keys | ⛔ Not implemented |
| **R** | No attestable record of key operations | Use TPM logs/attestation where available | ⚠️ Partial |
| **I** | Policy gap weakens key confidentiality (**T7**) | Bind key use to firmware state | ⚠️ Partial |
| **D** | TPM exhaustion/lockout halts provisioning | Handle lockout; backoff | ⚠️ Accepted (lab) |
| **E** | Empty-auth keys → unauthorized key use (**T7**) | Auth/PCR-bound key policy | ⛔ Not implemented |

### DF3 — Manufacturing client → Device Credential → UEFI Vars / ESP (TB2)

**Element: `fdo-manufacturing-client.efi` (Process)**

| STRIDE | Analysis | Mitigation | Status |
|---|---|---|---|
| **S** | Writes credential under app identity it cannot strongly assert | Authenticated storage path | ⚠️ Partial |
| **T** | Writes credential without integrity protection (**T5**) | MAC/sign the credential blob | ⚠️ Partial |
| **R** | No audit of credential creation (**T11**) | Record creation event | ⚠️ Partial |
| **I** | Persists signing **private key + HMAC secret in plaintext** (`Plain` backend) (**T5**) | Prefer TPM backend; seal/encrypt at rest | ⚠️ Partial |
| **D** | Store write failure aborts provisioning | Handle write failures gracefully | ⚠️ Accepted (lab) |
| **E** | Plaintext key at rest enables later privilege abuse (**T5**) | Seal credential; restrict variable attributes | ⚠️ Partial |

**Element: Persist credential (Data flow)**

| STRIDE | Analysis | Mitigation | Status |
|---|---|---|---|
| **T** | Credential written without integrity protection (**T5**) | Authenticated/sealed storage; sign blob | ⚠️ Partial |
| **I** | Secret material exposed during write (**T5**) | Encrypt before write | ⚠️ Partial |
| **D** | Interrupted write corrupts credential | Atomic write; validate after write | ⚠️ Partial |

**Element: Device Credential / UEFI Vars / ESP (Data store)**

| STRIDE | Analysis | Mitigation | Status |
|---|---|---|---|
| **T** | Store writable outside the app (OS/physical) | Authenticated variables / TPM NV; drop `RUNTIME_ACCESS` | ⚠️ Partial |
| **I** | Plaintext key+HMAC readable by OS/physical attacker (**T5**) | Seal/encrypt at rest | ⚠️ Partial |
| **D** | Store wiped/corrupted → onboarding fails | Integrity-check; recover/fail closed | ⚠️ Partial |
| **R** | No audit of credential creation (log/audit store) (**T11**) | Record creation event | ⚠️ Partial |

### DF4 — Client ↔ Rendezvous Server (TB1)

**Element: `fdo-client.efi` (Process)**

| STRIDE | Analysis | Mitigation | Status |
|---|---|---|---|
| **S** | Trusts RV via placeholder/empty CA store; allows HTTP (**T2**) | Provision real DER CA certs; require HTTPS | ⛔ Not implemented |
| **T** | Acts on tamperable `RVRedirect`/`to1d` without valid CA (**T2/T4**) | Validate cert against anchor; restore SHA-384. *(`to1d` re-verified vs OV owner key — defense in depth.)* | ⚠️ Partial |
| **R** | No tamper-evident audit (**T11**) | Add attestable logging | ⚠️ Partial |
| **I** | Secrets not zeroized (**T13**) | Zeroize secrets | ⚠️ Partial |
| **D** | Unbounded retry loop; may never proceed (**T10**) | Cap retries with backoff | ⛔ Not implemented |
| **E** | Pre-OS privilege; bad redirect could steer onboarding | Constrain/validate redirect targets | ⚠️ Partial |

**Element: TO1 exchange (Data flow)**

| STRIDE | Analysis | Mitigation | Status |
|---|---|---|---|
| **T** | MITM tampers `RVRedirect`/`to1d` over HTTP / no CA (**T2/T4**) | Validate cert; restore SHA-384 | ⚠️ Partial |
| **I** | TO1 messages observable on weak/plaintext transport | Enforce HTTPS with real anchor | ⚠️ Partial |
| **D** | Stalled exchange feeds retry DoS (**T10**) | Cap retry duration | ⛔ Not implemented |

**Element: Rendezvous Server (External entity)**

| STRIDE | Analysis | Mitigation | Status |
|---|---|---|---|
| **S** | Identity assumed, not authenticated (**T2**) | Authenticate RV via TLS with real CA / pinned cert | ⛔ Not implemented |
| **R** | Can deny issuing redirect | Log RV identity / response | ⚠️ Partial |

### DF5 — Client ↔ Owner Onboarding Server (TB1)

**Element: `fdo-client.efi` (Process)**

| STRIDE | Analysis | Mitigation | Status |
|---|---|---|---|
| **S** | Transport trust depends on placeholder CA (**T2**) — but owner identity is OV-verified | Provision real CA; maintain OV-chain verification | ⚠️ Partial |
| **T** | Acts on OV/`ProveOVHdr`/`SetupDevice`; downgrade + weak transport enable tampering (**T2/T4**) | Restore SHA-384; rely on OV-chain verification | ⚠️ Partial |
| **R** | Limited device-side audit of owner key used (**T11**) | Log owner key identity | ⚠️ Partial |
| **I** | Session secrets not zeroized (**T13**) | Zeroize secrets | ⚠️ Partial |
| **D** | TO2 failure aborts onboarding | Graceful failure handling | ⚠️ Accepted (lab) |
| **E** | Processes owner-driven **ServiceInfo** incl. reboot / privileged ops (**T8**) | Keep destructive modules disabled; allow-list actions | ⚠️ Partial |

**Element: TO2 exchange (Data flow)**

| STRIDE | Analysis | Mitigation | Status |
|---|---|---|---|
| **T** | OV/header/setup integrity depends on crypto; downgrade enables tampering (**T2/T4**) | Restore SHA-384/ECDH-384; OV-chain as primary integrity control | ⚠️ Partial |
| **I** | ServiceInfo/owner data observable on weak transport | Enforce HTTPS with real anchor | ⚠️ Partial |
| **D** | Failure mid-exchange aborts onboarding | Graceful handling | ⚠️ Accepted (lab) |

**Element: Owner Onboarding Server (External entity)**

| STRIDE | Analysis | Mitigation | Status |
|---|---|---|---|
| **S** | Authenticated via **ownership-voucher chain** — spoofing mitigated by design | Maintain OV-chain verification | ✅ Mitigated (OV) |
| **R** | Limited device-side record of owner actions (**T11**) | Log owner key used | ⚠️ Partial |

### DF6 — Client → UEFI Variables / Device Credential (TB2)

**Element: `fdo-client.efi` (Process)**

| STRIDE | Analysis | Mitigation | Status |
|---|---|---|---|
| **S** | Acts on onboarding identity/state it cannot strongly assert | Tie state to TPM/authenticated variable | ⚠️ Partial |
| **T** | Relies on `OnboardingPerformed`/`is_active()` it cannot protect (**T9**) | Authenticated/TPM-bound state | ⛔ Not implemented |
| **R** | No tamper-evident record of state transitions (**T11**) | Log state transitions | ⚠️ Partial |
| **I** | Reads placeholder/empty CA data (**T2**); handles credential secrets (**T5**) | Reject all-zero CA blob; seal credential | ⚠️ Partial |
| **D** | Cleared CA store / state blocks or forces onboarding (**T9**) | Fail closed if CA store empty in prod | ⚠️ Partial |
| **E** | State tampering could re-trigger privileged onboarding (**T9**) | Authenticated state; minimize attributes | ⚠️ Partial |

**Element: Read/write state & CA store (Data flow)**

| STRIDE | Analysis | Mitigation | Status |
|---|---|---|---|
| **T** | Marker in OS-writable variable → force/block re-onboarding (**T9**) | Authenticated variables; integrity-check state | ⛔ Not implemented |
| **I** | Reads placeholder/empty CA data (**T2**) | Reject all-zero CA blob | ⚠️ Partial |
| **D** | Cleared state/CA disrupts onboarding (**T9**) | Fail closed in prod | ⚠️ Partial |

**Element: UEFI Variables / Device Credential (Data store)**

| STRIDE | Analysis | Mitigation | Status |
|---|---|---|---|
| **T** | `RUNTIME_ACCESS` variable OS-writable (**T9**) | Authenticated variables / TPM NV; minimize attributes | ⛔ Not implemented |
| **I** | Credential confidentiality at rest (**T5**) | Seal/encrypt credential | ⚠️ Partial |
| **D** | Variable wipe blocks/forces onboarding (**T9**) | Integrity-check; fail closed | ⚠️ Partial |
| **R** | No tamper-evident record (log/audit store) (**T11**) | Log state transitions | ⚠️ Partial |

### DF7 — Client ↔ HTTPS OS Image Server (TB1) — *disabled in code*

**Element: `fdo-client.efi` (Process)**

| STRIDE | Analysis | Mitigation | Status |
|---|---|---|---|
| **S** | Would trust image server with empty CA store (**T2**) | Provision real CA / pin server cert | ⛔ Not implemented (disabled) |
| **T** | Would **boot an ISO with no signature/measured-boot check** (RCE-class) (**T3**) | Verify signature / enforce Secure Boot before exec | ⛔ Not implemented (disabled) |
| **R** | No record of image fetched/booted | Log image identity/hash | ⛔ Not implemented (disabled) |
| **I** | Image/credential handling over weak transport | Require HTTPS + real CA | ⛔ Not implemented (disabled) |
| **D** | Image fetch failure blocks boot | Bounded retry; fallback | ⛔ Not implemented (disabled) |
| **E** | Unsigned image at pre-OS privilege → full code execution (**T3**) | Signature/Secure Boot enforcement; measure into PCRs | ⛔ Not implemented (disabled) |

**Element: OS image fetch+boot (Data flow)**

| STRIDE | Analysis | Mitigation | Status |
|---|---|---|---|
| **T** | Unsigned image validated only by placeholder CA (**T2+T3**) | Require signed images + real CA | ⛔ Not implemented (disabled) |
| **I** | Image transferred over weak/validated-by-placeholder transport (**T2**) | HTTPS + real anchor | ⛔ Not implemented (disabled) |
| **D** | Interrupted fetch blocks boot | Bounded retry | ⛔ Not implemented (disabled) |

**Element: HTTPS OS Image Server (External entity)**

| STRIDE | Analysis | Mitigation | Status |
|---|---|---|---|
| **S** | Identity unverified if CA store empty (**T2**) | Provision real CA / pin server cert | ⛔ Not implemented (disabled) |
| **R** | Can deny serving a given image | Log served image identity/hash | ⛔ Not implemented (disabled) |

### DF8 — Client ↔ TPM 2.0 (TB3) — *sign TO1/TO2, verify OV HMAC*

> Applies when the device credential uses the **TPM backend** (`get_signer()` / `verify_hmac()` route to
> the TPM via `Tpm2*` FFI). With the `Plain` backend these operations run in software and instead fall
> under **T5** (plaintext key at rest). Evidence: `client/src/main.rs` — `verify_hmac(...)` in
> `perform_hellodevice`; `get_signer()` in `perform_hellorv` (TO1 `ProveToRV`) and `perform_provedevice`
> (TO2 `ProveDevice`).

**Element: `fdo-client.efi` (Process)**

| STRIDE | Analysis | Mitigation | Status |
|---|---|---|---|
| **S** | Trusts the FFI/TPM path; no caller authentication modeled | Validate TPM command/response handling | ⚠️ Accepted (lab) |
| **T** | Uses signing/HMAC keys created with empty userAuth / no PCR policy → key use is unbound (**T7**) | Bind credential keys to PCR/auth policy; verify key-use session | ⛔ Not implemented |
| **R** | No attestable record of which key signed TO1/TO2 or verified the OV HMAC (**T11**) | Log key/handle identity used for sign/verify | ⚠️ Partial |
| **I** | Marshals HMAC / signature buffers across FFI; transient secrets not zeroized (**T13**) | Keep material in TPM; zeroize transient buffers | ⚠️ Partial |
| **D** | TPM error/lockout during sign/verify aborts TO1/TO2 onboarding | Handle TPM errors without leaking secrets; bounded retry | ⚠️ Partial |
| **E** | Unbound key use → other boot-env code could invoke the same keys (**T7**) | Enforce auth/PCR-bound key-use policy | ⛔ Not implemented |

**Element: TPM sign/verify (Data flow)**

| STRIDE | Analysis | Mitigation | Status |
|---|---|---|---|
| **T** | Key use unbound → effectively tamperable trust assumption for sign/verify (**T7**) | Enforce policy/auth session on key use | ⛔ Not implemented |
| **I** | HMAC/signature material and intermediate values cross FFI in clear (**T13**) | Keep operations in TPM; zeroize transient buffers | ⚠️ Partial |
| **D** | TPM unavailable/lockout blocks sign/verify → onboarding stalls | Graceful error handling; bounded retry | ⚠️ Partial |

**Element: TPM 2.0 (Process with shielded key storage)**

| STRIDE | Analysis | Mitigation | Status |
|---|---|---|---|
| **S** | Relies on genuine TPM; no spoof detection modeled | Use platform-provisioned TPM; verify presence | ⚠️ Accepted (lab) |
| **T** | Sign/verify policy enforcement unjustified under empty auth (**T7**) | PCR-sealed / auth-bound credential keys | ⛔ Not implemented |
| **R** | No attestable record of sign/verify operations | Use TPM logs/attestation where available | ⚠️ Partial |
| **I** | Policy gap weakens confidentiality of credential keys used for onboarding (**T7**) | Bind key use to firmware state | ⚠️ Partial |
| **D** | TPM exhaustion/lockout halts onboarding sign/verify | Handle lockout; backoff | ⚠️ Accepted (lab) |
| **E** | Empty-auth keys → unauthorized sign/verify by other code (**T7**) | Auth/PCR-bound key policy | ⛔ Not implemented |

---

## 5. Per-flow STRIDE matrix

Cells list the finding IDs (see §6) raised for that flow under each STRIDE category.
`—` = none identified at that level for the sample (the category was still analyzed per element).

| Flow | S | T | R | I | D | E |
|---|---|---|---|---|---|---|
| **DF1** Mfg DI/DIUN | T1 | T1, T4 | T11 | T13 | (avail) | — |
| **DF2** TPM keys | — | T7 | — | T13 | (avail) | T7 |
| **DF3** Persist credential | — | T5 | T11 | T5 | — | — |
| **DF4** TO1 | T2 | T2, T4 | T11 | T13 | T10 | — |
| **DF5** TO2 | T2 / *OV-auth* | T2, T4 | T11 | T13 | — | T8 |
| **DF6** State + CA store | — | T9 | T11 | T2, T5 | — | — |
| **DF7** OS image *(disabled)* | T2 | T2, T3 | — | T3 | — | — |
| **DF8** TPM sign/verify | — | T7 | T11 | T13 | (avail) | T7 |
| **TB4** Supply chain *(no flow)* | — | T12 | — | — | — | — |

*OV-auth: the Owner server in DF5 is authenticated via the ownership-voucher chain, so spoofing is mitigated by design.*

---

## 6. Consolidated findings (T1–T13)

Severity is qualitative for this sample.

### Critical / High
| # | STRIDE | Finding | Evidence | Mitigation |
|---|---|---|---|---|
| **T1** | Spoofing / Tampering | DIUN accepts **any** certificate chain → manufacturing-server impersonation / MITM. | `manufacturing-client/src/main.rs` L277–324, L372–385 | Implement `Hash`/`Certs` DIUN modes; remove `insecure_diun` from production builds. |
| **T2** | Tampering / Info Disclosure | TLS CA trust store is **all-zero placeholders**; cleared and bypassed when unprovisioned; HTTP allowed. | `client/src/main.rs` L146–270 | Provision real DER CA certs; require HTTPS; fail closed when trust store empty. |
| **T3** | Tampering (RCE-class) | OS image fetched and booted with **no signature / measured-boot check** (code currently disabled). | `client/src/main.rs` L1331–1364, L1603–1633 | Verify signature / enforce Secure Boot before exec; keep disabled until hardened. |
| **T4** | Tampering | Deliberate **crypto downgrade** to SHA-256 / ECDH-256 / HMAC-SHA256 vs upstream SHA-384/ECDH-384. | `manufacturing-client/src/main.rs` L337, L471, L1032; `client/src/main.rs` L431–432, L1143–1146 | Restore SHA-384 variants; make algorithm choice policy-driven. |

### Medium
| # | STRIDE | Finding | Evidence | Mitigation |
|---|---|---|---|---|
| **T5** | Information Disclosure | Device credential **private key + HMAC secret stored in plaintext** (`KeyStorage::Plain`). When this backend is used, TO1/TO2 signing and OV-HMAC verification (DF8) run in software rather than the TPM. | `manufacturing-client/src/main.rs` L957–1026 | Prefer TPM backend; seal/encrypt credential; restrict variable attributes. |
| **T6** | Spoofing | **Hard-coded placeholder** device identifiers (`"0000001"`, `00:aa:bb:cc:dd:ee`). | `manufacturing-client/src/main.rs` L605–627 | Read real serial / MAC from UEFI services. |
| **T7** | Tampering / EoP | TPM keys created with **empty userAuth** and no PCR policy. **Blast radius includes the onboarding client**: `fdo-client.efi` uses these keys to sign TO1/TO2 and verify the OV HMAC (DF8), so unbound key use affects onboarding, not just manufacturing. | `manufacturing-client/src/main.rs` L693–732, L957–1003; `client/src/main.rs` (`verify_hmac` / `get_signer`) | Bind keys to PCR policy / auth value; enforce key-use session on the onboarding path too. |
| **T8** | Elevation of Privilege | Owner-driven **ServiceInfo** can request reboot (and, upstream, privileged actions). | `client/src/main.rs` L1636–1639; `serviceinfo.rs` L472–784 | Keep destructive modules disabled; constrain/allow-list actions. |
| **T9** | Tampering | Onboarding state in **OS-writable** UEFI variable → force / block re-onboarding (DoS). | `client/src/main.rs` L121–127, L275–302 | Authenticated variables or TPM-bound state; minimize attribute scope. |

### Low / informational
| # | STRIDE | Finding | Evidence | Mitigation |
|---|---|---|---|---|
| **T10** | Denial of Service | Unbounded TO1/TO2 retry loop; device may never proceed. | `client/src/main.rs` L1510–1597 | Add max-retry / backoff bound. |
| **T11** | Repudiation | No tamper-evident audit of onboarding decisions (serial/`log` only), including which TPM key signed/verified during DF8. | both binaries (`log::*`) | Forward security-relevant events to an attestable log if required. |
| **T12** | Tampering (supply chain) | Crypto/other dependencies could track unintended upstream revisions if git submodules are not pinned. | `.gitmodules`; `cgmanifest.json` | ✅ **Mitigated** — submodule commits are pinned and tracked in `cgmanifest.json`. |
| **T13** | Information Disclosure | Secret buffers (keys / HMAC / session keys) **not zeroized** on drop, including HMAC/signature material marshaled across the TPM FFI in DF8. | `manufacturing-client/src/main.rs` L646–655 | Zeroize secret buffers on drop. |

---

## 7. Notes and conventions

- **Methodology:** This model uses Microsoft's **STRIDE per Element** approach — for every interaction,
  STRIDE is applied to **each of the three elements** (source, data flow, target), and each element is
  evaluated against **all** categories applicable to its type. This keeps the analysis **consistent
  across all flows**: no flow silently omits a category that applies to one of its elements.
- **TPM used by both clients:** the TPM (TB3) is crossed by the **manufacturing** client for key
  creation (DF2) **and** by the **onboarding** client (`fdo-client.efi`) for signing TO1/TO2 and
  verifying the OV HMAC (DF8). DF8 is active when the **TPM credential backend** is selected; with the
  `Plain` backend those operations run in software and fall under **T5**.
- **`n/a` vs `—`:** A category marked `n/a` does not apply to that element *type* (e.g., E does not
  apply to a data flow). A `—` in the §5 matrix means the category was analyzed but raised no distinct
  finding for the sample.
- **Counting:** 7 active interactions × 3 elements = **21 element-analyses**, plus **3** for the
  disabled DF7 and **1** standalone TB4 finding (T12). Request/response pairs between the same two
  endpoints across the same boundary are treated as a **single interaction**.
- **Disabled path:** DF7 (OS-image fetch+boot) exists via FFI but is commented out in code; it is
  documented for completeness and its threats are tracked as not-yet-active.
- **Genuine control:** the Owner server (DF5) **is** authenticated via the ownership-voucher chain,
  so spoofing there is mitigated by design — a useful contrast to the unauthenticated
  Manufacturing (DF1) and Rendezvous (DF4) cases.
- **TB4 has no runtime flow:** supply-chain trust (T12) is a lifecycle concern and is intentionally
  *not* modeled as a DFD interaction.
- **Element-level findings:** several findings (**T5, T7, T9, T13**) attach primarily to **processes
  and data stores**, not flows — which is exactly why per-element analysis (rather than flow-only
  analysis) is used here. DF8 specifically broadens **T7/T13** to the onboarding client.

---

## 8. References

- [Microsoft Threat Modeling Tool](https://learn.microsoft.com/en-us/azure/security/develop/threat-modeling-tool)
- [STRIDE Methodology — Threat Modeling Tool](https://learn.microsoft.com/en-us/azure/security/develop/threat-modeling-tool-threats)
- [`fdo-uefi-dfd.md`](./fdo-uefi-dfd.md) — DFD, element inventory, and trust boundaries

> **Disclaimer:** This threat model documents a **sample/educational** codebase that has received
> **lightweight security review** (e.g., code scanning and threat modeling) but **not** the depth of
> review, hardening, or validation expected of production software. It is provided to illustrate
> threat-modeling methodology and to flag the intentional "dev/lab only" constructs that must be
> remediated before any production use.