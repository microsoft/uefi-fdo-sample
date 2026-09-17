<!-- Version 1 -->
# UEFI FDO Sample — Data Flow Diagram (DFD)

> **Version:** 1
> **Scope:** the two UEFI applications produced by this repository:
> - `fdo-manufacturing-client.efi` — Device Initialize (DI) + DIUN
> - `fdo-client.efi` — Onboarding (TO1 + TO2 + ServiceInfo)
>
> ⚠️ **Sample / educational model.** This code has received **lightweight security review**
> (e.g., code scanning and threat modeling) but **not** the depth of review, hardening, or
> validation expected of production software. This DFD and the accompanying
> [threat model](./fdo-uefi-threat-model.md) are illustrative, not a production assurance artifact.

---

## 1. DFD Standard Overview

The diagram below uses the following element conventions. Shapes are chosen to match what Mermaid
renders; element **type is also encoded by color** (external = red, process = blue, data store = amber)
so each type is distinguishable even where shapes are similar.

| Element Type | Symbol | Description |
|---|---|---|
| External Entity (EE) | Rectangle | Actor or system outside the trust boundary |
| Process (P) | Rounded box | Code that transforms or processes data |
| Data Store (DS) | Cylinder / open store | Persistent data storage |
| Data Flow (DF) | Arrow | Communication between elements |
| Trust Boundary (TB) | Dashed / shaded box | Separates areas of different trust levels |

> ℹ️ **Shape note.** Mermaid flowcharts have no native "parallel lines" data-store glyph; the
> **cylinder** is used as the conventional data-store symbol. External entities use a plain
> **rectangle** and processes a **rounded box**, so all three element types are visually distinct.

**STRIDE Categories**:

| Category | Affects | Description |
|---|---|---|
| **S**poofing | Process, External | Pretending to be something/someone else |
| **T**ampering | Process, Data Store, Flow | Unauthorized data modification |
| **R**epudiation | Process, Data Store, External | Denying an action occurred |
| **I**nformation Disclosure | Process, Data Store, Flow | Unauthorized data exposure |
| **D**enial of Service | Process, Data Store, Flow | Degrading or denying service availability |
| **E**levation of Privilege | Process | Gaining unauthorized capabilities |

---

## 2. Diagram

```mermaid
flowchart LR
    %% ============ External Entities (RECTANGLE) ============
    MFG["Manufacturing Server<br/>http://invalid.mfg.server.com<br/>(HTTP)"]
    RV["Rendezvous Server<br/>HTTP/HTTPS"]
    OWN["Owner Onboarding Server<br/>HTTP/HTTPS"]
    OSIMG["HTTPS OS Image Server<br/>https://invalid.server.com<br/>(currently disabled)"]

    %% ============ Processes (ROUNDED BOX) ============
    MC("fdo-manufacturing-client.efi<br/>(DI + DIUN)")
    LC("fdo-client.efi<br/>(TO1 + TO2 + ServiceInfo)")
    TPM("TPM 2.0<br/>(EDK II Tpm2* FFI)")

    %% ============ Data Stores (CYLINDER) ============
    VARS[("UEFI Variables<br/>cred / OnboardingPerformed / TlsCaCertificate")]
    ESP[("EFI System Partition<br/>\fdo_config\...")]
    CRED[("Device Credential<br/>sign key + HMAC secret + GUID + RV info")]

    %% ============ DF1: DI/DIUN (TB1) ============
    MC -->|"DF1: DIUN Connect / DI AppStart / ProvideKey / SetHMAC"| MFG
    MFG -->|"DF1: Accept (cert chain, key params) / SetCredentials / Done"| MC

    %% ============ DF2: TPM key creation (TB3) ============
    MC -->|"DF2: create primary/child keys (empty auth)"| TPM

    %% ============ DF3: Credential persistence (TB2) ============
    MC -->|"DF3: save_to_credential (Plain or Tpm)"| CRED
    CRED -.->|"persisted to"| VARS
    CRED -.->|"persisted to (uefi_filesystem)"| ESP

    %% ============ DF4: TO1 (TB1) ============
    LC -->|"DF4: HelloRV / ProveToRV"| RV
    RV -->|"DF4: HelloRVAck / RVRedirect (signed to1d)"| LC

    %% ============ DF5: TO2 (TB1) ============
    LC -->|"DF5: HelloDevice / GetOVNextEntry / ProveDevice / ServiceInfo / Done"| OWN
    OWN -->|"DF5: ProveOVHdr / OVNextEntry / SetupDevice / OwnerServiceInfo (reboot) / Done2"| LC

    %% ============ DF6: Onboarding state + CA store (TB2) ============
    LC -->|"DF6: read/verify HMAC, read RV info"| CRED
    LC -->|"DF6: set OnboardingPerformed / deactivate cred / read TlsCaCertificate"| VARS

    %% ============ DF7: OS image (TB1) - disabled in code ============
    LC -.->|"DF7: HttpBootFetch (disabled)"| OSIMG
    OSIMG -.->|"DF7: ISO image (no signature check shown)"| LC

    %% ============ DF8: TPM sign/verify by client (TB3) ============
    LC -->|"DF8: sign TO1/TO2 (ProveToRV/ProveDevice) / verify OV HMAC<br/>(TPM credential backend)"| TPM

    %% ============ Trust boundaries (DASHED / SHADED box) ============
    subgraph TB1["TB1 — Network boundary"]
        MFG
        RV
        OWN
        OSIMG
    end

    subgraph DEVICE["UEFI Boot Services Environment (device)"]
        MC
        LC
        subgraph TB3["TB3 — TPM boundary"]
            TPM
        end
        subgraph TB2["TB2 — Platform persistence boundary"]
            VARS
            ESP
            CRED
        end
    end

    %% ============ Trust-boundary background colors (light tints) ============
    style TB1 fill:#e3f2fd,stroke:#1565c0,stroke-width:2px,color:#000
    style TB2 fill:#fff8e1,stroke:#f9a825,stroke-width:2px,color:#000
    style TB3 fill:#e8f5e9,stroke:#2e7d32,stroke-width:2px,color:#000
    style DEVICE fill:#fafafa,stroke:#9e9e9e,stroke-width:1px,color:#000

    %% ============ Node styles (color encodes element type) ============
    classDef ext fill:#f8d7da,stroke:#b02a37,color:#000;
    classDef proc fill:#cfe2ff,stroke:#084298,color:#000;
    classDef store fill:#fff3cd,stroke:#997404,color:#000;
    class MFG,RV,OWN,OSIMG ext;
    class MC,LC,TPM proc;
    class VARS,ESP,CRED store;
```

**Legend (color encoding):** 🟥 red = External Entity · 🟦 blue = Process · 🟨 amber = Data Store ·
shaded box = Trust Boundary.

---

## 3. DFD Elements Inventory

### External Entities

| ID | Name | Description | Trust Level |
|---|---|---|---|
| EE-MFG | Manufacturing Server | `http://invalid.mfg.server.com` (placeholder), **HTTP**. Issues DI/DIUN credentials and key params. | Untrusted (unauthenticated in sample) |
| EE-RV | Rendezvous Server | From `RendezvousInfo`; HTTP/HTTPS. Returns signed `RVRedirect` / `to1d`. | Untrusted |
| EE-OWN | Owner Onboarding Server | From TO1 `RVRedirect` → TO2 addresses; HTTP/HTTPS. Authenticated via ownership-voucher chain. | Semi-trusted (OV-chain verified) |
| EE-OSIMG | HTTPS OS Image Server | `https://invalid.server.com/provision-os.iso` (code currently disabled). | Untrusted |

### Processes

| ID | Name | Description | Technology |
|---|---|---|---|
| P-MC | `fdo-manufacturing-client.efi` | Runs DI + DIUN against the manufacturing server; provisions the device credential. Crosses **TB3** (DF2). | Rust, EDK II FFI |
| P-LC | `fdo-client.efi` | Runs onboarding (TO1 with Rendezvous, TO2 with Owner) and processes ServiceInfo. **Also crosses TB3** to sign TO1/TO2 and verify the OV HMAC when the TPM credential backend is in use (DF8). | Rust, EDK II FFI |
| P-TPM | TPM 2.0 | Key creation/use via EDK II `Tpm2*` FFI. Used by **both** clients: key creation (DF2) and sign/HMAC-verify (DF8). | TPM 2.0 silicon (via FFI) |

### Data Stores

| ID | Name | Description | Technology |
|---|---|---|---|
| DS-VARS | UEFI Variables | Device credential, `OnboardingPerformed`, `TlsCaCertificate`. | UEFI variable services |
| DS-ESP | EFI System Partition (ESP) | `\fdo_config\...` when `uefi_filesystem` is enabled. | FAT filesystem on ESP |
| DS-CRED | Device Credential | Signing key, HMAC secret, GUID, RV info, manufacturer pubkey hash. | UEFI var or ESP (per backend) |

### Trust Boundaries

| ID | Name | Description |
|---|---|---|
| TB1 | Network boundary | Device ↔ Manufacturing / Rendezvous / Owner / OS-image servers. Remote peers are untrusted; identity, integrity, and confidentiality are not guaranteed. |
| TB2 | Platform persistence boundary | Apps ↔ UEFI variables / ESP. The OS or a physical attacker may read/write these stores; integrity and confidentiality at rest are not guaranteed. |
| TB3 | TPM boundary | Apps ↔ TPM silicon via the EDK II FFI. Reliance on the TPM to enforce key-use policy must be justified by key auth/policy. Crossed by **both** clients (DF2 and DF8). |
| TB4 | Build / supply chain *(not shown on DFD)* | Cargo features and git submodules decide which crypto/trust code is compiled in. Tracked as a standalone threat (T12); it has no runtime data flow. |

---

## 4. Data Flow Definitions

Following the Microsoft Threat Modeling Tool's **STRIDE per Element** analysis, each interaction is a
**data flow with its source element and target element**, and STRIDE is applied to each element
according to its type. Interactions that cross a **trust boundary** receive the most scrutiny.

Request/response pairs between the same two endpoints across the same boundary are collapsed
into a single interaction.

| # | Interaction | Source | Target | Boundary | Status |
|---|---|---|---|---|---|
| DF1 | DI/DIUN exchange | P-MC (`fdo-manufacturing-client.efi`) | EE-MFG (Manufacturing Server) | TB1 | Active |
| DF2 | Create TPM keys | P-MC (`fdo-manufacturing-client.efi`) | P-TPM (TPM 2.0) | TB3 | Active |
| DF3 | Persist device credential | P-MC (`fdo-manufacturing-client.efi`) | DS-CRED → DS-VARS / DS-ESP | TB2 | Active |
| DF4 | TO1 exchange | P-LC (`fdo-client.efi`) | EE-RV (Rendezvous Server) | TB1 | Active |
| DF5 | TO2 exchange | P-LC (`fdo-client.efi`) | EE-OWN (Owner Onboarding Server) | TB1 | Active |
| DF6 | Read/write onboarding state & CA store | P-LC (`fdo-client.efi`) | DS-VARS / DS-CRED | TB2 | Active |
| DF7 | OS image fetch+boot | P-LC (`fdo-client.efi`) | EE-OSIMG (HTTPS OS Image Server) | TB1 | **Disabled in code** |
| DF8 | TPM sign/verify (sign TO1/TO2, verify OV HMAC) | P-LC (`fdo-client.efi`) | P-TPM (TPM 2.0) | TB3 | Active *(TPM credential backend)* |

- **Active interactions: 7** → **21 element-analyses** (source + flow + target per interaction).
- **DF7** is present in the FFI/flow but commented out in code; analyzed separately.
- **DF8** applies when the device credential uses the **TPM backend**; with the `Plain` backend the
  same sign/HMAC-verify operations run in software (see **T5**) and do not cross TB3.
- **TB4** is not a runtime flow and is captured as standalone threat **T12**.

See [`threat-model.md`](./threat-model.md) for the full STRIDE-per-Element analysis and mitigations.

---

## 5. References

- [Microsoft Threat Modeling Tool](https://learn.microsoft.com/en-us/azure/security/develop/threat-modeling-tool)
- [STRIDE Methodology — Threat Modeling Tool](https://learn.microsoft.com/en-us/azure/security/develop/threat-modeling-tool-threats)
- [`threat-model.md`](./fdo-uefi-threat-model.md) — full STRIDE-per-Element analysis and mitigations