# Notes

This repository provides sample and reference code for informational and demonstration purposes only. The code has not been security reviewed, hardened, or validated as Microsoft production software, and it does not meet Microsoft production readiness, reliability, or supportability standards. This code is **not intended for production use**. Microsoft makes no warranties, express or implied, regarding the suitability of this code for any purpose.

# uefi-fdo-sample

This repository integrates multiple open source projects to demonstrate a UEFI‑based FIDO Device Onboarding (FDO) client implementation.
The open source components are located in third_party directory.

# Microsoft Open Source Code of Conduct

This project has adopted the [Microsoft Open Source Code of Conduct](https://opensource.microsoft.com/codeofconduct/).

See [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) for more information.

# Trademarks

This project may contain trademarks or logos for projects, products, or services. Authorized use of Microsoft trademarks or logos is subject to and must follow [Microsoft’s Trademark & Brand Guidelines](https://www.microsoft.com/en-us/legal/intellectualproperty/trademarks/). Use of Microsoft trademarks or logos in modified versions of this project must not cause confusion or imply Microsoft sponsorship. Any use of third-party trademarks or logos are subject to those third-party’s policies.

# Security reporting instructions

This project has adopted the [Microsoft security reporting instructions](https://docs.opensource.microsoft.com/releasing/securing-content/reporting-security-issues).

See [SECURITY.md](SECURITY.md) for more information.

# Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for more information.

# Generating third-party notices

The Azure DevOps buddy pipeline in `.pipelines/uefi-fdo-sample-build-buddy.yml` runs Component Governance detection and then uses the NOTICE build task to generate `NOTICE.txt` in the OneBranch output artifact, alongside `cg-summary.txt`. The generated file can be reviewed before updating the checked-in `NOTICE.txt`; the pipeline does not update it automatically.

# Instructions to set up a self-hosted runner and start a code build
1. Set up a virtual machine using Hyper-V and install Windows Server in the virtual machine.

2. To create a VM, see [Create a virtual machine in Hyper-V](https://learn.microsoft.com/en-us/windows-server/virtualization/hyper-v/get-started/create-a-virtual-machine-in-hyper-v?tabs=hyper-v-manager) for details.
   - Settings:
     - Generation 2
     - Memory 8 GB
     - Hard Drive 200 GB

3. Installing Docker in Windows VM
   - Invoke-WebRequest -UseBasicParsing "https://raw.githubusercontent.com/microsoft/Windows-Containers/Main/helpful_tools/Install-DockerCE/install-docker-ce.ps1" -OutFile install-docker-ce.ps1
   - Review install-docker-ce.ps1 before executing it.
   - .\install-docker-ce.ps1

4. Enable required Windows Containers feature.
   - Run PowerShell as Administrator.
   - Run the following command in PowerShell:
     - Enable-WindowsOptionalFeature -Online -FeatureName Containers -All
   - Restart virtual machine

5. Register the self-hosted runner with GitHub
   - Go to https://github.com/microsoft/uefi-fdo-sample repo
   - Click Settings->Actions->Runners
   - Click New self-hosted runner
     - Select:
       - OS: Windows
       - Architecture: x64

     - GitHub shows commands to download/configure/start the runner. Run these commands in the Windows VM.

6. Start a code build
   - Change the following settings
     - Replace MANUFACTURING_SERVER_URL with a valid FDO manufacturing server URL in third_party/fido-device-onboard-rs/manufacturing-client/src/main.rs.
     - When HTTPS URL is used:
       - Update FDO_RV_CA_CERT, FDO_ONBOARD_CA_CERT, HTTPS_SERVER_CA_CERT certificates in third_party/fido-device-onboard-rs/client-linuxapp/src/main.rs.
        - Replace PROVISION_OS_HTTPS_SERVER with a valid HTTPS server URL in third_party/fido-device-onboard-rs/client-linuxapp/src/main.rs if you need to download provision OS ISO image.
       - Enable the booting OS image code in third_party/fido-device-onboard-rs/client-linuxapp/src/main.rs if you want to boot a provision OS.
     - Uncomment one cfg in third_party/uefi-rs/.cargo/config.toml.

   - Start a runner in Windows VM
     ```powershell
     cd C:\actions-runner
     .\run.cmd
     ```
   - Go go https://github.com/microsoft/uefi-fdo-sample
   - Click Actions
   - Click Build FDO UEFI EFI Binaries on top-left corner.
   - Click Run workflow on the right.

---

_This repository is intended as an example or learning tool._
