# Changes

## 2026-12-25 — deployment through Baselines

Documentation only. No policy file changed, so CIPP has nothing to re-import.

- CIPP 11.6 hides the classic Standards pages once Baselines is switched on, so
  the Standards templates the guide told you to build could no longer be
  reached. `DEPLOYMENT.md` steps 3 to 8, the README and `automation/README.md`
  now build a baseline with **Intune Template** (or **Intune Template
  Package**) and run it with **Run Baseline Now**.
- In a baseline, deploying a policy counts as a fix. The steps turn on
  **Automatically fix this when the setting drifts**; without it a run only
  reports the policy as missing.
- **Do not run on schedule** is now **Disable Scheduled Runs**, and
  **Set Schedule** is now clearing that switch.
- The warning about an unset tenant variable still holds: the Baselines
  deployment code has no check for a `%token%` left over.
- Written from CIPP's Baselines screens, documentation and source. Not yet run
  against a tenant.

## 2026-12-24 — robustness fixes

- Added `05-compliance-windows-other-antivirus.json` (21 policies now). It is
  the Windows compliance policy without the three Microsoft Defender checks,
  for PCs where a non-Microsoft antivirus is the active product. Microsoft
  documents that Defender Antivirus is disabled automatically on such a PC
  unless it is onboarded to Defender for Endpoint, so the original policy would
  mark it non-compliant. Antivirus and antispyware are still required through
  Windows Security Center. A device gets `01` or `05`, never both. Based on
  Microsoft's documentation; not yet tested on a device.
- `validate.py` now fails if the two Windows compliance policies differ in
  anything other than those three checks.
- `automation/Test-IosCorporateTenant.ps1` no longer signs in to CIPP. It read
  a locally stored CIPP API secret by default to compare saved templates. The
  audit now uses Microsoft Graph only; check saved templates on CIPP's
  **Policy Templates** page.
- `DEPLOYMENT.md`: removed a repeated line in the compliance step.

## 2026-12-24 — tidy-up

- One deployment guide. `DEPLOYMENT.md` now holds the step-by-step procedure in
  CIPP 11.6 wording, and `CIPP-QUICK-GUIDE.md` is merged into it and removed.
- The guide now imports through **Tools → Template Library**, which is how the
  templates are kept in step with this repository.
- `README.md` is a short overview. Its rollout waves, known gaps, bundle notes
  and design decisions moved to `POLICY-GUIDE.md`.
- Removed `Import-CippIntuneTemplates.ps1`. CIPP imports the repository
  itself, and a template imported by the script was saved with no link to the
  repository, so a later CIPP import created a duplicate.
- `manifest.cipp`: the Windows and macOS compliance prerequisites no longer
  ask for an OS version floor those two policies do not have.

## 2026-12-24 — review fixes

Fixes from a review of the templates, scripts and documents. Nothing here was
run against a tenant, CIPP or Graph: script changes were checked against the
Microsoft Graph beta metadata and the CIPP source, and with isolated tests of
the changed functions. Pilot before relying on them.

### Policy files

- `20-macos-sc-filevault.json`: FileVault **Defer** is now enabled (8 settings
  became 9). Microsoft requires it for FileVault to be enabled in Setup
  Assistant. Must be proven on a pilot Mac before wider assignment.
- `16-win-sc-security-hardening.json`: description text only. It no longer
  claims LSA protection, which is set by `17-win-sc-credential-guard.json`.
- No other policy file changed.

### Scripts

- iOS bootstrap and audit find the ADE token by its `tokenName`. Before this
  they could never match it, so `-Apply` always refused.
- iOS bootstrap and audit no longer read properties Graph does not have: the
  Wi-Fi key-set flag, and the model and profile status of Apple Business
  Manager device rows. A Wi-Fi key rotation used to fail its own check after
  the key had already been changed.
- iOS bootstrap: the "No changes made" message now names any groups created in
  the same run. `-ComplianceWave` is documented.
- Android bootstrap: runs in a tenant that has no objects of a kind yet; looks
  up apps among Managed Google Play apps only; reads the enrollment-time group
  result from the right object and prints Intune's error code; does not count
  an exclusion as an assignment.
- Android bootstrap: `FactoryResetRecoveryAccount` is required and validated.
  The script can no longer write an empty Factory Reset Protection account.
- `Import-CippIntuneTemplates.ps1` and the two iOS scripts declare PowerShell 7.
  Help text corrected (policy count, dry run, `-Only`, `-Prefix`).

### Tooling

- `validate.py --refresh` exits non-zero when a download fails.
- `validate.py` accepts the output of `build.py --plain`, and checks that the
  FileVault policy keeps Defer.
- `build.py` writes next to itself, has `--only FILE`, and `--plain` changes
  only the policies that have an endpoint-security template.

### Documents

- Windows and macOS compliance have no OS floor; they do require a device
  password. Both are now stated.
- CIPP deploys an unset `%variable%` as literal text. Checking variables is a
  mandatory pre-run step, with a full list in `DEPLOYMENT.md`.
- `-Prefix` renames the CIPP template only; Settings Catalog policies keep
  their own name in Intune.
- CIPP writes compliance actions only when it creates a policy.
- Template Library is a scheduled sync of every policy, not a second view of
  the catalog. Pick one import path.
- What the Android bootstrap writes onto CIPP-deployed policies.
- Credential Guard needs DMA (IOMMU) hardware; the LAPS managed account must be
  enabled; Android restrictions, ASR and firewall descriptions completed; menu
  paths and the wallpaper and app-target notes corrected.

### Known and not changed

- The Android bootstrap and CIPP both write the compliance floors and the FRP
  account; their values must be kept identical by hand.
- The iOS bootstrap refuses `-Apply` once a CIPP policy is assigned to more
  than the pilot group.
- When Intune rejects the enrollment-time group, the Android bootstrap prints
  Intune's error code and stops. It does not resolve the cause.
