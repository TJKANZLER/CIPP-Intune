# Changes

## 2026-12-26 — review of the app protection, filter and enrolment templates

No policy setting changed. The descriptions of the four corporate filters and
of the enrolment restriction did, so CIPP re-imports those five.

- **Compliance and filters.** Intune's default counts a device with no
  compliance policy as compliant, so a corporate filter on a compliance policy
  could let an unchecked personal device through Conditional Access.
  `DEPLOYMENT.md`, `POLICY-GUIDE.md` and the four filter descriptions now say
  to change that setting first.
- **Enrolment restriction.** Autopilot device preparation and Autopilot for
  existing devices are refused too. The guide says so, adds corporate
  identifiers as the other way to let a PC in, and says what else adding them
  changes.
- **OS floor.** Raising `iosminimumosversion` or `androidminimumosversion`
  blocks personal phones through app protection with no warning stage. The
  guide now says so where the variables are set.
- The difference between "all Microsoft apps" and Microsoft's core set is now
  in the list of deliberate differences (seven, not six).
- The import step counts all 32 templates and says where to check the filters
  and the restriction.
- `validate.py` now fails on: the other platform's OS variable; any wipe
  threshold; a weakened data, notification, encryption, screenshot or integrity
  setting on app protection; a policy body that is not stored as text, which
  CIPP cannot deploy; a changed filter or restriction description; and a stray
  JSON file in a hidden folder or with an ending such as `.JSON`.

## 2026-12-25 — assignment filters and a Windows enrolment restriction

- Added eight assignment filter templates in `AssignmentFilterTemplate/`:
  `Baseline - <platform> - Corporate devices` and `Baseline - <platform> -
  Personal devices` for Windows, iOS/iPadOS, Android Enterprise and macOS.
  Each is a single rule on the device's ownership in Intune. A device policy
  assigned with the corporate filter skips personal devices.
- Added `EnrollmentRestrictionTemplate/windows-block-personal-enrolment.json`,
  a Windows device platform restriction with personally owned devices blocked.
  It reaches a tenant assigned to nobody, and CIPP leaves its assignment alone
  afterwards, so it does nothing until someone assigns it in Intune.
- `DEPLOYMENT.md` has how to add and use both, the ownership check to make
  before relying on a corporate filter, and the warning that the restriction
  also refuses a PC joined to Entra ID without Autopilot.
- `validate.py` pins every value of the nine files and fails on any JSON file
  it does not know, because CIPP imports every JSON file in the repository.
- All nine are stored in CIPP's own template format with fixed IDs. Checked by
  running CIPP 11.6.1's own Baselines code on them offline. Not yet deployed to
  a tenant.

## 2026-12-25 — app protection for phones and tablets

- Added `IntuneTemplate/40-ios-app-protection.json` and
  `IntuneTemplate/41-android-app-protection.json` (23 policies now). They
  protect work data in Microsoft apps on any iPhone, iPad or Android device,
  enrolled or personal, and are what a Conditional Access policy that requires
  app protection depends on.
- Built on Microsoft's Level 2 enterprise enhanced data protection, with six
  deliberate differences listed in `POLICY-GUIDE.md`. They cover all Microsoft
  apps on all device types, never wipe on a failed check, and take the OS floor
  from the same `iosminimumosversion` and `androidminimumosversion` variables
  as the compliance policies.
- Both files are stored in CIPP's own template format with a fixed ID, like the
  Android Edge policy, so CIPP does not have to work out the type.
- `validate.py` now checks both against Microsoft's Graph schema and against a
  required posture, and checks that the two platforms agree on every shared
  setting. `manifest.cipp` accepts the `AppProtection` type.
- Corrected stale counts in the README and deployment guide left from when
  `05` was added.
- Checked with `validate.py --refresh` and with CIPP's own template check from
  the 11.6.0 and 11.6.1 source: no errors or warnings. Not yet deployed to a
  tenant.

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
