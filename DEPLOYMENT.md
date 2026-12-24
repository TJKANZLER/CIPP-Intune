# CIPP Intune deployment and support runbook

This runbook is the operational entry point for deploying the templates in this
repository. It is written for Shoothill technicians who understand Microsoft
Intune but may not have followed the design conversations that produced the
baseline.

Importing a template only saves policy content in CIPP. It does **not** create a
live Intune policy or assign anything. A CIPP Standards run creates or updates
the live policy and applies the configured assignment.

## Safety rules

- Use a static pilot group before any production group.
- Keep configuration and compliance in separate CIPP Standards templates.
- Keep the Standards schedule disabled during the pilot and use **Run Now** only
  after reviewing the saved template and assignment.
- Enable configuration first. Deploy compliance only after configuration is
  successful on real hardware.
- Review Conditional Access before compliance. A compliant-device requirement
  can turn a policy problem into a user lockout.
- Never target All users or All devices during the pilot.
- Never put Wi-Fi keys, Apple token files, certificates, private keys, Temporary
  Access Passes, enrollment tokens or customer secrets in this repository.
- Do not force-push or replace a same-named live policy whose purpose and
  assignments have not been established.

## 1. Validate the source

From the repository root:

```bash
python3 validate.py --refresh
pwsh ./Import-CippIntuneTemplates.ps1
git status --short
```

The validator must finish with `All policies valid.` and report 20 manifest
entries with no orphans. The PowerShell command is a dry run; it shows what CIPP
would receive without creating templates. Investigate every validation or Graph
error rather than retrying with speculative payload changes.

## 2. Add or refresh the CIPP community repository

1. Open **CIPP > Tools > Catalog**. This is the Community Repositories page; the
   menu entry is named Catalog in the CIPP version checked on 2026-12-24.
2. Add or refresh the approved repository containing this project.
3. Open the Intune policy catalog and select **Browse Catalog**.
4. Import only the required files for the platform and wave listed in
   [POLICY-GUIDE.md](POLICY-GUIDE.md).
5. A catalog entry is normally shown by filename, such as
   `33-ios-supervised-device-restrictions`. After import, CIPP shows the saved
   template by its display name, such as
   `Baseline - iOS/iPadOS (Supervised) - Device Restrictions`.

Pick one import path for a CIPP instance and keep to it. The three paths do not
behave the same way:

- **Browse Catalog** (this procedure) imports the files you select, when you
  select them. CIPP records the repository and path, so importing the same file
  again after it has changed updates the saved template in place.
- **Template Library** is not another view of the catalog. It is a scheduled
  sync. Set up on this repository it imports every policy file in the selected
  branch (all 20, not one platform or wave) and repeats every 7 days; CIPP's own
  warning is "Enabling this feature will overwrite templates with the same
  name." It leaves templates imported from Browse Catalog alone: CIPP skips them
  as imported manually. Do not create a Template Library for this repository
  unless that automatic, all-policies behaviour is intended.
- The **bulk-import script** below saves templates with no record of the
  repository. If the same file is later imported from Browse Catalog, CIPP does
  not recognise the script-created copy and saves a second template with the
  same name.

If a template has changed upstream, re-import it once by the path used
originally and confirm there is exactly one saved copy.

The command-line alternative is:

```powershell
# Dry run
./Import-CippIntuneTemplates.ps1

# Create missing saved templates
./Import-CippIntuneTemplates.ps1 -Execute

# Import selected files only
./Import-CippIntuneTemplates.ps1 -Execute -Only @(
  '33-ios-supervised-device-restrictions.json',
  '34-ios-managed-software-updates.json'
)
```

The bulk importer intentionally refuses ambiguous duplicates. Use
`-ExistingAction Skip` only to resume a reviewed partial import.

## 3. Set tenant prerequisites and variables

Create the tenant-scoped CIPP variables before adding a dependent template to a
Standard. Values must come from the customer's supported estate and live Intune
objects; do not guess them.

**An unset variable is not caught by CIPP.** CIPP replaces a `%token%` only when
a custom variable of that name exists for the tenant or globally. A token with
no variable stays in the policy as literal text. CIPP's own template check
describes these as variables that "do not resolve ... and would deploy
literally" and raises it only as a warning; the Standards deployment code
replaces variables and has no check for ones left over (CIPP source as read on
2026-12-24). The result would be, for example, a Factory Reset Protection
account of `%androidfrprecoveryaccount%` or a minimum OS version of
`%iosminimumosversion%` sent to Intune. Whether Intune then rejects or stores
that text has not been tested here. Step 5 therefore makes the variable check
mandatory before every first run.

These are all the CIPP variables the templates use. The list was produced by
scanning every policy file for `%name%` tokens:

| Variable | Template that uses it | Field it fills |
|---|---|---|
| `androidminimumosversion` | `02-compliance-android-fully-managed.json` | `osMinimumVersion` |
| `androidminimumsecuritypatchlevel` | `02-compliance-android-fully-managed.json` | `minAndroidSecurityPatchLevel` |
| `androidcompliancenotificationtemplateid` | `02-compliance-android-fully-managed.json` | `notificationTemplateId` of the 24-hour notification action |
| `androidfrprecoveryaccount` | `30-android-device-restrictions.json` | `factoryResetDeviceAdministratorEmails` |
| `androidwallpaperurl` | `31-android-launcher-branding.json` | `microsoftLauncherCustomWallpaperImageUrl` |
| `androidedgeappid` | `IntuneTemplate/32-android-edge-browser.json` | `targetedMobileApps` |
| `iosminimumosversion` | `03-compliance-ios.json` | `osMinimumVersion` |
| `ioscompliancenotificationtemplateid` | `03-compliance-ios.json` | `notificationTemplateId` of the 24-hour notification action |

No other template uses a CIPP variable. `13-win-sc-firewall.json` contains
`%SystemRoot%` in its three firewall log paths; that is a Windows environment
variable which must reach the device unchanged. Do not create a CIPP variable
with that name.

To regenerate the list after a repository change:

```bash
grep -rhoE '%[A-Za-z0-9_.()-]+%' --include='*.json' --exclude-dir=.schema-cache . | sort -u
```

`validate.py` fails if a policy file uses a token that is not on its allowlist,
so this table and the allowlist change together.

The Windows and macOS compliance files contain no OS version or build floor and
have no variable for one; those two policies do not check the OS version. If the
customer needs a floor, add it to a client-specific copy of the file. Android also requires Managed Google Play, Microsoft Launcher and Edge as
app prerequisites. Apple requires healthy APNs, Automated Device Enrollment and
Apps and Books connections before a real ADE enrollment can succeed.

Use the read-only bootstrap plan before applying tenant-specific mobile objects:

```powershell
./automation/Invoke-AndroidFullyManagedTenant.ps1 -ConfigPath /secure/path/android.json
./automation/Invoke-IosCorporateTenant.ps1 -ConfigPath /secure/path/ios.json
```

Keep populated tenant configuration files outside this repository. See
[automation/README.md](automation/README.md) for the supported `-Apply` workflow.

## 4. Create CIPP Standards templates

Create one manual Standard for configuration and a separate one for compliance.
A separate configuration Standard per platform makes the assignment and rollback
boundary easy to understand.

For each configuration policy:

1. Open **CIPP > Standards & Drift > Add Standards Template**.
2. Give it a clear tenant and platform name, for example
   `Customer - iOS Pilot - Configuration`.
3. Select only the intended tenant.
4. Enable **Do not run on schedule**.
5. Select **Add Standard to Template** and add **Intune Template**.
6. Expand the Intune Template card. Use its refresh button if the saved-template
   list is stale.
7. Choose the saved template by display name. Do not search for the policy name
   in the Add Standard catalog; the catalog item is named **Intune Template**.
8. Select **Report** and **Remediate**.
9. Set Assignment to **Custom Group** and select the static pilot group.
10. Enable **Verify assignments**.
11. Add another Intune Template card for each policy in the same configuration
    wave, then save.

Create the compliance Standard in the same way, but include only the platform's
compliance policy. Leave it manual and do not run it yet.

Recommended mobile split:

| Standard | Saved templates |
|---|---|
| Android Configuration | Device Restrictions; Launcher and Branding; Microsoft Edge |
| Android Compliance | Android Enterprise Fully Managed Compliance only |
| iOS Configuration | Supervised Device Restrictions; Managed Software Updates |
| iOS Compliance | iOS/iPadOS Compliance only |

For Windows, keep wave 1 observation/telemetry separate from wave 2 hardening,
wave 3 compliance and wave 4 ASR enforcement. For macOS, deploy FileVault and
Gatekeeper/firewall before compliance.

## 5. Pre-run review

**Mandatory before the first run of any Standard that contains an Android or
iOS/iPadOS template:** open the tenant's Custom Variables in CIPP and confirm
that every variable listed in step 3 for the templates in that Standard exists
for this tenant (or globally) and holds the real value. Check the spelling of
each name against the table. CIPP does not stop a run for a missing variable;
it sends the `%token%` text to Intune. After the run, open the live policy in
Intune and confirm the field shows the real value and no `%`.

Before clicking **Run Now**, capture the change reference and verify:

- the correct customer tenant is the only tenant selected;
- the correct saved template is shown and is the latest imported copy;
- the assignment is exactly the pilot group, with no exclusion or broad target;
- **Verify assignments** is enabled;
- **Do not run on schedule** remains enabled;
- every tenant variable from step 3 exists and holds a real value (mandatory
  check above);
- no same-named live policy has an unexplained purpose or assignment;
- compliance and compliant-device Conditional Access are still outside the
  configuration wave;
- a rollback/export of the affected current configuration exists where needed.

For iOS, run the deep audit at every gate:

```powershell
./automation/Test-IosCorporateTenant.ps1 -ConfigPath /secure/path/ios.json
```

## 6. Run and verify configuration

1. Click **Run Now** on the configuration Standard only.
2. Wait for the CIPP job to complete and review its report/remediation result.
3. In Intune, confirm the exact live policy type, values and assignment. A green
   creation response alone is not proof that the intended settings applied.
4. Sync a real pilot device and wait for its policy status.
5. Test the platform-specific items in [POLICY-GUIDE.md](POLICY-GUIDE.md).
6. Record policy IDs, device ID/serial, result, conflicts, exceptions and test
   evidence in the customer's change or rollout record.

Do not proceed when a setting reports conflict, error or not applicable without
understanding why. Verify security-critical outcomes directly: recovery-key
escrow, actual OS version, firewall state, managed app identity, supervision and
enrollment method.

## 7. Introduce compliance

Only run the compliance Standard after the pilot device is configured, updated,
checking in and usable.

1. For Android and iOS/iPadOS, confirm the minimum OS, patch-level and
   notification-template variables. Windows and macOS compliance have no OS
   floor in these files.
2. Review the noncompliance actions and grace period. CIPP sends
   `scheduledActionsForRule` only when it creates the compliance policy. On a
   later run against an existing policy it leaves the actions unchanged, so
   change the grace period or notification on the live policy in Intune.
   The Android bootstrap is the exception: with `-Apply` it rewrites the Android
   compliance actions itself.
3. For Windows and macOS, warn users about the password rule (required, minimum
   length 8, lock after 15 minutes). For Windows, Microsoft states: "Users with
   passwords that meet the requirement are still prompted to change their
   passwords."
4. Review Conditional Access, emergency access and enrollment exclusions.
5. Click **Run Now** on the compliance Standard.
6. Confirm it is assigned only to the pilot group.
7. Observe the complete grace period and confirm Intune and Entra agree on device
   compliance before testing access controls.
8. Introduce any compliant-device Conditional Access policy in report-only first.

## 8. Expand and enable drift control

Expand one controlled group at a time. Record approval, affected devices and a
backout window. Enable a CIPP schedule only after the manual pilot and production
wave have shown that automatic remediation is safe.

When a community template changes:

1. review the repository diff and validate it;
2. refresh the community catalog;
3. re-import the changed saved template once;
4. read back the saved template and check for duplicates;
5. review the existing Standard and assignment;
6. run manually against the pilot;
7. verify the live payload and device behavior;
8. then allow the normal schedule to resume.

Refreshing the catalog only shows the new file. A saved template changes when
it is re-imported from Browse Catalog, or on the next sync if a Template
Library is set up for this repository (a Template Library does not update
templates that were imported from Browse Catalog). Neither, by itself,
remediates the tenant. The Standards run owns the live policy lifecycle.

## 9. Rollback

CIPP Standards are desired-state enforcement, not transactional deployments.
Disabling a schedule does not undo settings already applied.

If a policy causes an incident:

1. disable its Standards schedule and prevent another run;
2. remove the affected group assignment or exclude the impacted pilot only after
   identifying the exact live policy;
3. restore the recorded prior value or deploy a reviewed replacement policy;
4. sync and verify the affected device/workload;
5. document the exception, owner and review date;
6. correct the central template only if the change applies to every tenant using
   it.

Special cases:

- Never deploy ASR audit and ASR enforced together; unassign audit when moving to
  enforcement.
- Confirm BitLocker/FileVault keys are retrievable before changing encryption
  assignments.
- A device losing compliance can be blocked by Conditional Access even after a
  configuration policy is removed; check both control planes.
- Do not release an Apple device from ABM as a troubleshooting shortcut.

## 10. Support evidence

For every rollout, retain:

- customer, tenant ID, change reference and approving technician;
- repository commit and saved CIPP template ID;
- Standard name/ID, schedule state and exact assignment group;
- live Intune policy ID and concrete Graph type;
- pilot device serial/ID, check-in, result and actual tested state;
- accepted exceptions, owner and review date;
- rollback/export location;
- Apple/Google token renewal ownership where applicable.

Customer-specific identifiers and secrets belong in the approved customer system,
not in this reusable repository.
