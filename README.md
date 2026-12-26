# Shoothill CIPP Intune Baseline

Intune policy templates for CIPP: 23 policies. 21 are device policies for
Windows, macOS, Android Enterprise (corporate, fully managed) and iOS/iPadOS
(corporate, supervised). 2 are app protection policies for iPhone, iPad and
Android, which apply to Microsoft apps on enrolled and personal devices alike.
With them come 8 assignment filters, which tell company devices from personal
ones, and 1 enrolment restriction that stops personal Windows PCs enrolling.
CIPP imports them straight from this repository. Importing only saves the
templates in CIPP; nothing reaches a tenant until a CIPP baseline that uses
them is run.

## Policies

| File | Platform | What it does |
|---|---|---|
| `01-compliance-windows.json` | Windows | Checks Windows security and encryption health and a password rule. No minimum version. For PCs where Microsoft Defender is the antivirus. |
| `05-compliance-windows-other-antivirus.json` | Windows | The same, for PCs where another antivirus is the active product. Use one of the two, never both. |
| `02-compliance-android-fully-managed.json` | Android | Checks Android PIN, encryption, device integrity and supported versions. |
| `03-compliance-ios.json` | iOS/iPadOS | Checks iOS passcode, jailbreak state and minimum version. |
| `04-compliance-macos.json` | macOS | Checks Mac encryption, firewall, SIP, Gatekeeper and a password rule. No minimum version. |
| `10-win-sc-defender-antivirus.json` | Windows | Configures Microsoft Defender Antivirus. |
| `11-win-sc-asr-rules-audit.json` | Windows | Records ASR events without blocking them. |
| `12-win-sc-asr-rules-enforced.json` | Windows | Enforces the reviewed ASR rules. |
| `13-win-sc-firewall.json` | Windows | Enables and configures all Windows Firewall profiles. |
| `14-win-sc-bitlocker.json` | Windows | Encrypts the Windows drive and stores its recovery key in Entra. |
| `15-win-sc-windows-hello.json` | Windows | Configures Windows Hello PIN and biometrics. |
| `16-win-sc-security-hardening.json` | Windows | Applies the wider Windows operating-system security baseline. |
| `17-win-sc-credential-guard.json` | Windows | Protects credentials using VBS, Credential Guard and HVCI. |
| `18-win-sc-laps.json` | Windows | Creates and rotates managed local administrator passwords. |
| `20-macos-sc-filevault.json` | macOS | Enables FileVault and recovery-key storage. |
| `21-macos-sc-gatekeeper-firewall.json` | macOS | Enables Mac firewall, Gatekeeper and XProtect reporting. |
| `30-android-device-restrictions.json` | Android | Blocks unsafe Android device features and requires the corporate PIN. |
| `31-android-launcher-branding.json` | Android | Applies Microsoft Launcher layout and corporate wallpaper. |
| `IntuneTemplate/32-android-edge-browser.json` | Android | Configures the managed Android Edge browser. |
| `33-ios-supervised-device-restrictions.json` | iOS/iPadOS | Applies corporate supervised-device restrictions to iPhone/iPad. |
| `34-ios-managed-software-updates.json` | iOS/iPadOS | Enforces the latest supported Apple update after seven days. |
| `IntuneTemplate/40-ios-app-protection.json` | iOS/iPadOS | Protects work data in Microsoft apps on any iPhone or iPad, enrolled or personal. |
| `IntuneTemplate/41-android-app-protection.json` | Android | Protects work data in Microsoft apps on any Android device, enrolled or personal. |

[POLICY-GUIDE.md](POLICY-GUIDE.md) has the detail, rollout wave and pilot
checks for each one.

### Supporting templates

| Files | In CIPP | What it does |
|---|---|---|
| `AssignmentFilterTemplate/*.json` | 8 assignment filter templates, `Baseline - <platform> - Corporate devices` and `Baseline - <platform> - Personal devices` for Windows, iOS/iPadOS, Android Enterprise and macOS | Matches devices by who owns them, as Intune records it. A device policy assigned with the corporate filter skips personal devices. Read the warning in DEPLOYMENT.md before using one on a compliance policy. |
| `EnrollmentRestrictionTemplate/windows-block-personal-enrolment.json` | 1 enrolment restriction template, `Baseline - Windows - Block personal enrolment` | Stops a Windows PC enrolling unless it is registered with Autopilot, listed as a corporate identifier or comes through another company route. It reaches a tenant assigned to nobody and does nothing until it is assigned in Intune. |

Both are optional. See *Assignment filters* and *Block personal Windows
enrolment* in [DEPLOYMENT.md](DEPLOYMENT.md). Read its warning before assigning
the restriction: it refuses PCs that join Entra ID without being registered
first, some Autopilot routes included.

## Deploy

This is the short version. [DEPLOYMENT.md](DEPLOYMENT.md) has every step.

1. **Get the templates into CIPP.** Open **Tools → Template Library**, choose
   `TJKANZLER/CIPP-Intune` under **Community Repository**, and select
   **Submit**. CIPP imports all 23 policies, the 8 filters and the enrolment
   restriction, and re-imports them every seven days.
2. **Set the tenant's variables.** The Android and iOS/iPadOS templates,
   including the two app protection policies, take customer values from CIPP
   custom variables. A variable that is missing is sent to Intune as its
   literal `%name%` text.
3. **Build a configuration baseline for the tenant.** In **Baselines**, add a
   baseline with **Disable Scheduled Runs** on. Add **Intune Template** once
   for each policy, choose **Assign to Custom Group** with a pilot group, and
   turn on **Verify policy assignments** and
   **Automatically fix this when the setting drifts**.
4. **Run it and test.** Choose **Run Baseline Now** and pick the tenant, then
   check the live policies in Intune and test on a real pilot device.
5. **Add compliance later.** Put the platform's compliance policy in its own
   baseline and run it only once the pilot device is healthy. Then expand one
   group at a time.

App protection is deployed the same way but on its own: one baseline holding
the two app protection policies, assigned to a group of users. It needs no
enrolment and no compliance policy. See *App protection* in
[DEPLOYMENT.md](DEPLOYMENT.md).

Three rules:

- Configuration before compliance, never in the same baseline.
- A pilot group first. Never All users or All devices for a first run.
- Import one way only. A second import by another route saves a duplicate
  template under the same name.

## What is in the repository

| Path | Purpose |
|---|---|
| `01-*.json` to `34-*.json` | 20 policy templates CIPP imports. `10` to `18`, `20` and `21` are generated by `build.py`, so never edit those by hand. |
| `IntuneTemplate/*.json` | The other 3 templates: Android Edge and the two app protection policies. They are stored in CIPP's own template format, which fixes each one's type and its ID in CIPP. CIPP would otherwise have to work out the type of an app configuration or app protection policy from its content. Never change a file's `RowKey` or `GUID`: CIPP would import a second copy. |
| `AssignmentFilterTemplate/*.json` | The 8 assignment filter templates, in CIPP's own template format. A policy names its filter by display name, so never change a filter's name, `RowKey` or `GUID`. |
| `EnrollmentRestrictionTemplate/*.json` | The Windows enrolment restriction template, in CIPP's own template format. It is pinned to assign to nobody. |
| `manifest.cipp` | Maps each file to its CIPP template type and rollout wave. Read by `validate.py`. It is not named `.json` so that CIPP does not import it as a policy. |
| `build.py` | Rebuilds the Windows and macOS Settings Catalog policies from a pinned OpenIntuneBaseline revision and reapplies the local overrides. |
| `validate.py` | Checks all 23 policies against current Microsoft Graph and CIPP data, pins every value of the filters and the enrolment restriction, pins the settings of the app protection policies that decide what they protect, and fails on any other JSON file, because CIPP imports every JSON file it finds. |
| `automation/` | Optional Android and iOS/iPadOS tenant set-up scripts for the things a CIPP template cannot create, such as enrollment profiles, app assignments and Wi-Fi. They sign in to the tenant through Microsoft Graph and are read-only unless run with `-Apply`. See [automation/README.md](automation/README.md). |
| [DEPLOYMENT.md](DEPLOYMENT.md) | How to deploy. |
| [POLICY-GUIDE.md](POLICY-GUIDE.md) | What each policy does, rollout waves, known gaps and design decisions. |
| [CHANGELOG.md](CHANGELOG.md) | What changed, by date. |

No tenant names, tenant IDs, Wi-Fi keys, Apple tokens or other customer data
belong in this repository. Customer values go in CIPP variables, and populated
`automation/` configuration files are kept outside it.

## Change a policy

1. For `10` to `18`, `20` and `21`, change the override in `build.py` and run
   `python3 build.py`. Edit the other policy files directly.
2. Check everything:

   ```bash
   python3 validate.py --refresh
   ```

   It must finish with `All policies valid.` and report 23 policies in the
   manifest with no orphans, 8 assignment filters and the enrolment
   restriction.
3. If a policy file was added or removed, update `manifest.cipp`. The filters
   and the enrolment restriction are listed in `validate.py` instead, with
   every value they must hold.
4. Update `POLICY-GUIDE.md` and add a `CHANGELOG.md` entry.

A valid file is not a tested policy. Pilot every change on a real device before
it reaches production.

## Sources

- [OpenIntuneBaseline](https://github.com/SkipToTheEndpoint/OpenIntuneBaseline) — source for the Settings Catalog policies
- [CyberDrain CIS Templates](https://github.com/CyberDrain/CyberDrain-CIS-Templates) — CIS-aligned CIPP template pack, which can be added under **Tools → Catalog** for deeper CIS coverage on top of this baseline
- [CIPP Policy Templates documentation](https://docs.cipp.app/user-documentation/endpoint/mem/list-templates)
- Microsoft Graph beta schemas: [windows10CompliancePolicy](https://learn.microsoft.com/en-us/graph/api/resources/intune-deviceconfig-windows10compliancepolicy?view=graph-rest-beta) · [androidDeviceOwnerCompliancePolicy](https://learn.microsoft.com/en-us/graph/api/resources/intune-deviceconfig-androiddeviceownercompliancepolicy?view=graph-rest-beta) · [iosCompliancePolicy](https://learn.microsoft.com/en-us/graph/api/resources/intune-deviceconfig-ioscompliancepolicy?view=graph-rest-beta) · [macOSCompliancePolicy](https://learn.microsoft.com/en-us/graph/api/resources/intune-deviceconfig-macoscompliancepolicy?view=graph-rest-beta) · [androidDeviceOwnerGeneralDeviceConfiguration](https://learn.microsoft.com/en-us/graph/api/resources/intune-deviceconfig-androiddeviceownergeneraldeviceconfiguration?view=graph-rest-beta) · [androidManagedStoreAppConfiguration](https://learn.microsoft.com/en-us/graph/api/resources/intune-apps-androidmanagedstoreappconfiguration?view=graph-rest-beta)
- [Microsoft Edge mobile policy reference](https://learn.microsoft.com/en-us/deployedge/microsoft-edge-mobile-policies)
- [Microsoft's data protection framework for app protection policies](https://learn.microsoft.com/en-us/intune/app-management/protection/data-protection-framework) — source for the two app protection policies (Level 2)
- Microsoft on assignment filters: [overview](https://learn.microsoft.com/en-us/intune/fundamentals/filters/overview) · [device properties](https://learn.microsoft.com/en-us/intune/fundamentals/filters/ref-device-properties) · [supported workloads](https://learn.microsoft.com/en-us/intune/fundamentals/filters/ref-supported-workloads)
- Microsoft on device ownership: [which enrolment routes count as corporate, and corporate identifiers](https://learn.microsoft.com/en-us/intune/device-enrollment/add-corporate-identifiers) · [devices with no compliance policy](https://learn.microsoft.com/en-us/intune/device-security/compliance/overview)
- Microsoft on enrolment restrictions: [overview and what a personal-device block refuses](https://learn.microsoft.com/en-us/intune/device-enrollment/restrictions) · [create device platform restrictions](https://learn.microsoft.com/en-us/intune/device-enrollment/create-platform-restrictions)
- Microsoft Graph beta schemas for app protection: [iosManagedAppProtection](https://learn.microsoft.com/en-us/graph/api/resources/intune-mam-iosmanagedappprotection?view=graph-rest-beta) · [androidManagedAppProtection](https://learn.microsoft.com/en-us/graph/api/resources/intune-mam-androidmanagedappprotection?view=graph-rest-beta)
