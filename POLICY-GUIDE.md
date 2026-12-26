# CIPP Intune policy guide

This guide explains what each reusable policy does, where it belongs in the
rollout, its likely user impact and the evidence required before expanding beyond
a pilot. The JSON files remain the technical source of truth; this document is
the technician-readable operational summary.

For the exact deployment procedure, see [DEPLOYMENT.md](DEPLOYMENT.md). Rollout
wave numbers match [manifest.cipp](manifest.cipp) and are explained under
*Rollout waves* below.

## Windows

| File | Wave | What it does | Pilot evidence and cautions |
|---|---:|---|---|
| `10-win-sc-defender-antivirus.json` | 1 | Enables Defender real-time and behaviour monitoring, cloud protection, PUA and network protection, scheduled scanning and defined remediation actions. | Confirm Defender is the intended active antivirus, signatures update and line-of-business software is not falsely detected. |
| `13-win-sc-firewall.json` | 1 | Enables Domain, Private and Public firewalls, blocks unsolicited inbound traffic, enables stealth mode and logs both dropped packets and successful connections on all three profiles (16,384 KB maximum per log). | Test remote support, discovery, printing and server applications. Add narrow rules rather than disabling a profile. |
| `11-win-sc-asr-rules-audit.json` | 1 | Places all 18 Attack Surface Reduction rules, and Controlled Folder Access, in audit mode to collect evidence without blocking. | Run for at least two weeks and review Defender reports. This is the day-one ASR policy. |
| `14-win-sc-bitlocker.json` | 2 | Silently encrypts the operating-system drive with XTS-AES 256 and requires Entra recovery-key backup before encryption starts. | Prove the key is retrievable in Entra before expansion. Check silent-encryption prerequisites and recovery roles. |
| `15-win-sc-windows-hello.json` | 2 | Enables Windows Hello for Business with TPM-backed PIN and biometric options. | Test provisioning, PIN reset, shared-device suitability and existing authentication workflows. |
| `16-win-sc-security-hardening.json` | 2 | Applies 96 OS controls covering legacy protocols/ciphers, PowerShell logging and other security baselines. LSA protection is not in this policy; it is set by `17-win-sc-credential-guard.json`. | Test legacy NAS, scanners and applications. Minimum SMB dialect 3.0 and provisioning-package restrictions are known compatibility risks. |
| `17-win-sc-credential-guard.json` | 2 | Enables VBS, Credential Guard, HVCI and LSA protection using remotely reversible values without UEFI lock. Requires the Secure Boot **and DMA** platform security level. | Use VBS-capable hardware and test old kernel drivers, VPN, security and printing software. The DMA requirement needs an IOMMU: Microsoft states "Any computer without IOMMUs will not have VBS or memory integrity protection". Check that VBS is running on each pilot hardware model and on any virtual machines; where it is not, this policy protects nothing. |
| `18-win-sc-laps.json` | 2 | Stores Windows LAPS passwords in Entra, rotates every seven days, uses 21-character passwords and resets/logs off after password use. | No account name is set, so the built-in local Administrator is the managed account, and the policy does not enable it. Confirm the managed account is enabled (it must be enabled to be used, not merely exist), password escrow works, the escrowed password signs in, and only approved support roles can retrieve it. |
| `01-compliance-windows.json` | 3 | Evaluates Defender, antivirus/antispyware, firewall, TPM, BitLocker, Secure Boot and code integrity. Requires a device password: simple passwords blocked, minimum length 8, required after 15 minutes of inactivity and to unlock from idle. Hardware-dependent VBS/HVCI/DMA gates remain off by default. It does not check the OS version or build. | Deploy after configuration is healthy. Warn users first: Microsoft states "Users with passwords that meet the requirement are still prompted to change their passwords." The file has no OS floor; add build ranges to a client-specific copy if the customer needs one. Review Conditional Access before assignment. |
| `05-compliance-windows-other-antivirus.json` | 3 | The same checks as `01` without the three Microsoft Defender checks (Defender service on, real-time protection, security intelligence up to date). Antivirus and antispyware are still required through Windows Security Center, which also covers non-Microsoft products. | Use instead of `01`, never with it, where a non-Microsoft antivirus is the active product. Microsoft documents that Defender Antivirus is then disabled automatically on a PC that is not onboarded to Defender for Endpoint, and that real-time protection does not run while it is disabled, so `01` would mark the PC non-compliant. Not tested on a device: confirm on one pilot PC that Windows Security shows the antivirus as on and up to date. The validator keeps this file identical to `01` apart from those three checks. |
| `12-win-sc-asr-rules-enforced.json` | 4 | Enforces the reviewed ASR posture: 13 rules block, three warn and two remain audit. Controlled Folder Access is also left in audit mode, so this policy does not turn on folder protection. | Unassign the audit policy first. Apply exclusions learned during the two-week audit and retain rollback evidence. |

## Android Enterprise fully managed

These policies are for corporate-owned, single-user fully managed devices. They
are not suitable for shared/dedicated kiosk devices without redesign. Personal
Android phones get the app protection policy described under *App protection*
and none of these.

| File | Wave | What it does | Pilot evidence and cautions |
|---|---:|---|---|
| `30-android-device-restrictions.json` | 2 | Requires a six-digit complex PIN; blocks sideloading, developer options, USB transfer, external media, personal Google accounts and screenshots; blocks Bluetooth contact sharing, NFC beam, date/time changes, edits to policy-deployed Wi-Fi networks and user factory reset; enables Play Protect and automatic application/system updates. | Test required peripherals, camera/scan workflows, mobile-data use, recovery and factory-reset protection. Test in-vehicle hands-free contact lists, because Bluetooth contact sharing is blocked. Supply the controlled FRP account variable. |
| `31-android-launcher-branding.json` | 2 | Makes Microsoft Launcher the managed single-user home experience, sets and locks tenant wallpaper, removes the personalised feed and controls dock/search placement. | Require Microsoft Launcher first. Confirm the wallpaper URL is reachable and test the chosen phone/tablet orientation. Use Managed Home Screen for kiosk devices instead. |
| `IntuneTemplate/32-android-edge-browser.json` | 2 | Applies managed Edge settings: focused locked new-tab layout, reduced first-run/personalisation, HTTPS, SmartScreen/PUA protection and authenticated password autofill; requests Edge as default. | Require the correct Managed Google Play Edge object and set `androidedgeappid`. Android may still need one user confirmation for the default browser. Test business sites and autofill. |
| `02-compliance-android-fully-managed.json` | 3 | Checks complex PIN, encryption, hardware-backed device integrity, Intune app integrity, minimum OS and security-patch floors. Pending OEM/carrier updates do not immediately fail compliance. | Set all tenant variables and notification template. Confirm actual supported OEM patch behavior before enabling access enforcement. |

## iOS/iPadOS corporate supervised

These policies assume corporate ownership, Apple Business Manager Automated
Device Enrollment, supervision, user affinity and Setup Assistant with modern
authentication. Personal Apple devices get the app protection policy described
under *App protection* and none of these.

| File | Wave | What it does | Pilot evidence and cautions |
|---|---:|---|---|
| `33-ios-supervised-device-restrictions.json` | 2 | Enforces a six-digit passcode and managed-data boundary. Blocks personal Apple Accounts/iCloud, user Activation Lock, AirDrop, normal computer and Apple Watch pairing, USB Files, user App Store installation, unmanaged VPN, gaming, renaming and wallpaper changes. It allows screenshots, camera, Messages, FaceTime, Bluetooth, other Wi-Fi, Personal Hotspot, roaming, local erase, Apple media services and removal of optional apps. | Confirm supervision and pilot-only assignment. Test Outlook contact export, managed/unmanaged data flow, recovery-mode restore, app delivery, communication, tethering and support workflows on real hardware. |
| `34-ios-managed-software-updates.json` | 2 | Uses Apple Declarative Device Management to install the latest version supported by the device after seven days, at 03:00 local time. | Requires iOS/iPadOS 17+. Verify the device's actual OS version; a successful policy status does not prove installation. Test every supported model. |
| `03-compliance-ios.json` | 3 | Checks six-digit passcode, jailbreak status and tenant-defined minimum OS. It uses tenant-defined user notification and a seven-day block schedule. | Set `iosminimumosversion` and the notification-template ID. Deploy only after the configuration pilot and Apple application compatibility are healthy. |

Apple prerequisites outside these templates include APNs, ADE, Apps and Books,
Company Portal device licensing, app acquisition, enrollment-profile assignment,
Wi-Fi and any private wallpaper payload. The bootstrap and audit cover these
tenant-specific objects without storing their secrets here.

## macOS

| File | Wave | What it does | Pilot evidence and cautions |
|---|---:|---|---|
| `20-macos-sc-filevault.json` | 2 | Enables FileVault, forces enablement in Setup Assistant with **Defer** enabled, escrows the personal recovery key to Intune, rotates it every six months and stops the user turning FileVault off. | Must be proven on a pilot Mac before wider assignment: Defer is a local addition and this policy has not been deployed from this repository. Prove FileVault turns on, the disk encrypts and the key is visible and retrievable. Test existing encrypted devices and institutional recovery procedures. The logout-prompt and maximum-bypass Defer options are not set. |
| `21-macos-sc-gatekeeper-firewall.json` | 2 | Enables the application firewall, Gatekeeper/System Policy Control and XProtect sample submission. | Test signed line-of-business applications, inbound services, remote support and approved security tooling. |
| `04-compliance-macos.json` | 3 | Evaluates FileVault, firewall (with stealth mode), System Integrity Protection and Gatekeeper. Requires a password: simple passwords blocked, minimum length 8, required after 15 minutes of inactivity. It does not check the macOS version. | Configure and verify FileVault/Gatekeeper first and tell users about the password rule. The file has no OS floor; add one to a client-specific copy if the customer needs it. Review Conditional Access. |

## App protection for phones and tablets

These two policies protect work data inside Microsoft apps. They apply to the
user, not the device, so they work on a personal phone that is not enrolled as
well as on a corporate one. They are the policies a Conditional Access rule
that requires app protection depends on: without one assigned, that rule blocks
the user's phone.

| File | Wave | What it does | Pilot evidence and cautions |
|---|---:|---|---|
| `IntuneTemplate/40-ios-app-protection.json` | 2 | Keeps work data inside managed apps, OneDrive and SharePoint. Blocks iCloud backup of work data and saving copies elsewhere. Copy and paste out of work apps is blocked; paste in is allowed. Opens links in Microsoft Edge. Hides message content in notifications. Requires a six-digit app PIN, with Face ID or Touch ID allowed. Blocks jailbroken devices, disabled accounts and iOS versions below the tenant's floor. | Set `iosminimumosversion`. On a pilot iPhone confirm Outlook, Teams and OneDrive show the app protection prompt, ask for a PIN, refuse to paste work text into a personal app, and open a link in Edge. A Conditional Access policy that requires app protection also needs Microsoft Authenticator installed on the iPhone. |
| `IntuneTemplate/41-android-app-protection.json` | 2 | The same on Android, plus: blocks screenshots of work apps, encrypts app data, requires a device screen lock, and requires the phone to pass Google's device integrity check and have Google Play Protect scanning on. | Set `androidminimumosversion`. The Company Portal app must be installed (the user signs in to nothing in it and does not enrol). Run the same checks as iOS, and test on the oldest Android model in use. |

Both policies:

- cover **all Microsoft apps** (`appGroupType` `allMicrosoftApps`) on **all
  device types** (`targetedAppManagementLevels` `unspecified`), so one policy
  per platform serves enrolled and personal devices;
- never wipe on a failed check. A failed check blocks the app until it is put
  right. The only wipe is of the work data in an app that has not contacted
  Intune for 30 days, and that data returns when the user signs in again;
- block a phone below the OS floor straight away, with no warning first. The
  floor is the same variable the compliance policy uses, so raising it for
  company phones raises it for personal ones;
- can only be assigned to groups. Intune does not accept All users or All
  devices for app protection, and CIPP refuses those choices;
- do not cover apps from other vendors. A tenant that needs a non-Microsoft
  app protected adds its own policy for that app in Intune.

They follow Microsoft's
[Level 2 enterprise enhanced data protection](https://learn.microsoft.com/en-us/intune/app-management/protection/data-protection-framework)
as published on 16 November 2026, with these deliberate differences:

| Setting | Microsoft Level 2 | This baseline | Why |
|---|---|---|---|
| Which apps | The core Microsoft apps (Outlook, Teams, OneDrive, Office and a few more), with others added as needed | All Microsoft apps | A Microsoft app outside the core set would otherwise hold work data unprotected, and a Conditional Access policy that requires app protection blocks an app that has none. The cost is that every Microsoft app on the phone asks for the PIN once a work account is in it. |
| App PIN | 4 digits, simple PIN allowed | 6 digits, simple PIN blocked | Matches the six-digit passcode the device policies in this repository require. These are Microsoft's Level 3 values. |
| Where copies may be saved | OneDrive, SharePoint, Photo Library | OneDrive, SharePoint | Saving to the photo library puts work images in the user's personal photos and their personal cloud backup. |
| Android integrity evaluation | Hardware-backed key | Basic | Hardware-backed evaluation locks out personal phones that no longer get security updates. Change `requiredAndroidSafetyNetEvaluationType` to `hardwareBacked` for a tenant that accepts that. |
| Android device lock | Medium complexity | Any screen lock | Medium complexity locks out a phone unlocked by pattern. The six-digit app PIN protects the work data either way. |
| Android minimum security patch | A set date | Not set | Patch dates on personal phones depend on the manufacturer, so one date cannot be right for a mixed estate. The OS floor and integrity check apply instead. |
| Samsung Knox attestation | Block | Not set | Microsoft states the Knox check applies to every targeted device, so it needs a Samsung-only assignment filter. Without one it would lock out other makes. |

Everything else is Microsoft's Level 2 value, including two the user will
notice: links from work apps open in Microsoft Edge, and notifications from
work apps no longer show the message content.

Neither policy has been deployed from this repository. The files pass
`validate.py` and CIPP's own template check, but prove them on a pilot phone of
each platform before any Conditional Access policy that requires app protection
is enforced.

## Assignment filters and the enrolment restriction

These are not policies. They support the device policies above and are
optional.

| Files | What they are | Notes |
|---|---|---|
| `AssignmentFilterTemplate/*-corporate-devices.json` | Four filters, one per platform, matching devices whose ownership in Intune is Corporate. | The ones the baseline uses. In include mode on a device policy they keep it off personal devices. On a compliance policy that is only safe where Intune marks a device with no compliance policy as not compliant, which is not its default. |
| `AssignmentFilterTemplate/*-personal-devices.json` | Four filters matching devices whose ownership is Personal. | For a policy meant only for devices staff own. No policy in the baseline uses them. |
| `EnrollmentRestrictionTemplate/windows-block-personal-enrolment.json` | A Windows device platform restriction with personally owned devices blocked. | Reaches a tenant assigned to nobody. Also refuses a PC joined to Entra ID that is neither registered with Autopilot nor listed as a corporate identifier. That includes Autopilot device preparation and Autopilot for existing devices. |

- The filters go by ownership because that is what separates this baseline's
  devices from the rest: every device policy here assumes a company device.
  Ownership is set by how a device enrolled, so it is only as good as the
  tenant's enrolment routes. An iPhone, iPad or Mac is Personal until someone
  changes it, unless it came through Automated Device Enrollment, Apple
  Configurator or a device enrolment manager account, or its serial number was
  registered beforehand.
- A filter is one fixed rule and nothing else: `(device.deviceOwnership -eq
  "Corporate")` or the same with `"Personal"`. `validate.py` pins each rule,
  name, platform and description, because a policy finds its filter by name and a widened
  rule would quietly widen every policy that uses it.
- The enrolment restriction is Windows only. Personal iPhones, iPads and
  Android phones are covered by app protection, which needs no enrolment, so
  whether they may also enrol is left to each customer.
- The restriction carries no assignment, no priority and no OS version limit.
  Who it applies to is decided in Intune, tenant by tenant, after the
  customer's way of setting up PCs has been checked. `validate.py` fails if the
  template is ever changed to assign itself.
- Checked by running CIPP 11.6.1's own Baselines code on the files offline: a
  missing filter is created with the template's values, an identical one is
  left alone, a changed rule is put back, and the restriction is created
  unassigned and a hand-made assignment is not touched. Not yet deployed to a
  tenant.

## What the policies do not provide

The repository is a security baseline, not a complete tenant build. It does not
by itself provide:

- policy assignment or production group design, beyond the ownership filters;
- Windows update rings or feature-update deployment;
- Defender for Endpoint onboarding/tamper protection;
- Apple or Managed Google Play token setup and application acquisition;
- Autopilot, ADE, Android enrollment token or zero-touch ownership workflows;
- customer Wi-Fi secrets or app inventories;
- macOS update and Defender PPPC/system-extension prerequisites;
- app protection for apps from other vendors, or for Windows;
- compliant-device Conditional Access.

Those items belong in the tenant bootstrap and customer rollout record. Never
infer their presence merely because these templates imported successfully.

## Normal user-impact expectations

| Change | Expected impact |
|---|---|
| Encryption | BitLocker/FileVault may require restart, power and escrow prerequisites; recovery-key failure is a stop condition. |
| Passcodes and Windows Hello | Users may be prompted to create or strengthen a PIN/passcode and reauthenticate. |
| Firewall and OS hardening | Legacy discovery, SMB, scanners, drivers and line-of-business applications may fail until reviewed exceptions exist. |
| Android restrictions | Screenshots, personal accounts, sideloading, USB data, developer functions, Bluetooth contact sharing, NFC beam, date/time changes and user factory reset are unavailable. |
| iOS restrictions | Personal Apple/iCloud services, AirDrop, ordinary computer pairing, App Store installation and device personalisation are unavailable; approved managed apps still deploy. |
| Compliance | A device can become noncompliant before access is blocked; Conditional Access determines the final user-access effect. Windows and macOS compliance also require a device password (minimum 8, 15-minute lock); Windows users can be prompted to change a password that already meets the rule. |
| Managed updates | Supported Apple devices are forced to the latest supported release after the configured deadline. |
| App protection | Users are asked to set a six-digit PIN for work apps and may be asked to install Microsoft Edge. Work text cannot be pasted into personal apps, work files cannot be saved outside OneDrive and SharePoint, links open in Edge, and notifications hide the message content. Android users must have the Company Portal app installed and cannot screenshot work apps. |
| ASR enforcement | Office/script/executable behaviors can be blocked; audit evidence and exclusions are required first. |

## Verification standard

A policy is not proven merely because JSON validates, CIPP imports it or Graph
returns success. Before production expansion, verify all four layers:

1. repository source and current validation;
2. unique saved CIPP template and resolved tenant variables;
3. exact live policy type, payload and pilot-only assignment;
4. actual pilot-device behavior and business workflow.

Record failures as one of: policy defect, unsupported setting/device, assignment
error, prerequisite missing, accepted exception or tenant-specific conflict. Do
not hide an unexplained result by widening the assignment or disabling a broader
security control.

## Android bundle notes

The Android bundle consists of `30` (security and device behaviour), `31` (single-user launcher and branding), `32` (managed Edge browser), and `02` (compliance, assigned only after configuration is healthy). Keeping them separate means browser and branding choices can change without reopening the security policy, while compliance remains gated behind the pilot. App installation and policy assignment remain separate actions.

Before deploying the Android bundle, define the required tenant-scoped CIPP variables: `androidminimumosversion`, `androidminimumsecuritypatchlevel`, `androidcompliancenotificationtemplateid`, `androidfrprecoveryaccount`, `androidwallpaperurl` and `androidedgeappid`. CIPP resolves these at deployment, so customer values stay out of GitHub. A variable that is not defined is **not** caught: CIPP leaves the `%token%` in the policy as literal text and sends it to Intune. Checking every variable before the first run is a mandatory step in [DEPLOYMENT.md](DEPLOYMENT.md), which also lists every variable and the field it fills. The notification variable must identify an existing Intune compliance notification template, and the FRP variable must be a tested corporate Google account.

CIPP is not the only writer of these values. `automation/Invoke-AndroidFullyManagedTenant.ps1 -Apply` also PATCHes the OS floor, the security-patch floor and the FRP account onto the live CIPP-deployed policies from its own configuration file whenever they differ, and rewrites the compliance policy's noncompliance actions. Keep the script configuration and the CIPP variables identical: if they differ, the script and the next remediating Standards run each overwrite the other's floor and FRP values. The script refuses to run without a valid `FactoryResetRecoveryAccount`.

Before deploying `31`, add Microsoft Launcher through Managed Google Play and assign it as **Required** to the same pilot group. Make that pilot-group assignment in Intune: the Android bootstrap assigns apps only to its Drivers and Office groups and rejects `Pilot` as an app target. Set `androidwallpaperurl` to a direct, publicly reachable HTTPS image URL. CIPP replaces `%androidwallpaperurl%` at deployment, so the template remains portable and the customer's URL does not need to be hard-coded in GitHub. Use at least 1080×1920 for phones or 1920×1080 for landscape tablets. Shared/dedicated kiosk devices must use Managed Home Screen instead of this Launcher policy.

Before deploying `32`, approve and sync Microsoft Edge from Managed Google Play and assign it as **Required** to the same pilot group (again in Intune, not through the bootstrap). Create a tenant-scoped CIPP custom variable named `androidedgeappid` containing that tenant's Intune mobile-app object ID for Microsoft Edge. The stable package ID is included in the policy, while the variable supplies the tenant-specific association required by Graph. Android may still show a one-time browser chooser; select **Edge → Always**. The baseline deliberately keeps Edge password storage enabled because no separate managed password manager is assumed, and requires device PIN/biometric authentication before autofill.

`32` is stored as a CIPP-native `IntuneTemplate` repository entity rather than a raw Graph object. This is deliberate: CIPP supports `AppConfiguration` deployment, but its generic community-repository type inference otherwise classifies an `androidManagedStoreAppConfiguration` as a classic Device policy. The native wrapper preserves the correct type when CIPP imports the repository. Intune requires the Android Enterprise `payloadJson` value to contain Base64-encoded managed-configuration JSON; sending the readable JSON directly produces an unhelpful HTTP 500 from the AppLifecycle service. `validate.py` decodes and checks both layers and all embedded Edge settings.

## iOS/iPadOS bundle notes

Define `iosminimumosversion` and `ioscompliancenotificationtemplateid` as tenant-scoped CIPP variables before deploying iOS compliance; an undefined variable is sent to Intune as its literal `%token%` text. Keep `33` and `34` in an `iOS Corporate - Configuration` package and `03` alone in `iOS Corporate - Compliance`. Assign the configuration package to a static pilot first; assign compliance only after the pilot device reports configuration success and has updated.

The corporate core blocks user account and device-name changes, user-controlled Activation Lock, personal iCloud backup, document, application, Keychain, Photos and Private Relay services, AirDrop, user App Store installations, USB Files access, computer and Apple Watch pairing, unmanaged VPN creation, gaming services and wallpaper changes. It forces automatic date and time. Approved Apps and Books applications still deploy through Intune with device licensing. Required app assignments are nonremovable while Available apps remain removable. AirDrop is also treated as an unmanaged destination as defence in depth. It deliberately leaves Messages, FaceTime, Siri while unlocked, keyboard assistance, biometrics, Handoff, secure AirPrint, Apple media services, eSIM/cellular-plan controls, Bluetooth, the camera, screenshots, Personal Hotspot, mobile data and voice roaming, local Erase All Content and Settings, and joining non-managed Wi-Fi networks available. Recovery-mode erase/restore remains the technician recovery path when normal host pairing is unavailable.

Company Portal and all other iOS apps must come from Apple Business Manager Apps and Books with device licensing. For ADE with Setup Assistant modern authentication, select **Install Company Portal with VPP** in the enrollment profile; do not ask users to install Company Portal manually from the public App Store. Apple tokens, app licences, ADE profiles, Wi-Fi secrets and wallpaper image payloads are tenant-specific and are not stored in this repository. The iOS bootstrap can upload a private local wallpaper into an exact-type Device features profile, while validating its format and size and never logging the encoded image.

## Rollout waves

`manifest.cipp` assigns every policy a wave. Its non-JSON extension deliberately prevents CIPP's Community Repository catalog from treating the rollout manifest as an Intune policy. Configuration must remediate devices before compliance evaluates them. Never assume compliance is report-only: if an existing Conditional Access policy requires a compliant device, a noncompliant result can block access.

**Wave 1 — establish controls and telemetry.** Defender AV, Windows Firewall and **ASR in audit mode**. Start with a representative pilot, check conflicts, then expand.

**Wave 2 — remediate with a pilot group first.** BitLocker, Windows Hello, OS hardening, Credential Guard, Windows LAPS, macOS FileVault/Gatekeeper, Android restrictions, Android Launcher branding, the Edge mobile baseline, supervised iOS restrictions, Apple DDM updates and the two app protection policies. Each can visibly change behavior or depends on hardware:
- **BitLocker** — confirm the recovery key actually lands in Entra ID on a pilot device. A device that encrypts without a retrievable key is a support incident waiting to happen.
- **Credential Guard / HVCI** — needs VBS-capable hardware and can break old kernel-mode drivers. The baseline uses the remotely reversible **without UEFI lock** values. It sets *Require Platform Security Features* to **Secure Boot and DMA** (`requireplatformsecurityfeatures_3`), so it needs an IOMMU. Microsoft: "Any computer without IOMMUs will not have VBS or memory integrity protection". On hardware or virtual machines without one, VBS does not run and Credential Guard and memory integrity give no protection even though the policy is assigned. Confirm on every pilot hardware model, and on any virtual desktops in scope, that VBS is actually running before relying on this policy or turning on the VBS compliance checks.
- **Windows LAPS** — the policy names no account and does not turn on automatic account management, so Windows LAPS manages the built-in local Administrator account. The policy does not enable that account. The managed account must be **enabled** on the device to be usable for recovery; an account that merely exists is not enough. Confirm on a pilot device that the managed account is enabled, its password escrows to Entra ID and can be used to sign in, and recovery roles are least-privileged.
- **macOS FileVault** — the policy turns FileVault on, forces enablement in Setup Assistant and sets **Defer = Enabled**. Defer is added by this baseline (`build.py`); the upstream policy does not set it. Microsoft's guidance: "Defer = Enabled (required for successful FileVault application)" and "The Defer setting must be configured to Enabled to successfully enable FileVault in Setup Assistant for devices running macOS 14.4." This policy has not been deployed from this repository, so prove it on a pilot Mac before wider assignment: FileVault turns on, the disk encrypts and the recovery key is retrievable in Intune. The policy leaves *Defer Dont Ask At User Logout* and *Defer Force At User Login Max Bypass Attempts* unset; decide them from the pilot result.
- **OS hardening** (96 settings) — explicitly test legacy NAS/scanners because the minimum SMB dialect is 3.0. It also blocks adding/removing provisioning packages after policy applies.
- **Android restrictions** — several are user-visible; check them against how the handhelds are actually used. In particular the policy blocks Bluetooth contact sharing (`bluetoothBlockContactSharing`), NFC beam, date/time changes and edits to policy-deployed Wi-Fi: test in-vehicle hands-free contact lists with the drivers' phones before assigning beyond the pilot.
- **Android Launcher and branding** — single-user fully managed devices only. Assign Microsoft Launcher as Required and define the tenant's `androidwallpaperurl` CIPP variable before deploying the policy.
- **Android Microsoft Edge** — approve and require Edge first, then define `androidedgeappid`. The default-browser policy registers Edge where Android permits it; some devices still require one user confirmation. Test business sites and password autofill on the pilot.
- **iOS/iPadOS supervised restrictions** — use ADE and supervision. Test Outlook contact export, managed/unmanaged data flow, USB Files access, AirDrop, screenshots, personal Apple Account and recovery workflows before changing the documented core decisions.
- **App protection** — assign to a pilot group of users, in a baseline of its own. It needs no enrolment and no compliance policy. Set the OS floor variables first. Where a user already has another app protection policy for the same apps, Intune applies both and in most cases takes the more restrictive setting, so replace an older policy for the pilot users instead of adding to it. Enforce a Conditional Access policy that requires app protection only after the pilot phones show the policy applied.
- **Apple managed updates** — the DDM policy requires iOS/iPadOS 17 or later and enforces the latest device-supported version after seven days. Verify the actual OS version and update reporting on each supported model.

**Wave 3 — compliance after remediation is healthy.** Set the Android and iOS OS and patch floor variables (the Windows and macOS compliance files carry no OS floor), verify configuration success, create notification templates, warn users about the Windows and macOS password rules, and review Conditional Access. Compliance uses a seven-day migration grace. Shorten it only after the estate is stable.

**Wave 4 — ASR enforcement.** Run the audit policy for **at least two weeks**, review Defender reports, add exclusions, then switch to `12-win-sc-asr-rules-enforced.json`. **Unassign audit when assigning enforced** because both set the same CSPs.

## Gaps to close before deploying to a real tenant

These controls need tenant and fleet data before wave 3:

- **Supported OS/build floors** — Android and iOS/iPadOS compliance take their floor from tenant variables: `androidminimumosversion` and `androidminimumsecuritypatchlevel` for Android, `iosminimumosversion` for iOS/iPadOS. Define them per tenant before deployment. The Windows and macOS compliance files contain **no** OS version or build floor and no variable exists for one, so those two policies do not check the OS version at all. If the customer needs a floor, add it to a client-specific copy of the file (for Windows, prefer `validOperatingSystemBuildRanges`), validate and re-import. Do not set a maximum version unless there is a deliberate compatibility hold.
- **Windows and macOS password rules** — both compliance policies require a device password, block simple passwords, set a minimum length of 8 and require the password after 15 minutes of inactivity; Windows also requires it to unlock from idle. Tell users before assigning Windows compliance. Microsoft's Windows compliance settings reference says: "Users with passwords that meet the requirement are still prompted to change their passwords." Remove or change the password block in a client-specific copy if the customer does not want it.
- **Android minimum security patch level** — set `androidminimumsecuritypatchlevel` from the supported device/OEM estate. `requireNoPendingSystemUpdates` is deliberately `false`; treating every pending update as immediate noncompliance is too fragile for a generic baseline.
- **`deviceThreatProtectionEnabled`** — `false` everywhere. Only enable per platform once a Mobile Threat Defense connector (Defender for Endpoint) is actually wired up. Enabled without a connector, devices report no signal and fail compliance for the wrong reason.
- **Windows VBS/HVCI/DMA compliance checks** — `memoryIntegrityEnabled`, `virtualizationBasedSecurityEnabled`, `kernelDmaProtectionEnabled` and `firmwareProtectionEnabled` are all `false`. They're hardware-dependent. Turn them on only after `17-win-sc-credential-guard.json` is proven on the actual hardware, or you will fail every older machine in the fleet.
- **`gracePeriodHours: 168`** on every compliance block action gives a seven-day migration window. Shorten only after configuration health and user communications are proven. CIPP sends the noncompliance actions (`scheduledActionsForRule`) only when it **creates** a compliance policy. When a Standards run updates an existing policy it leaves that property out, so a later change to the grace period or notification template in the template does not reach the live policy. Change the actions on the live policy in Intune and confirm them there.
- **Android password posture** — a six-digit `numericComplex` PIN is required in both the restrictions and compliance policies. Move to `alphanumeric` only if the customer explicitly accepts the usability and support cost.
- **Android recovery/data posture** — the kiosk-only network escape hatch is disabled for this single-user fully managed scope. App updates use any network and may consume cellular data; use `wiFiOnly` if cellular cost outweighs delayed app patching.
- **Android compliance notification template** — create the tenant's message template first and put its GUID in `androidcompliancenotificationtemplateid`. Referencing a GUID that does not exist in that tenant will fail deployment. iOS/iPadOS compliance likewise sends a notification at 24 hours from `ioscompliancenotificationtemplateid`. The Windows and macOS policies ship with block-only actions; add a notification to the live policy in Intune, because CIPP does not update the actions of an existing policy.
- **iOS/iPadOS OS floor and notification** — define `iosminimumosversion` from the supported Apple model inventory and `ioscompliancenotificationtemplateid` from an existing Intune notification template. Never guess a floor before the supported hardware and current OS versions are known.

Still intentionally **out of scope**: Windows Update rings/feature-update policy, Defender for Endpoint onboarding and tamper protection, macOS update/Defender PPPC prerequisites, Apple enrollment restrictions and token creation, Apps and Books acquisition/assignment, Managed Google Play app creation/assignment, tenant-specific kiosk app allowlists, and app protection for other vendors' apps or for Windows. Treat these as tenant bootstrap responsibilities rather than assuming this set is a complete Intune architecture.

## Design decisions

**Settings Catalog, not the legacy templates.** An earlier draft of this baseline used the classic `windows10EndpointProtectionConfiguration` and `windowsIdentityProtectionConfiguration` profile types. Those were dropped, for two reasons: Microsoft has deprecated the legacy Endpoint Protection templates (the macOS one can no longer create new policies at all, and Administrative Templates were deprecated in the December 2024 release), and more immediately, a legacy Endpoint Protection profile and a Settings Catalog firewall/BitLocker policy set the *same* CSPs — running both produces a policy conflict rather than defence in depth.

**Beta schema, deliberately.** CIPP reads and writes Intune through the Graph **beta** endpoint (`New-CIPPIntuneTemplate.ps1` hardcodes `graph.microsoft.com/beta`). The beta compliance schema exposes roughly a dozen security controls the v1.0 schema doesn't — `defenderEnabled`, `rtpEnabled`, `activeFirewallRequired`, `antivirusRequired`, `antiSpywareRequired`, `signatureOutOfDate`, `tpmRequired`, plus the VBS/HVCI/DMA attestation checks. Targeting v1.0 would have silently cost about half the available Windows compliance coverage.

**Derived, reviewed and pinned.** The Settings Catalog policies come from [OpenIntuneBaseline](https://github.com/SkipToTheEndpoint/OpenIntuneBaseline). `build.py` pins an exact reviewed upstream commit, strips tenant state, applies the documented local safety overrides, and replaces outputs atomically only if every source builds. Updating upstream is a deliberate SHA change followed by a reviewed diff and `validate.py --refresh`.

**Validation covers values, not just JSON shape.** `validate.py` refreshes cached Microsoft/CIPP data every 24 hours, checks hand-authored names and enums, validates the compliance action structure and embedded Edge managed configuration, verifies every Settings Catalog definition and selected choice against CIPP's current catalog, rejects deprecated settings and unexpected cross-policy overlap, and checks generated files for tenant scaffolding. A successful CIPP template import still only proves storage; deployment to a test tenant is the final Graph acceptance test.

## If a policy is rejected on deploy

**If an endpoint-security policy is rejected on deploy:** first capture and review the Graph error. As a fallback, rebuild only the failed file without its endpoint-security template linkage, revalidate, and retry only that file:

```bash
python3 build.py --plain --only 14-win-sc-bitlocker.json
python3 validate.py
```

`--plain` changes delivery of that policy to MDM-only Settings Catalog. The CSP values remain the same, but Microsoft Defender security-management targeting no longer applies. It only affects policies that carry an endpoint-security template (10-15 and 18); 16, 17 and the macOS policies have no template linkage and are rebuilt unchanged. Always pass `--only`: without it `--plain` detaches all seven template-linked policies. The detached form has not been proven against a tenant in this repository, so pilot it before wider use.
