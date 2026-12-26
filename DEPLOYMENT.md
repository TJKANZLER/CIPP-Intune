# How to deploy

These steps use the menu and button names in CIPP 11.6.

Importing a template only saves the policy in CIPP. It does **not** create a
live Intune policy or assign anything. Running a baseline is the step that
creates or updates the live policy and applies the assignment.

```text
This repository -> Saved Intune template in CIPP -> Baseline -> Live Intune policy
```

> Steps 3 to 8 deploy through **Baselines**, which replaced the classic
> Standards pages in CIPP 11.6. With Baselines switched on, CIPP hides the
> Standards pages. These steps were written on 25 December 2026 from CIPP's
> Baselines screens, documentation and source, and have not yet been run
> against a tenant. If a screen differs from what is described, follow the
> screen and correct this guide.

## Rules

- Start with one small, static pilot group. Never use All users or All devices
  for a first run.
- Deploy configuration before compliance, in separate baselines. Do not run
  compliance until a real pilot device is configured and working.
- Keep **Disable Scheduled Runs** on during the pilot.
- Turn on **Verify policy assignments** so CIPP checks the intended group.
- Check Conditional Access before deploying compliance. A compliant-device
  requirement can turn a policy problem into a user lockout.
- Never assign ASR Audit and ASR Enforced together.
- Do not replace a same-named live policy whose purpose and assignments have
  not been established.
- Never put Wi-Fi keys, Apple token files, certificates, private keys,
  Temporary Access Passes, enrollment tokens or customer secrets in this
  repository or in CIPP notes.

## 1. Get the templates into CIPP

1. **Register the repository.** Open **Tools → Catalog**, select **Add Source**,
   and enter `TJKANZLER/CIPP-Intune`.
2. **Import the templates.** Open **Tools → Template Library**, choose the
   repository under **Community Repository**, leave the branch as `main`, and
   select **Submit**. CIPP imports all 32 templates (23 policies, 8 assignment
   filters and the enrolment restriction) and re-imports them every seven days.
3. **Check the result.** All three pages are under **Intune**:
   - **Policy Templates** lists 23 templates named `Baseline - ...`, each with
     **Is Synced** ticked;
   - **Assignment Filter Templates** lists the 8 filters;
   - **Enrollment Restriction Templates** lists
     `Baseline - Windows - Block personal enrolment`.

Things to know:

- The catalog shows a policy by filename, such as
  `33-ios-supervised-device-restrictions`. Once imported, CIPP shows it by its
  display name, such as
  `Baseline - iOS/iPadOS (Supervised) - Device Restrictions`.
- The Template Library imports every policy file in the branch, not one
  platform or wave. CIPP's own warning is "Enabling this feature will overwrite
  templates with the same name."
- To import chosen policies once instead, select **Browse Catalog** on the
  **Policy Templates** page and import them from the **Community Catalog**. A
  template imported that way is not updated by the Template Library: CIPP skips
  it as imported manually. Use one method for a CIPP instance, not both.
- When a policy changes in this repository, CIPP's saved copy updates at the
  next weekly sync. The live policy in a tenant changes only when its baseline
  next runs.
- A synced template cannot be edited in CIPP. For a variation for one customer,
  use **Clone Template**; the copy is not synced and can be edited.

The name of the live policy in Intune is not always the name of the saved
template. For the Settings Catalog policies (files `10` to `21` and `34`) CIPP
uses the name stored inside the policy file, for example
`Baseline - Windows - Windows Firewall`, even when the saved template was
cloned or renamed in CIPP. Compliance, device
restriction, Edge app configuration and app protection policies are created
under the saved template's name. Look for the right name when you check the result in Intune.

A cloned or renamed template of a Settings Catalog file therefore still
resolves to the same live policy as the original. To give one a
customer-specific name in Intune, change `name` inside the policy.

## 2. Set the tenant's variables and prerequisites

Create the tenant-scoped CIPP variables before adding a dependent template to a
baseline. Values must come from the customer's supported estate and live Intune
objects; do not guess them.

**An unset variable is not caught by CIPP.** CIPP replaces a `%token%` only when
a custom variable of that name exists for the tenant or globally. A token with
no variable stays in the policy as literal text. CIPP's own template check
describes these as variables that "do not resolve ... and would deploy
literally" and raises it only as a warning; the Baselines deployment code
replaces variables and has no check for ones left over (CIPP source as read on
2026-12-25). The result would be, for example, a Factory Reset Protection
account of `%androidfrprecoveryaccount%` or a minimum OS version of
`%iosminimumosversion%` sent to Intune. Whether Intune then rejects or stores
that text has not been tested here. Step 4 therefore makes the variable check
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
| `iosminimumosversion` | `IntuneTemplate/40-ios-app-protection.json` | `minimumRequiredOsVersion` |
| `androidminimumosversion` | `IntuneTemplate/41-android-app-protection.json` | `minimumRequiredOsVersion` |
| `ioscompliancenotificationtemplateid` | `03-compliance-ios.json` | `notificationTemplateId` of the 24-hour notification action |

The app protection policies use the same OS floor as the compliance policies,
so a tenant has one minimum version per platform. A tenant that deploys only
app protection still needs the variable for each platform it deploys.

> **Raising a floor reaches personal phones at once.** Compliance warns the
> user first and blocks after seven days. App protection has no warning stage:
> a phone below the new floor is blocked from Outlook, Teams and the other
> Microsoft apps as soon as it picks up the changed policy. Before raising
> either variable on a tenant that uses app protection, check which versions
> the staff's own phones run, and tell the people who have to update. Set the
> Android floor to what the oldest personal phone in use can reach, not only to
> what the company phones run.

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

## 3. Create the baselines

Create one baseline for configuration and a separate one for compliance, per
platform. That keeps the assignment and rollback boundary easy to understand.

In a baseline, deploying a policy counts as a fix. With automatic fixing off, a
run only reports the policy as missing.

For configuration:

1. Open **Baselines** and select **Add Baseline**.
2. Name it clearly, for example `Customer - iOS Pilot - Configuration`.
3. Under **Assigned Tenants**, select only the intended tenant.
4. Turn on **Disable Scheduled Runs**.
5. Select **Add Standards** and add **Intune Template**. Do not search for the
   policy name in that window: the item is called **Intune Template**, and the
   policy is chosen inside it.
6. Under **Select Intune Template**, choose the saved policy by its full
   display name. Use the refresh button beside the list if it is empty or out
   of date.
7. Turn on **Automatically fix this when the setting drifts**.
8. Under **Who should this template be assigned to?**, choose
   **Assign to Custom Group** and enter the pilot group's name.
9. Turn on **Verify policy assignments**.
10. Add another **Intune Template** for each policy in the same configuration
    group, with the plus button on the standard's row. Then select
    **Save Baseline** and **Confirm**. Saving runs nothing.

For compliance, repeat the steps, but:

- name it `Customer - Platform Pilot - Compliance`;
- add only that platform's compliance policy;
- keep **Disable Scheduled Runs** on;
- save it without running it.

Compliance is deliberately separate so it cannot mark an unconfigured device as
noncompliant or combine unexpectedly with Conditional Access.

To reuse a set across tenants, tag its templates as a package with
**Add to package** on the **Policy Templates** page. Then add
**Intune Template Package** in place of the single templates and choose the
package under **Select a package of Intune Templates**. Keep compliance in its
own package.

### What to put in each baseline

#### Windows

| Baseline | Policies | What they do |
|---|---|---|
| Windows Wave 1 | Defender Antivirus; Firewall; ASR Audit | Turns on core protection and records risky application behaviour without ASR blocking. |
| Windows Wave 2 | BitLocker; Windows Hello; Security Hardening; Credential Guard; LAPS | Encrypts devices, protects sign-in and credentials, hardens Windows and manages the local admin password. |
| Windows Compliance | Windows Compliance, **or** Windows Compliance (other antivirus) | Checks whether antivirus, firewall, TPM, encryption and boot security are healthy, and requires a device password (minimum 8 characters, 15-minute lock). It does not check the Windows version. Pick the policy that matches the tenant's antivirus (see *Run compliance later*). |
| Windows ASR Enforcement | ASR Enforced | Blocks or warns on the risky behaviours previously observed by ASR Audit. |

Run ASR Audit for at least two weeks. Remove its assignment before assigning ASR
Enforced because the two policies control the same settings.

#### Android Enterprise fully managed

| Baseline | Policies | What they do |
|---|---|---|
| Android Configuration | Device Restrictions; Launcher and Branding; Microsoft Edge | Locks down the corporate phone, applies the managed home screen/wallpaper and configures the managed Edge browser. |
| Android Compliance | Android Fully Managed Compliance | Checks PIN, encryption, device integrity, operating-system version and security patch. |

Before configuration, Microsoft Launcher and Edge must be approved in Managed
Google Play and assigned as Required. This bundle is for corporate-owned,
single-user fully managed devices, not personal phones or shared kiosks.

#### iPhone and iPad

| Baseline | Policies | What they do |
|---|---|---|
| iOS Configuration | Supervised Device Restrictions; Managed Software Updates | Blocks personal Apple/iCloud use and risky data transfer while keeping approved business features; forces supported Apple updates after seven days. |
| iOS Compliance | iOS/iPadOS Compliance | Checks the six-digit passcode, jailbreak state and customer's minimum iOS version. |

Apple APNs, Automated Device Enrollment and Apps and Books must be working before
enrolling a real device. The pilot group contains corporate device objects, not
users. Do not run compliance until the supervised pilot device is enrolled,
updated and working.

#### App protection (phones and tablets, enrolled or personal)

| Baseline | Policies | What they do |
|---|---|---|
| App Protection | iOS/iPadOS App Protection; Android App Protection | Keeps work data inside Microsoft apps and behind a six-digit app PIN, on any phone or tablet. |

This baseline stands alone. It needs no enrolment, no configuration baseline
and no compliance policy, and it is the same for a personal phone and a
corporate one.

- **Assign to a group of users.** Under **Who should this template be assigned
  to?**, choose **Assign to Custom Group**. Intune does not accept All users or
  All devices for app protection, and CIPP refuses those choices.
- **Set the OS floor first.** `iosminimumosversion` and
  `androidminimumosversion` must exist for the tenant.
- **Check for an existing policy.** If the tenant already has an app protection
  policy for the same users, Intune applies both. Move the pilot users from the
  old policy to this one.
- **Pilot on a real phone of each platform.** Outlook, Teams and OneDrive must
  show the app protection prompt and ask for a PIN. Android needs the Company
  Portal app installed.
- **Then Conditional Access.** Enforce a Conditional Access policy that
  requires app protection only after the pilot phones show the policy applied.
  Until a user has a policy, that rule blocks their phone.

Apps from other vendors are not covered. Add a separate policy in Intune for
any the customer needs.

#### macOS

| Baseline | Policies | What they do |
|---|---|---|
| macOS Configuration | FileVault; Gatekeeper and Firewall | Encrypts the Mac, stores its recovery key in Intune, enables the firewall and restricts untrusted applications. |
| macOS Compliance | macOS Compliance | Checks FileVault, firewall, System Integrity Protection and Gatekeeper, and requires a password (minimum 8 characters, 15-minute lock). It does not check the macOS version. |

Prove FileVault on a pilot Mac before expanding beyond the pilot: FileVault
turns on, the disk encrypts and the recovery key is visible in Intune. The
policy enables FileVault in Setup Assistant with Microsoft's required **Defer**
setting; that combination has not yet been deployed from this repository.

#### Assignment filters

| Filter | Platform | Matches |
|---|---|---|
| `Baseline - Windows - Corporate devices` | Windows | Ownership is Corporate |
| `Baseline - Windows - Personal devices` | Windows | Ownership is Personal |
| `Baseline - iOS/iPadOS - Corporate devices` | iOS/iPadOS | Ownership is Corporate |
| `Baseline - iOS/iPadOS - Personal devices` | iOS/iPadOS | Ownership is Personal |
| `Baseline - Android Enterprise - Corporate devices` | Android Enterprise | Ownership is Corporate: fully managed, dedicated and corporate-owned work profile |
| `Baseline - Android Enterprise - Personal devices` | Android Enterprise | Ownership is Personal: a personally owned device with a work profile |
| `Baseline - macOS - Corporate devices` | macOS | Ownership is Corporate |
| `Baseline - macOS - Personal devices` | macOS | Ownership is Personal |

A filter narrows a policy's assignment by a property of the device. These go by
who owns it, as Intune records it. Every device policy in this baseline is
meant for company devices, so the corporate filters are the ones it uses: with
`Baseline - Windows - Corporate devices` in include mode, the Windows policies
skip a personal PC that someone has enrolled. The personal filters are there
for a policy meant only for devices staff own. No policy in the baseline uses
them.

A filter matters once a policy is assigned to users or to all devices. A pilot
group that holds only the pilot devices does not need one.

> **Before putting a corporate filter on a compliance policy**, open
> **Endpoint security → Device compliance → Compliance policy settings** in
> Intune and check that **Mark devices with no compliance policy assigned as**
> is **Not compliant**. Intune's default is **Compliant**. With the default, a
> personal device the filter skips has no compliance policy, so Intune should
> count it as compliant, and it would pass a Conditional Access policy that
> requires a compliant device without being checked at all. The
> `IntuneComplianceSettings` control in the Business Premium tier of
> `TJKANZLER/CIPPStandards` sets this, but only once that control is fixed
> automatically: until then it only reports. Changing the setting can block
> enrolled devices that have no compliance policy today, so look for them first.

To add filters to a tenant:

1. Make a baseline of their own, for example `Customer - Filters`.
2. Add **Assignment Filter Template** once for each filter and choose it under
   **Select Assignment Filter Template**. Add only the platforms the tenant
   uses.
3. Turn on **Automatically fix this when the setting drifts** for each. With it
   off, CIPP only reports the filter as missing.
4. Run the baseline, then check the filters are listed in Intune under
   **Tenant administration → Assignment filters**.

To use a filter on a policy, open the policy's **Intune Template** item in its
baseline. Enter the filter's full name under **Assignment filter name
(optional, wildcards allowed)** and leave **Assignment filter mode** on
**Include - assign to devices matching the filter**. Enter the name in full,
with no wildcard.

- **Add the filter to the tenant first.** If a policy names a filter the tenant
  does not have, CIPP reports an error and leaves the policy unassigned. It
  does not fall back to assigning without the filter.
- **Check ownership before relying on a corporate filter.** Look at the
  **Ownership** column in Intune's device list. Intune records an iPhone, iPad
  or Mac as Personal unless it was enrolled through Automated Device
  Enrollment, Apple Configurator (iPhone and iPad) or a device enrolment
  manager account, or its serial number was registered as a corporate
  identifier. A company Mac that a member of staff enrolled through Company
  Portal therefore shows as Personal, and
  a corporate filter would leave it without the baseline. Correct the
  ownership in Intune first. A device whose ownership is unknown matches
  neither filter.
- **Not on app protection.** Leave the filter name empty on the two app
  protection policies. They are assigned to users, and Intune does not support
  device filters on them. CIPP does not stop you: it sends whatever name is
  entered.
- **Change a filter here, not in Intune.** CIPP puts a filter's rule, platform
  and description back to the template's on the next run. With **Verify policy
  assignments** on, it also checks that the policy still carries the filter.

#### Block personal Windows enrolment

`Baseline - Windows - Block personal enrolment` is an Intune device platform
restriction for Windows with personally owned devices blocked. It stops staff
enrolling their own PCs, usually by accident when Windows offers to let the
organisation manage the device.

With it assigned to a user, Intune accepts a Windows enrolment from that user
only when:

- the PC is registered with Windows Autopilot;
- the PC is listed in Intune as a corporate identifier (manufacturer, model and
  serial number);
- it enrols through Group Policy or Configuration Manager co-management;
- it enrols from a bulk provisioning package;
- it is an Azure Virtual Desktop machine; or
- the user is a device enrolment manager.

Everything else is refused. That includes the routes a personal PC takes
(adding a work account in Windows Settings, MDM-only enrolment, Company Portal,
and "Allow my organization to manage my device" in a Microsoft 365 app), and it
also includes this:

> **A PC joined to Entra ID by signing in during Windows setup, or from Windows
> Settings, is refused unless it is registered with Autopilot or listed as a
> corporate identifier.** If that is how the customer sets up new PCs, assigning
> this restriction stops every new PC enrolling.
>
> **Two routes with Autopilot in their name are refused in the same way:**
> Windows Autopilot device preparation, and Autopilot for existing devices.
> Neither registers the PC beforehand.
>
> For any of these, register the PCs with Autopilot or add them as corporate
> identifiers first, or do not use the restriction.

Corporate identifiers are added in Intune under **Devices → Enrollment →
Corporate device identifiers**. They need Windows 11 22H2 (build 22621.3374) or
Windows 10 22H2 (build 19045.4598), or later. They also change how other PCs are
recorded: once a tenant has any Windows identifiers, a PC that joins Entra ID
and is not on the list enrols as Personal instead of Corporate, so a corporate
filter skips it. List every company PC, not some of them.

The template reaches the tenant **assigned to nobody**, and a restriction
assigned to nobody does nothing. CIPP then leaves the assignment alone, so the
groups are chosen in Intune and stay as chosen.

1. Find out how the customer's PCs are enrolled today, and how the next new PC
   will be. "Autopilot" is not enough of an answer: ask which kind. Do not go on
   until the warning above is settled.
2. Add **Enrollment Restriction Template** to a baseline and choose the
   restriction under **Select Enrollment Restriction Template**. The filters
   baseline will do. Turn on **Automatically fix this when the setting drifts**
   and run it.
3. In Intune, open **Devices → Enrollment → Device platform restriction →
   Windows restrictions**. The restriction is listed, with personally owned
   devices blocked and no assignment.
4. Assign it to a pilot group of users there. From a pilot account, enrol a PC
   the approved way: it must still work. Then try to add a work account with
   device management on a PC that is not the company's: Intune must refuse it.
5. When the customer agrees, assign it to all users.

- It is checked when a device enrols. Devices already enrolled are not
  affected.
- It applies to enrolments a user starts. Autopilot self-deploying and
  pre-provisioned enrolment, bulk enrolment and co-managed devices follow the
  tenant's default restriction instead.
- Intune applies the tenant's default restriction until a higher-priority one
  is assigned. If the tenant already has other Windows restrictions, check in
  Intune which one the pilot users will get. CIPP does not set or change the
  order.
- CIPP reports the control as compliant once the restriction exists with these
  settings. It does not report who the restriction is assigned to.
- To stop it, remove the assignment in Intune. To remove it, take the control
  out of the baseline first, or CIPP creates it again, unassigned.
- Microsoft describes enrolment restrictions as a barrier against mistakes, not
  a security feature. Conditional Access is what keeps an unmanaged device out.

`DefaultPlatformRestrictions` in the Enhanced tier of `TJKANZLER/CIPPStandards`
sets the tenant's default restriction for every platform at once and cannot be
tried on a group first. This template is the route for Windows that can. The
two do not conflict.

Neither the filters nor the restriction have been deployed to a tenant from
this repository.

## 4. Check before running

**Mandatory before the first run of any baseline that contains an Android or
iOS/iPadOS template:** open the tenant's Custom Variables in CIPP and confirm
that every variable listed in step 2 for the templates in that baseline exists
for this tenant (or globally) and holds the real value. Check the spelling of
each name against the table. CIPP does not stop a run for a missing variable;
it sends the `%token%` text to Intune. After the run, open the live policy in
Intune and confirm the field shows the real value and no `%`.

Before selecting **Run Baseline Now**, capture the change reference and verify:

- the correct customer tenant is the only tenant selected;
- the correct saved template is shown and is the latest imported copy;
- the assignment is exactly the pilot group, with no exclusion or broad target;
- **Verify policy assignments** is on;
- **Disable Scheduled Runs** is still on;
- every tenant variable from step 2 exists and holds a real value (mandatory
  check above);
- no same-named live policy has an unexplained purpose or assignment;
- compliance and compliant-device Conditional Access are still outside the
  configuration wave;
- a rollback/export of the affected current configuration exists where needed.

For iOS, run the deep audit at every gate:

```powershell
./automation/Test-IosCorporateTenant.ps1 -ConfigPath /secure/path/ios.json
```

## 5. Run the configuration pilot

1. On the configuration baseline's row only, choose **Run Baseline Now**, pick
   the tenant under **Select Tenant** and select **Confirm**.
2. Wait for the run to finish and review each policy's result on the
   **Alignment** tab in **Baselines**.
3. Open the customer's Intune tenant and confirm the live policies have the
   intended type and values, target only the pilot group, and that no setting
   shows a `%variablename%` placeholder.
4. Sync the pilot device and wait for each configuration policy to report
   success.
5. Test encryption and recovery, sign-in, applications, networking, updates and
   the customer's normal work on the actual device. The platform-specific
   checks are in [POLICY-GUIDE.md](POLICY-GUIDE.md).
6. Record the result and any accepted exceptions in the change ticket.

Do not treat a successful CIPP job as proof that the device works. The real
pilot device must be tested.

Do not proceed when a setting reports conflict, error or not applicable without
understanding why. Verify security-critical outcomes directly: recovery-key
escrow, actual OS version, firewall state, managed app identity, supervision and
enrollment method.

## 6. Run compliance later

After configuration is healthy:

1. For Windows, pick the compliance policy that matches the antivirus on the
   PCs. Use `Baseline - Windows - Compliance` where Microsoft Defender Antivirus
   is the active product. Use `Baseline - Windows - Compliance (other antivirus)`
   where another product is, such as a third-party EDR that replaces Defender.
   Never put both in the baseline. The first policy requires the Defender
   service, real-time protection and up-to-date Defender security intelligence.
   Microsoft documents that Defender Antivirus is disabled automatically when a
   non-Microsoft antivirus is installed on a PC that is not onboarded to
   Defender for Endpoint, so every such PC would be marked non-compliant. This
   is from Microsoft's documentation and has not been tested on a device:
   confirm it on one pilot PC before the pilot group.
2. For Android and iPhone/iPad, confirm the customer's minimum OS (and Android
   patch level) variables are correct. Where the tenant also has the app
   protection policies, changing a minimum OS here changes them too: read the
   warning in step 2 first. Windows and macOS compliance in this repository have
   no minimum OS check.
3. Confirm compliance notifications and grace period are correct. CIPP sets
   these only when it first creates the compliance policy; after that, change
   them on the live policy in Intune.
4. For Windows and macOS, tell users a device password of at least 8 characters
   is required. Windows users may be asked to change their password even if it
   already meets the rule.
5. Check whether Conditional Access requires a compliant device. If it does, or
   will, check how Intune treats a device with no compliance policy: see the
   warning under *Assignment filters*.
6. Confirm emergency-access accounts and enrollment are not accidentally blocked.
7. Open the separate compliance baseline.
8. Confirm the pilot group is the only assignment.
9. Choose **Run Baseline Now** and pick the tenant.
10. Sync the pilot and confirm it becomes compliant in both Intune and Entra.
11. Observe the full grace period before introducing access enforcement.

Any compliant-device Conditional Access policy should begin in report-only.

The Android bootstrap in `automation/` is the exception to item 3 above: with
`-Apply` it rewrites the Android compliance actions itself.

## 7. Expand to production

1. Obtain approval from the pilot results.
2. Add one controlled production group or wave at a time.
3. Run the baseline manually.
4. Check device results and support impact.
5. Repeat until the approved estate is covered.
6. Clear **Disable Scheduled Runs** and save the baseline, so CIPP runs it
   twice a day, only after repeated manual runs are safe.

The schedule lets CIPP detect and remediate later drift.

When a policy changes in this repository:

1. review the change and its `CHANGELOG.md` entry;
2. wait for the weekly sync, then confirm on the **Policy Templates** page that
   there is still exactly one saved copy;
3. run the tenant's baseline manually against the pilot group;
4. verify the live policy and the pilot device;
5. then let the normal schedule resume.

## 8. If something goes wrong

A CIPP baseline is desired-state enforcement, not a transactional deployment.
Switching a schedule off does not undo settings already applied.

1. Turn **Disable Scheduled Runs** on for the baseline and do not run it again.
2. Identify the exact policy and affected group in Intune.
3. Remove or correct only that assignment or policy, or restore the recorded
   prior value, using the approved change plan.
4. Sync and retest the affected device.
5. Record the cause, rollback and any customer exception, with an owner and
   review date.
6. Correct the template in this repository only if the change applies to every
   tenant using it.

Special cases:

- Never deploy ASR audit and ASR enforced together; unassign audit when moving to
  enforcement.
- Confirm BitLocker/FileVault keys are retrievable before changing encryption
  assignments.
- A device losing compliance can be blocked by Conditional Access even after a
  configuration policy is removed; check both control planes.
- Do not release an Apple device from ABM as a troubleshooting shortcut.

Important checks:

- BitLocker/FileVault: confirm the recovery key is retrievable.
- ASR: confirm Audit and Enforced are not both assigned.
- Compliance: check Conditional Access as well as Intune.
- iOS: do not remove a device from Apple Business Manager to fix enrollment.
- Empty template picker: use the refresh button inside the Intune Template card.
- Policy missing from **Add Standards**: add **Intune Template** first, then
  select the policy inside it.
- Updated repository but old live policy: the saved template updates at the next
  weekly sync; the live policy updates when its baseline next runs.

When unsure, stop before **Run Baseline Now** and ask another technician to
review the tenant, template, group and expected user impact.

## 9. What to record

For every rollout, retain:

- customer, tenant ID, change reference and approving technician;
- repository commit and saved CIPP template ID;
- baseline name/ID, schedule state and exact assignment group;
- live Intune policy ID and concrete Graph type;
- pilot device serial/ID, check-in, result and actual tested state;
- accepted exceptions, owner and review date;
- rollback/export location;
- Apple/Google token renewal ownership where applicable.

Customer-specific identifiers and secrets belong in the approved customer system,
not in this reusable repository.
