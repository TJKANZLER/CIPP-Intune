# Repeatable Android fully managed deployment

Use CIPP for reusable policy content and scheduled drift remediation. Use the
bootstrap script for tenant-specific objects that CIPP templates cannot safely
carry, especially groups, app object IDs, enrollment targeting and Wi-Fi secrets.

## CIPP-owned configuration

Import these four templates from the community repository:

1. `Baseline - Android Enterprise (Fully Managed) - Device Restrictions`
2. `Baseline - Android Enterprise (Fully Managed) - Launcher and Branding`
3. `Baseline - Android Enterprise - Microsoft Edge`
4. `Baseline - Android Enterprise (Fully Managed) - Compliance`

Create these tenant-scoped CIPP variables before deployment:

- `androidwallpaperurl` — direct public HTTPS wallpaper URL
- `androidedgeappid` — tenant Intune mobile-app object ID for Edge
- `androidminimumosversion` — supported Android floor, for example `14`
- `androidminimumsecuritypatchlevel` — patch floor in `YYYY-MM-DD` format
- `androidfrprecoveryaccount` — tested corporate Google recovery account
- `androidcompliancenotificationtemplateid` — tenant Intune compliance notification template GUID

Add the
first three templates to a CIPP package named `Android Fully Managed -
Configuration`. Put compliance in a separate package named `Android Fully Managed
- Compliance` so it cannot be enabled before configuration is healthy.

Create a CIPP baseline for the configuration package:

- Standard: **Intune Template Package**
- Package: `Android Fully Managed - Configuration`
- **Automatically fix this when the setting drifts**: **On**
- Assignment: **Assign to Custom Group**
- Group: the tenant's Android pilot group
- **Verify policy assignments**: **On**
- **Disable Scheduled Runs**: **On** during the pilot. Clear it after
  validation.

Create the compliance baseline separately and run it only after a pilot device
is configured, updated and healthy. A CIPP baseline compares the deployed policy
to the saved template and can correct drift on later runs; a one-off Deploy
Policy action does not provide that lifecycle.

## Tenant bootstrap

Copy `android-fully-managed.example.config` outside the public repository and fill
in the tenant names, compliance floors, FRP recovery account, Wi-Fi name and app
matrix. Never add a Wi-Fi PSK to the JSON.

```powershell
# Read-only plan
./automation/Invoke-AndroidFullyManagedTenant.ps1 -ConfigPath /path/to/tenant.json

# Apply the reviewed plan. The Wi-Fi PSK is requested securely if needed.
./automation/Invoke-AndroidFullyManagedTenant.ps1 -ConfigPath /path/to/tenant.json -Apply

# Explicit key rotation; ordinary reruns leave the existing key untouched.
./automation/Invoke-AndroidFullyManagedTenant.ps1 -ConfigPath /path/to/tenant.json -Apply -RotateWifiKey
```

The script is safe to rerun. It discovers objects by exact display name, refuses
duplicates and verifies newly created assignments. Managed Google Play apps and a
default corporate-owned fully managed enrollment profile remain manual
prerequisites because their approval/token flows require an administrator.

### What `-Apply` writes

Without `-Apply` nothing is written. With it, the script:

- creates any missing Pilot, Drivers and Office security groups;
- sets the enrollment profile's device name template and makes the pilot group
  its enrollment-time group;
- PATCHes `osMinimumVersion` and `minAndroidSecurityPatchLevel` on the
  CIPP-deployed compliance policy when they differ from `Compliance` in the
  configuration file;
- replaces that policy's noncompliance actions when they are not a block at
  168 hours (plus a notification at 24 hours when
  `Compliance.NotificationTemplateId` is set);
- PATCHes `factoryResetDeviceAdministratorEmails` on the CIPP-deployed
  restrictions policy to the single `FactoryResetRecoveryAccount` when the live
  list does not already contain it;
- creates the Wi-Fi profile, rewrites it on `-RotateWifiKey`, and assigns it to
  the pilot group;
- adds the configured app assignments to the Drivers and Office groups. These
  are the only two app targets the script accepts: an `Apps` entry with
  `"Group": "Pilot"` is rejected. Assign Microsoft Launcher and Microsoft Edge
  to the pilot group yourself in Intune.

The OS floor, patch floor and FRP account are therefore held in two places: the
CIPP tenant variables and this configuration file. Keep them identical. If they
differ, this script and the next CIPP baseline run that fixes each overwrite
the other's value.

`FactoryResetRecoveryAccount` is required. The script stops before contacting
Graph if it is missing, blank or not a single account address, so it cannot
write an empty Factory Reset Protection account.

## Per-tenant manual decisions

- Approve the required applications in Managed Google Play, then sync Intune.
- Assign Microsoft Launcher and Microsoft Edge as Required to the pilot group in
  Intune. The bootstrap only assigns apps to the Drivers and Office groups.
- Create/export the fully managed enrollment QR or configure Zero-touch/Knox.
- Decide who belongs in the Drivers and Office groups.
- Pilot Conditional Access in report-only before requiring compliant devices.
- Keep the Wi-Fi PSK in the password manager, not CIPP variables or Git.
- Confirm the FRP recovery Google account is controlled and tested.

---

# Repeatable iOS/iPadOS corporate supervised deployment

Use Apple Business Manager Automated Device Enrollment (ADE), supervision, user
affinity and Setup Assistant with modern authentication. Apple setup is not an
Android token-equivalent workflow: APNs, ADE and Apps and Books are separate Apple
prerequisites with separate annual renewals.

## CIPP-owned iOS configuration

Import these templates from the community repository:

1. `Baseline - iOS/iPadOS (Supervised) - Device Restrictions`
2. `Baseline - iOS/iPadOS (Supervised) - Managed Software Updates`
3. `Baseline - iOS/iPadOS - Compliance`

Define these tenant-scoped CIPP variables before deploying compliance:

- `iosminimumosversion` — the floor supported by the customer-approved hardware
- `ioscompliancenotificationtemplateid` — an existing Intune compliance notification GUID

Put the first two templates in `iOS Corporate - Configuration`. Put compliance in
`iOS Corporate - Compliance`. Use CIPP Standards with **Remediate**, the static iOS
pilot group, and **Verify assignments**. Keep the Standards schedule disabled; run
configuration manually, validate a real ADE-enrolled device, and only then run the
compliance package manually.

## Apple and tenant bootstrap

Copy `ios-corporate.example.config` outside the public repository. Fill in names only;
never put APNs certificate material, ADE `.p7m` files, Apps and Books token files,
Wi-Fi keys or enrollment payloads in JSON or Git.

`AdeTokenName` must match the ADE token's name exactly as Intune shows it (Graph
`tokenName` on the token object).

Record the exact existing group object IDs in `GroupObjectIds`; the audit rejects a
same-named replacement. `SupportedModels` is an explicit allow-list of the exact
model strings returned by Intune. It is checked against the enrolled pilot
devices only: the Apple Business Manager device list that Graph returns has no
model field, so those audit rows are informational. Set `PrerequisiteMaxSyncAgeDays` (normally `7`)
to the maximum acceptable age of a successful ADE or Apps and Books sync. Record a
named Apple-account custodian and renewal reminders under `RenewalOwnership`.

After Apps and Books has synced, add each app's `IntuneAppId`, `BundleId` and
`AppStoreUrl` to the private configuration. These are identifiers, not secrets,
and let the audit distinguish the intended Apps and Books app from a same-named
public Store object. Leave them unset only during the prerequisites wave.

The pilot group must contain device objects only. After enrollment, resolve the
new supervised Entra device by serial number and add that device object to the
pilot group; place the user in the appropriate role group separately. Record the
reviewed emergency-access principals and the completed Setup Assistant/MFA/TAP
test under `ConditionalAccessReview`.

`Wallpaper` is optional. Point `ImagePath` at a private local PNG/JPG/JPEG file
outside the repository and select `lockScreen`, `homeScreen` or
`lockAndHomeScreens`. The bootstrap rejects empty files, invalid signatures and
images of 750 KB or larger, never prints the base64 content, and verifies the
live image hash after every write. Wallpaper deployment requires a supervised
device and remains in the configuration wave.

```powershell
# Read-only plan
./automation/Invoke-IosCorporateTenant.ps1 -ConfigPath /path/to/tenant.json

# Apply only after APNs, ADE and Apps and Books report healthy
./automation/Invoke-IosCorporateTenant.ps1 -ConfigPath /path/to/tenant.json -Apply

# Deliberate Wi-Fi key rotation
./automation/Invoke-IosCorporateTenant.ps1 -ConfigPath /path/to/tenant.json -Apply -RotateWifiKey

# Every run after the compliance policy has been assigned to the pilot group
./automation/Invoke-IosCorporateTenant.ps1 -ConfigPath /path/to/tenant.json -ComplianceWave
```

`-ComplianceWave` tells the bootstrap which assignment state to expect. It is a
command-line switch; the bootstrap does not read `RolloutWave` from the tenant
JSON (only the audit does).

- Without `-ComplianceWave`, the compliance policy must have no assignments. Once
  the compliance baseline has assigned it, a run without the switch reports
  `CIPP assignment mismatch: Compliance` and `-Apply` refuses to continue.
- With `-ComplianceWave`, the compliance policy must exist and have exactly one
  direct pilot-group assignment. The wallpaper profile and the Wi-Fi pilot
  assignment steps are skipped; Wi-Fi creation or key rotation and app
  assignments still run.

In both modes the restrictions and managed-update policies must each have
exactly one assignment, the pilot group. After either policy is assigned to a
further group the bootstrap reports a mismatch and `-Apply` refuses, including
`-Apply -RotateWifiKey`. This is a known limitation.

When `-Apply` stops on a policy prerequisite, any missing security groups have
already been created in that run; the error message names them.

With `-Apply` the script creates only: missing static groups; the optional
wallpaper profile when `Wallpaper` is configured (it uploads the image from
`Wallpaper.ImagePath` and updates the profile when the image or location
changes); a correctly typed iOS Basic WPA2 Personal Wi-Fi profile; the
pilot-group assignments of those two profiles; and the reviewed app assignments.
Required apps default to `isRemovable: false`; Available apps default to
`isRemovable: true`, with an optional per-app `IsRemovable` boolean override in
the tenant configuration.

It refuses duplicate display names, never changes CIPP-owned policy content, and
stops before writing when an Apple prerequisite is absent. After writing it reads
back the wallpaper profile (including the image hash), the Wi-Fi profile's
non-secret settings and each new assignment. A newly created group is not read
back, and Graph exposes no key state for an iOS Wi-Fi profile, so a rotated key
cannot be confirmed from the tenant; test it on a device.

ADE token upload, Apple device assignment, Apps and Books token upload/app
acquisition and Company Portal selection in the enrollment profile remain manual
Apple or Intune portal steps. Wallpaper upload is not one of them.

Run the deep audit at every gate:

```powershell
./automation/Test-IosCorporateTenant.ps1 -ConfigPath /path/to/tenant.json
```

Set the tenant JSON `RolloutWave` to `Prerequisites`, `Configuration`, then
`Compliance` as each gate is approved. The audit changes its assignment and device
expectations accordingly and exits non-zero for failures or unresolved decisions.
If the two CIPP-owned configuration policies are deliberately staged to an empty,
device-only pilot group before Apple prerequisites are complete, set
`CippConfigurationAssignmentsStaged` to `true`. This changes only the expected
assignment state for restrictions and managed updates; it does not treat Wi-Fi,
apps, wallpaper, enrollment or the physical pilot as complete.
