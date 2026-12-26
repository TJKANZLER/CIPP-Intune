#!/usr/bin/env python3
"""
Validate the hand-authored policies in this baseline against the Microsoft Graph beta
schemas they target.

A wrong property name or a wrong enum string does not fail loudly. Graph usually accepts
the payload and silently ignores what it does not recognise, so the policy deploys, reports
success, and simply never applies the control you thought you configured. This script
catches that class of error before it reaches a tenant. It found a fabricated
`safeBootBlocked` property on first run.

Checks performed:
  1. every JSON file parses
  2. every property name exists in the target resource's documented property table
  3. every string value assigned to a documented enum property is a documented value
  4. compliance policies contain exactly one valid block action
  5. every Settings Catalog definition and choice exists in CIPP's current catalog
  6. generated Settings Catalog files carry no tenant-specific Graph scaffolding
  7. no unexpected setting overlap exists between separate policies
  8. the rollout manifest covers every policy exactly once and contains no orphan entries
  9. CIPP replacement tokens are explicitly allowlisted
 10. separate hand-authored policies for the same Graph resource do not configure the same setting
 11. the embedded Microsoft Edge managed-app payload has the expected package, keys and value types
 12. the supervised iOS restrictions and declarative update policy preserve their safety-critical posture
 13. the two Windows compliance policies differ only in the three Microsoft Defender checks
 14. the macOS FileVault policy keeps Defer enabled alongside enablement in Setup Assistant
 15. the two app protection policies carry no tenant data, never wipe on a failed check, cover
     every Microsoft app on every device type, and agree with each other on shared settings

Run:  python3 validate.py
      python3 validate.py --refresh   # force fresh Microsoft/CIPP schema data

Schemas are fetched from the public microsoft-graph-docs-contrib repo and cached in
.schema-cache/. Delete that directory to force a refresh.

With --refresh, a download that fails is an error: the run exits non-zero and does
not report the policies as valid, because they were only checked against the old
cached copy. Without --refresh, a failed refresh of an expired cache is a warning.
"""

import argparse
import base64
import json
import pathlib
import re
import sys
import time
import urllib.request

HERE = pathlib.Path(__file__).parent
CACHE = HERE / ".schema-cache"
DOCS_RAW = (
    "https://raw.githubusercontent.com/microsoftgraph/microsoft-graph-docs-contrib"
    "/main/api-reference/beta/resources"
)
CIPP_CATALOG_URL = (
    "https://raw.githubusercontent.com/KelvinTegelaar/CIPP-API/"
    "master/Config/intuneCollection.json"
)

# Hand-authored file -> the Graph resource it must conform to.
HAND_AUTHORED = {
    "01-compliance-windows.json": "intune-deviceconfig-windows10compliancepolicy",
    "05-compliance-windows-other-antivirus.json": "intune-deviceconfig-windows10compliancepolicy",
    "02-compliance-android-fully-managed.json": "intune-deviceconfig-androiddeviceownercompliancepolicy",
    "03-compliance-ios.json": "intune-deviceconfig-ioscompliancepolicy",
    "04-compliance-macos.json": "intune-deviceconfig-macoscompliancepolicy",
    "30-android-device-restrictions.json": "intune-deviceconfig-androiddeviceownergeneraldeviceconfiguration",
    "31-android-launcher-branding.json": "intune-deviceconfig-androiddeviceownergeneraldeviceconfiguration",
    "IntuneTemplate/32-android-edge-browser.json": "intune-apps-androidmanagedstoreappconfiguration",
    "33-ios-supervised-device-restrictions.json": "intune-deviceconfig-iosgeneraldeviceconfiguration",
    "IntuneTemplate/40-ios-app-protection.json": "intune-mam-iosmanagedappprotection",
    "IntuneTemplate/41-android-app-protection.json": "intune-mam-androidmanagedappprotection",
}

ALLOWED_CIPP_TOKENS = {
    "androidcompliancenotificationtemplateid",
    "androidedgeappid",
    "androidfrprecoveryaccount",
    "androidminimumosversion",
    "androidminimumsecuritypatchlevel",
    "androidwallpaperurl",
    "ioscompliancenotificationtemplateid",
    "iosminimumosversion",
}
PASSTHROUGH_PERCENT_VARS = {"systemroot"}
POLICY_IDENTITY_FIELDS = {"@odata.type", "displayName", "description", "roleScopeTagIds"}

# Present on the payload but not in the resource's own property table: the type
# discriminator, inherited naming fields, and the scheduledActionsForRule relationship
# (required by Graph when creating any compliance policy).
NOT_IN_PROPERTY_TABLE = {
    "@odata.type",
    "displayName",
    "description",
    "roleScopeTagIds",
    "scheduledActionsForRule",
}

# Scaffolding that must not survive into a generated Settings Catalog template.
FORBIDDEN_IN_GENERATED = [
    ("@odata.id", "tenant-specific policy path"),
    ("@odata.context", "Graph response metadata"),
    ("@odata.editLink", "tenant-specific edit path"),
    ("createdDateTime", "source-tenant timestamp"),
    ("lastModifiedDateTime", "source-tenant timestamp"),
    ("settingCount", "derived field Graph rejects on write"),
    ("creationSource", "source-tenant provenance"),
    ("#microsoft.graph.assign", "Graph action stub"),
]

EDGE_BOOLEAN_SETTINGS = {
    "DefaultBrowserSettingEnabled",
    "EdgeNewTabPageLayoutUserSelectable",
    "EdgeCopilotEnabled",
    "EdgeDisableShareUsageData",
    "EdgeMyApps",
    "HideFirstRunExperience",
    "EdgeDefaultHTTPS",
    "SmartScreenEnabled",
    "SmartScreenPuaEnabled",
    "PreventSmartScreenPromptOverride",
    "PasswordManagerEnabled",
    "BiometricAuthenticationBeforeFilling",
}
EDGE_STRING_SETTINGS = {
    "EdgeNewTabPageLayout": {"focused"},
}
EDGE_CIPP_TEMPLATE_GUID = "1512f9e1-09af-5411-b1c5-febc1d8af922"

# Files stored in CIPP's own template format: file -> (fixed template GUID, CIPP template type).
# The GUID is the template's row in CIPP. Changing it makes CIPP import a second copy.
NATIVE_TEMPLATES = {
    "IntuneTemplate/32-android-edge-browser.json": (EDGE_CIPP_TEMPLATE_GUID, "AppConfiguration"),
    "IntuneTemplate/40-ios-app-protection.json": ("22480bbe-f849-5368-95ae-cec5405dc450", "AppProtection"),
    "IntuneTemplate/41-android-app-protection.json": ("81505cb7-30d2-5bd7-90a3-45b4142c1f90", "AppProtection"),
}

APP_PROTECTION = {
    "IntuneTemplate/40-ios-app-protection.json": "#microsoft.graph.iosManagedAppProtection",
    "IntuneTemplate/41-android-app-protection.json": "#microsoft.graph.androidManagedAppProtection",
}
# Read-only or tenant-specific properties Graph returns on a read. CIPP strips most of them on
# deploy, but a template that carries them is a capture from a tenant, not a baseline.
APP_PROTECTION_FORBIDDEN = {
    "id", "version", "createdDateTime", "lastModifiedDateTime", "isAssigned",
    "deployedAppCount", "apps", "assignments",
}
# Shared settings that are allowed to differ between the iOS/iPadOS and Android policies.
APP_PROTECTION_PLATFORM_FIELDS = {"@odata.type", "displayName", "description", "minimumRequiredOsVersion"}
# The posture both policies must keep: property -> required value.
APP_PROTECTION_REQUIRED = {
    "appGroupType": "allMicrosoftApps",
    "targetedAppManagementLevels": "unspecified",
    "allowedInboundDataTransferSources": "allApps",
    "allowedOutboundDataTransferDestinations": "managedApps",
    "allowedDataStorageLocations": ["oneDriveForBusiness", "sharePoint"],
    "notificationRestriction": "blockOrganizationalData",
    "allowedOutboundClipboardSharingLevel": "managedAppsWithPasteIn",
    "allowedOutboundClipboardSharingExceptionLength": 0,
    "dataBackupBlocked": True,
    "saveAsBlocked": True,
    "deviceComplianceRequired": True,
    "appActionIfDeviceComplianceRequired": "block",
    "appActionIfUnableToAuthenticateUser": "block",
    "pinRequired": True,
    "simplePinBlocked": True,
    "managedBrowserToOpenLinksRequired": True,
    "managedBrowser": "microsoftEdge",
    "appActionIfMaximumPinRetriesExceeded": "block",
    "maximumPinRetries": 5,
    "disableAppPinIfDevicePinIsSet": False,
    # Off, so the list of allowed sources is not used. Graph returns an empty list for a policy
    # made in the Intune portal with this off.
    "blockDataIngestionIntoOrganizationDocuments": False,
    "allowedDataIngestionLocations": [],
}
# The same for the settings only one platform has. The OS floor must be that platform's own
# variable: no Android version reaches an iOS floor, so the wrong one blocks every phone.
APP_PROTECTION_REQUIRED_BY_PLATFORM = {
    "IntuneTemplate/40-ios-app-protection.json": {
        "minimumRequiredOsVersion": "%iosminimumosversion%",
        "appDataEncryptionType": "whenDeviceLocked",
        "faceIdBlocked": False,
    },
    "IntuneTemplate/41-android-app-protection.json": {
        "minimumRequiredOsVersion": "%androidminimumosversion%",
        "screenCaptureBlocked": True,
        "encryptAppData": True,
        "disableAppEncryptionIfDeviceEncryptionIsEnabled": False,
        "requiredAndroidSafetyNetDeviceAttestationType": "basicIntegrityAndDeviceCertification",
        "requiredAndroidSafetyNetEvaluationType": "basic",
        "appActionIfAndroidSafetyNetDeviceAttestationFailed": "block",
        "requiredAndroidSafetyNetAppsVerificationType": "enabled",
        "appActionIfAndroidSafetyNetAppsVerificationFailed": "block",
        "deviceLockRequired": True,
        "appActionIfDeviceLockNotSet": "block",
        # Microsoft: the Knox check applies to every targeted device, so it locks out other makes.
        "appActionIfSamsungKnoxAttestationRequired": None,
        # What Graph returns for a policy with no exempted app: one entry with an empty value.
        "exemptedAppPackages": [{"name": "Default", "value": ""}],
    },
}
# Values of a wipe threshold (minimumWipeOsVersion and the like) that mean "not set".
WIPE_NOT_SET = (None, 0, "0000-00-00")
# Assignment filters and the enrolment restriction, stored in CIPP's own template format.
# file -> (fixed template GUID, display name, Graph platform, ownership the rule matches).
# CIPP finds a filter on a tenant by its display name and a policy names its filter the same
# way, so neither the GUID nor the name can change once a tenant has the filter.
ASSIGNMENT_FILTERS = {
    "AssignmentFilterTemplate/windows-corporate-devices.json": (
        "918e7088-470f-5760-97cd-9813466f9d8f", "Baseline - Windows - Corporate devices", "windows10AndLater", "Corporate"),
    "AssignmentFilterTemplate/windows-personal-devices.json": (
        "d13e265a-df9e-513b-9131-3f53843367a9", "Baseline - Windows - Personal devices", "windows10AndLater", "Personal"),
    "AssignmentFilterTemplate/ios-corporate-devices.json": (
        "77c1ee55-040c-575c-bdb7-4b05923ca8dd", "Baseline - iOS/iPadOS - Corporate devices", "iOS", "Corporate"),
    "AssignmentFilterTemplate/ios-personal-devices.json": (
        "88c3cae8-d9f8-57c7-98ad-637943e01e5c", "Baseline - iOS/iPadOS - Personal devices", "iOS", "Personal"),
    "AssignmentFilterTemplate/android-corporate-devices.json": (
        "863a9204-7753-51a3-9fba-935bbdc350f6", "Baseline - Android Enterprise - Corporate devices", "androidForWork", "Corporate"),
    "AssignmentFilterTemplate/android-personal-devices.json": (
        "6dcb7f97-b3b6-5d68-b19b-28648946b288", "Baseline - Android Enterprise - Personal devices", "androidForWork", "Personal"),
    "AssignmentFilterTemplate/macos-corporate-devices.json": (
        "3ee14c66-b125-5a7b-b5c9-60d2f6d8d37b", "Baseline - macOS - Corporate devices", "macOS", "Corporate"),
    "AssignmentFilterTemplate/macos-personal-devices.json": (
        "67d94ed4-3e0d-5fd2-bc15-46fd1e68a07d", "Baseline - macOS - Personal devices", "macOS", "Personal"),
}
# CIPP writes a filter's description to every tenant and grades it, so it is pinned like the rule.
ASSIGNMENT_FILTER_DESCRIPTIONS = {
    "AssignmentFilterTemplate/android-corporate-devices.json": (
        "Matches Android Enterprise devices whose ownership in Intune is Corporate. Fully "
        "managed, dedicated and corporate-owned work profile devices all count. Use it in "
        "include mode on the Android Enterprise policies in the baseline so they skip a personal "
        "phone with a work profile. Before using it on a compliance policy, set Intune to mark "
        "devices with no compliance policy as not compliant: see DEPLOYMENT.md."),
    "AssignmentFilterTemplate/android-personal-devices.json": (
        "Matches Android Enterprise devices whose ownership in Intune is Personal. That is a "
        "personally owned device with a work profile. For a policy meant only for devices staff "
        "own. No policy in the baseline uses it."),
    "AssignmentFilterTemplate/ios-corporate-devices.json": (
        "Matches iPhones and iPads whose ownership in Intune is Corporate. Use it in include "
        "mode on the iOS/iPadOS policies in the baseline so they skip a personal iPhone or iPad. "
        "Before using it on a compliance policy, set Intune to mark devices with no compliance "
        "policy as not compliant: see DEPLOYMENT.md."),
    "AssignmentFilterTemplate/ios-personal-devices.json": (
        "Matches iPhones and iPads whose ownership in Intune is Personal. For a policy meant "
        "only for devices staff own. No policy in the baseline uses it."),
    "AssignmentFilterTemplate/macos-corporate-devices.json": (
        "Matches Macs whose ownership in Intune is Corporate. Use it in include mode on the "
        "macOS policies in the baseline so they skip a personal Mac. Before using it on a "
        "compliance policy, set Intune to mark devices with no compliance policy as not "
        "compliant: see DEPLOYMENT.md."),
    "AssignmentFilterTemplate/macos-personal-devices.json": (
        "Matches Macs whose ownership in Intune is Personal. For a policy meant only for devices "
        "staff own. No policy in the baseline uses it."),
    "AssignmentFilterTemplate/windows-corporate-devices.json": (
        "Matches Windows devices whose ownership in Intune is Corporate. Use it in include mode "
        "on the Windows policies in the baseline so they skip a personal PC. Before using it on "
        "a compliance policy, set Intune to mark devices with no compliance policy as not "
        "compliant: see DEPLOYMENT.md."),
    "AssignmentFilterTemplate/windows-personal-devices.json": (
        "Matches Windows devices whose ownership in Intune is Personal. For a policy meant only "
        "for devices staff own. No policy in the baseline uses it."),
}
ASSIGNMENT_FILTER_KEYS = {"displayName", "description", "platform", "rule", "assignmentFilterManagementType", "GUID"}
# CIPP matches a filter name with -like when it assigns a policy, so these would act as wildcards.
WILDCARD_CHARACTERS = set("*?[]")

ENROLMENT_RESTRICTION_FILE = "EnrollmentRestrictionTemplate/windows-block-personal-enrolment.json"
ENROLMENT_RESTRICTION_GUID = "8d6dd27d-f921-5773-903a-ed0b706c4254"
# Every setting of the restriction, exactly. AssignTo "On" is CIPP's value for "do not assign":
# the restriction reaches a tenant assigned to nobody, and CIPP then leaves its assignment alone.
ENROLMENT_RESTRICTION_SETTINGS = {
    "displayName": "Baseline - Windows - Block personal enrolment",
    "description": (
        "Stops a Windows device enrolling in Intune unless it is registered with Autopilot, "
        "listed as a corporate identifier, or enrolled in bulk, by Group Policy, by "
        "co-management or with a device enrolment manager account. Arrives unassigned and does "
        "nothing until it is assigned to users in Intune."),
    "platform": "windows",
    "priority": None,
    "platformBlocked": False,
    "personalDeviceEnrollmentBlocked": True,
    "osMinimumVersion": "",
    "osMaximumVersion": "",
    "deviceAdminPlatformBlocked": False,
    "deviceAdminPersonalDeviceEnrollmentBlocked": False,
    "deviceAdminOsMinimumVersion": "",
    "deviceAdminOsMaximumVersion": "",
    "deviceAdminBlockedManufacturers": [],
    "AssignTo": "On",
    "customGroup": "",
    "GUID": ENROLMENT_RESTRICTION_GUID,
}

ISO_DURATION = re.compile(r"^P(?:\d+D)?(?:T(?:\d+H)?(?:\d+M)?(?:\d+S)?)?$")


# URLs that an explicit --refresh could not download. main() fails the run if any exist.
REFRESH_FAILURES = []


def cached_download(url, cached, refresh=False, max_age_hours=24):
    CACHE.mkdir(exist_ok=True)
    stale = not cached.exists() or time.time() - cached.stat().st_mtime > max_age_hours * 3600
    if refresh or stale:
        try:
            with urllib.request.urlopen(url, timeout=60) as r:
                cached.write_bytes(r.read())
        except Exception:
            if not cached.exists():
                raise
            if refresh:
                REFRESH_FAILURES.append(url)
            print(f"  warning: refresh failed for {url}; using cached copy", file=sys.stderr)
    return cached.read_text(encoding="utf-8")


def schema(resource, refresh=False, max_age_hours=24):
    cached = CACHE / f"{resource}.md"
    return cached_download(
        f"{DOCS_RAW}/{resource}.md", cached, refresh, max_age_hours
    )


def cipp_catalog(refresh=False, max_age_hours=24):
    cached = CACHE / "cipp-intuneCollection.json"
    return json.loads(cached_download(
        CIPP_CATALOG_URL, cached, refresh, max_age_hours
    ))


def parse_schema(text):
    """Return (valid property names, {property: allowed enum values}).

    Property tables are pipe-delimited markdown: |name|type|description|. Enum values
    appear backticked inside the description ("Possible values are: `a`, `b`.").
    """
    names, enums = set(), {}
    for match in re.finditer(r"^\|\s*([a-zA-Z][a-zA-Z0-9]*)\s*\|(.*)$", text, re.M):
        prop, rest = match.group(1), match.group(2)
        names.add(prop)
        values = re.findall(r"`([a-zA-Z][a-zA-Z0-9]*)`", rest)
        if values:
            enums[prop] = set(values)
    return names, enums


def check_compliance_actions(filename, data):
    problems = []
    if not data.get("@odata.type", "").endswith("CompliancePolicy"):
        return problems
    rules = data.get("scheduledActionsForRule")
    if not isinstance(rules, list) or len(rules) != 1:
        return [f"{filename}: scheduledActionsForRule must contain exactly one rule"]
    if rules[0].get("ruleName") != "PasswordRequired":
        problems.append(f"{filename}: compliance ruleName must be 'PasswordRequired'")
    actions = rules[0].get("scheduledActionConfigurations")
    if not isinstance(actions, list):
        return problems + [f"{filename}: scheduledActionConfigurations must be an array"]
    blocks = [a for a in actions if a.get("actionType") == "block"]
    if len(blocks) != 1:
        problems.append(f"{filename}: compliance policy must contain exactly one block action")
    for action in actions:
        grace = action.get("gracePeriodHours")
        if not isinstance(grace, int) or not 0 <= grace <= 8760:
            problems.append(f"{filename}: invalid gracePeriodHours {grace!r}")
        if not isinstance(action.get("notificationMessageCCList", []), list):
            problems.append(f"{filename}: notificationMessageCCList must be an array")
    return problems


def check_edge_managed_configuration(filename, data):
    """Validate the JSON-inside-JSON payload used by Android managed app configuration."""
    if filename != "IntuneTemplate/32-android-edge-browser.json":
        return []

    problems = []
    if data.get("packageId") != "com.microsoft.emmx":
        problems.append(f"{filename}: packageId must be com.microsoft.emmx")
    if data.get("targetedMobileApps") != ["%androidedgeappid%"]:
        problems.append(f"{filename}: targetedMobileApps must contain only %androidedgeappid%")
    if data.get("profileApplicability") != "androidDeviceOwner":
        problems.append(f"{filename}: profileApplicability must be androidDeviceOwner")

    try:
        encoded_payload = data.get("payloadJson", "")
        payload = json.loads(base64.b64decode(encoded_payload, validate=True).decode("utf-8"))
    except (TypeError, ValueError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        return problems + [f"{filename}: payloadJson is not valid Base64-encoded JSON - {exc}"]

    if payload.get("kind") != "androidenterprise#managedConfiguration":
        problems.append(f"{filename}: payloadJson has an invalid kind")
    if payload.get("productId") != "app:com.microsoft.emmx":
        problems.append(f"{filename}: payloadJson productId must be app:com.microsoft.emmx")

    settings = payload.get("managedProperty")
    if not isinstance(settings, list):
        return problems + [f"{filename}: payloadJson managedProperty must be an array"]
    keys = [item.get("key") for item in settings if isinstance(item, dict)]
    duplicates = sorted({key for key in keys if key and keys.count(key) > 1})
    if duplicates:
        problems.append(f"{filename}: duplicate Edge managed configuration keys: {duplicates}")

    expected = EDGE_BOOLEAN_SETTINGS | set(EDGE_STRING_SETTINGS)
    missing = sorted(expected - set(keys))
    unknown = sorted(set(keys) - expected)
    if missing:
        problems.append(f"{filename}: missing Edge managed configuration keys: {missing}")
    if unknown:
        problems.append(f"{filename}: unapproved Edge managed configuration keys: {unknown}")

    for item in settings:
        if not isinstance(item, dict):
            problems.append(f"{filename}: each managedProperty entry must be an object")
            continue
        key = item.get("key")
        value_fields = set(item) - {"key"}
        if key in EDGE_BOOLEAN_SETTINGS:
            if value_fields != {"valueBool"} or not isinstance(item.get("valueBool"), bool):
                problems.append(f"{filename}: {key} must contain one Boolean valueBool")
        elif key in EDGE_STRING_SETTINGS:
            if value_fields != {"valueString"} or item.get("valueString") not in EDGE_STRING_SETTINGS[key]:
                problems.append(f"{filename}: {key} has an invalid valueString")
    if not problems:
        print(f"  ok  {filename} embedded Edge payload  ({len(settings)} managed settings)")
    return problems


def check_android_tenant_tokens(filename, data):
    """Keep tenant overlays inside CIPP's policy lifecycle, not post-deploy scripts."""
    problems = []
    if filename == "02-compliance-android-fully-managed.json":
        expected = {
            "osMinimumVersion": "%androidminimumosversion%",
            "minAndroidSecurityPatchLevel": "%androidminimumsecuritypatchlevel%",
        }
        for key, value in expected.items():
            if data.get(key) != value:
                problems.append(f"{filename}: {key} must be the CIPP token {value}")
        actions = data.get("scheduledActionsForRule", [{}])[0].get(
            "scheduledActionConfigurations", []
        )
        notifications = [a for a in actions if a.get("actionType") == "notification"]
        if len(notifications) != 1:
            problems.append(f"{filename}: must contain exactly one notification action")
        elif (
            notifications[0].get("gracePeriodHours") != 24
            or notifications[0].get("notificationTemplateId")
            != "%androidcompliancenotificationtemplateid%"
        ):
            problems.append(
                f"{filename}: notification must run at 24 hours and use "
                "%androidcompliancenotificationtemplateid%"
            )
    elif filename == "30-android-device-restrictions.json":
        if data.get("factoryResetDeviceAdministratorEmails") != [
            "%androidfrprecoveryaccount%"
        ]:
            problems.append(
                f"{filename}: factoryResetDeviceAdministratorEmails must contain only "
                "%androidfrprecoveryaccount%"
            )
    return problems


def check_ios_policy_safety(filename, data):
    """Validate tenant tokens and support-sensitive Apple defaults."""
    problems = []
    if filename == "03-compliance-ios.json":
        if data.get("osMinimumVersion") != "%iosminimumosversion%":
            problems.append(
                f"{filename}: osMinimumVersion must be %iosminimumosversion%"
            )
        actions = data.get("scheduledActionsForRule", [{}])[0].get(
            "scheduledActionConfigurations", []
        )
        notifications = [a for a in actions if a.get("actionType") == "notification"]
        if len(notifications) != 1:
            problems.append(f"{filename}: must contain exactly one notification action")
        elif (
            notifications[0].get("gracePeriodHours") != 24
            or notifications[0].get("notificationTemplateId")
            != "%ioscompliancenotificationtemplateid%"
        ):
            problems.append(
                f"{filename}: notification must run at 24 hours and use "
                "%ioscompliancenotificationtemplateid%"
            )
    elif filename == "33-ios-supervised-device-restrictions.json":
        expected = {
            "accountBlockModification": True,
            "activationLockAllowWhenSupervised": False,
            "appStoreBlockUIAppInstallation": True,
            "deviceBlockNameModification": True,
            "cellularBlockPersonalHotspot": False,
            "cellularBlockDataRoaming": False,
            "cellularBlockVoiceRoaming": False,
            "cameraBlocked": False,
            "bluetoothBlockModification": False,
            "messagesBlocked": False,
            "siriBlocked": False,
            "keyboardBlockDictation": False,
            "keyboardBlockAutoCorrect": False,
            "keyboardBlockPredictive": False,
            "keyboardBlockShortcuts": False,
            "keyboardBlockSpellCheck": False,
            "passcodeBlockFingerprintUnlock": False,
            "passcodeBlockFingerprintModification": False,
            "notificationsBlockSettingsModification": False,
            "iCloudBlockActivityContinuation": False,
            "airPrintBlocked": False,
            "iBooksStoreBlocked": False,
            "iTunesBlockMusicService": False,
            "iTunesBlockRadio": False,
            "podcastsBlocked": False,
            "cellularBlockPlanModification": False,
            "esimBlockModification": False,
            "appRemovalBlocked": False,
            "blockSystemAppRemoval": False,
            "gameCenterBlocked": True,
            "gamingBlockGameCenterFriends": True,
            "gamingBlockMultiplayer": True,
            "vpnBlockCreation": True,
            "findMyFriendsBlocked": True,
            "dateAndTimeForceSetAutomatically": True,
            "iCloudBlockBackup": True,
            "iCloudBlockManagedAppsSync": True,
            "iCloudBlockDocumentSync": True,
            "iCloudBlockPhotoLibrary": True,
            "iCloudBlockPhotoStreamSync": True,
            "iCloudBlockSharedPhotoStream": True,
            "iCloudPrivateRelayBlocked": True,
            "keychainBlockCloudSync": True,
            "appleWatchBlockPairing": True,
            "airDropBlocked": True,
            "airDropForceUnmanagedDropTarget": True,
            "screenCaptureBlocked": False,
            "documentsBlockManagedDocumentsInUnmanagedApps": True,
            "documentsBlockUnmanagedDocumentsInManagedApps": False,
            "filesUsbDriveAccessBlocked": True,
            "hostPairingBlocked": True,
            "wallpaperBlockModification": True,
            "wiFiConnectOnlyToConfiguredNetworks": False,
            "wiFiConnectToAllowedNetworksOnlyForced": False,
        }
        for key, value in expected.items():
            if data.get(key) is not value:
                problems.append(f"{filename}: {key} must be {value}")
    return problems


def unwrap_cipp_native_template(filename, stored):
    """Return (Graph policy, problems) from a CIPP-native IntuneTemplate repo entity."""
    if not isinstance(stored, dict) or stored.get("PartitionKey") != "IntuneTemplate":
        return stored, []

    problems = []
    row_key = stored.get("RowKey")
    expected_guid, expected_type = NATIVE_TEMPLATES.get(filename, (None, None))
    if expected_guid is None:
        problems.append(f"{filename}: stored in CIPP's own format but not listed in NATIVE_TEMPLATES")
    if row_key != expected_guid:
        problems.append(f"{filename}: native wrapper has an unexpected or missing RowKey")
    if stored.get("GUID") != row_key:
        problems.append(f"{filename}: native wrapper GUID and RowKey must match")
    try:
        record = stored.get("JSON")
        if isinstance(record, str):
            record = json.loads(record)
        if not isinstance(record, dict):
            raise TypeError("JSON must contain an object or encoded object")
        policy = record.get("RAWJson")
        # CIPP reads RAWJson as text. Stored as an object, it imports and then fails every deploy.
        if not isinstance(policy, str):
            raise TypeError("RAWJson must be the policy encoded as a string")
        policy = json.loads(policy)
        if not isinstance(policy, dict):
            raise TypeError("RAWJson must encode an object")
    except (TypeError, json.JSONDecodeError) as exc:
        return {}, problems + [f"{filename}: invalid native CIPP wrapper - {exc}"]

    if record.get("Type") != expected_type:
        problems.append(f"{filename}: native wrapper Type must be {expected_type}")
    extra_keys = sorted(set(stored) - {"PartitionKey", "RowKey", "GUID", "JSON"})
    if extra_keys:
        # Package, SHA, Source and the like are set by CIPP; a file that carries them overrides CIPP.
        problems.append(f"{filename}: native wrapper carries unexpected column(s): {extra_keys}")
    if record.get("GUID") != row_key:
        problems.append(f"{filename}: embedded template GUID must match RowKey")
    if record.get("Displayname") != policy.get("displayName"):
        problems.append(f"{filename}: wrapper and policy display names differ")
    if record.get("Description") != policy.get("description"):
        problems.append(f"{filename}: wrapper and policy descriptions differ")
    return policy, problems


def check_app_protection(filename, data):
    """App protection policies: no tenant data, no wipe actions, full app and device coverage."""
    expected_type = APP_PROTECTION.get(filename)
    if not expected_type:
        return []
    problems = []
    if data.get("@odata.type") != expected_type:
        problems.append(f"{filename}: @odata.type must be {expected_type}")
    carried = sorted(APP_PROTECTION_FORBIDDEN & set(data))
    if carried:
        problems.append(f"{filename}: carries read-only or tenant properties: {carried}")
    odata = sorted(k for k in data if "@odata" in k and k != "@odata.type")
    if odata:
        problems.append(f"{filename}: carries Graph response metadata: {odata}")
    required = {**APP_PROTECTION_REQUIRED, **APP_PROTECTION_REQUIRED_BY_PLATFORM[filename]}
    for prop, wanted in required.items():
        found = data.get(prop, "<missing>")
        if found != wanted or isinstance(found, bool) != isinstance(wanted, bool):
            problems.append(f"{filename}: {prop} must be {wanted!r}, found {found!r}")
    # A failed check must lock the app, never erase it. Only the offline period may wipe.
    wipes = sorted(k for k, v in data.items() if v == "wipe")
    if wipes:
        problems.append(f"{filename}: must not wipe on a failed check: {wipes}")
    thresholds = sorted(
        k for k, v in data.items()
        if "wipe" in k.lower() and k != "periodOfflineBeforeWipeIsEnforced" and v not in WIPE_NOT_SET
    )
    if thresholds:
        problems.append(f"{filename}: must not set a wipe threshold: {thresholds}")
    if not isinstance(data.get("minimumPinLength"), int) or data["minimumPinLength"] < 6:
        problems.append(f"{filename}: minimumPinLength must be 6 or more")
    for prop in ("periodOfflineBeforeAccessCheck", "periodOnlineBeforeAccessCheck",
                 "periodOfflineBeforeWipeIsEnforced", "periodBeforePinReset",
                 "pinRequiredInsteadOfBiometricTimeout"):
        value = data.get(prop)
        if not isinstance(value, str) or value == "P" or not ISO_DURATION.match(value):
            problems.append(f"{filename}: {prop} must be an ISO 8601 duration, found {value!r}")
    wipe_after = re.match(r"^P(\d+)D$", str(data.get("periodOfflineBeforeWipeIsEnforced")))
    if not wipe_after or int(wipe_after.group(1)) < 30:
        problems.append(f"{filename}: periodOfflineBeforeWipeIsEnforced must be 30 days or more, in days")
    return problems


def check_app_protection_pair():
    """The iOS/iPadOS and Android policies must give the same answer for every shared setting."""
    policies = {}
    for filename in APP_PROTECTION:
        try:
            stored = json.loads((HERE / filename).read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            return [f"{filename}: cannot read - {exc}"]
        policies[filename], _ = unwrap_cipp_native_template(filename, stored)
    (ios_name, ios), (android_name, android) = sorted(policies.items())
    shared = (set(ios) & set(android)) - APP_PROTECTION_PLATFORM_FIELDS
    differing = sorted(k for k in shared if ios[k] != android[k])
    if differing:
        return [f"app protection pair: {ios_name} and {android_name} differ in shared settings {differing}"]
    print(f"  ok  app protection pair  ({len(shared)} shared settings agree)")
    return []


# The Windows compliance policy and its alternative for devices whose active antivirus is
# not Microsoft Defender. A device gets one or the other.
WINDOWS_COMPLIANCE_PAIR = ("01-compliance-windows.json", "05-compliance-windows-other-antivirus.json")
DEFENDER_ONLY_CHECKS = ("defenderEnabled", "rtpEnabled", "signatureOutOfDate")


def check_windows_compliance_pair():
    """05 must be 01 without the three Microsoft Defender checks, and nothing else."""
    base_name, variant_name = WINDOWS_COMPLIANCE_PAIR
    try:
        base = json.loads((HERE / base_name).read_text(encoding="utf-8"))
        variant = json.loads((HERE / variant_name).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return [f"Windows compliance pair: cannot read - {exc}"]
    problems = []
    for key in DEFENDER_ONLY_CHECKS:
        if base.get(key) is not True:
            problems.append(f"{base_name}: {key} must be true")
        if variant.get(key) is not False:
            problems.append(f"{variant_name}: {key} must be false")
    for key in ("antivirusRequired", "antiSpywareRequired"):
        if variant.get(key) is not True:
            problems.append(f"{variant_name}: {key} must be true")
    ignored = set(DEFENDER_ONLY_CHECKS) | {"displayName", "description"}
    differing = sorted(
        key for key in set(base) | set(variant)
        if key not in ignored and base.get(key) != variant.get(key)
    )
    if differing:
        problems.append(
            f"{variant_name}: differs from {base_name} in {differing}; "
            "only the Microsoft Defender checks may differ"
        )
    if base.get("displayName") == variant.get("displayName"):
        problems.append("Windows compliance pair: the two policies need different display names")
    if not problems:
        print(f"  ok  Windows compliance pair  (05 is 01 without {', '.join(DEFENDER_ONLY_CHECKS)})")
    return problems


def check_hand_authored(refresh=False, max_age_hours=24):
    problems = []
    property_owners = {}
    for filename, resource in sorted(HAND_AUTHORED.items()):
        path = HERE / filename
        if not path.exists():
            problems.append(f"{filename}: missing")
            continue
        stored = json.loads(path.read_text(encoding="utf-8"))
        data, wrapper_problems = unwrap_cipp_native_template(filename, stored)
        problems += wrapper_problems
        names, enums = parse_schema(schema(resource, refresh, max_age_hours))

        bad_names = [k for k in data if k not in names and k not in NOT_IN_PROPERTY_TABLE]
        bad_enums = [
            f"{k} = {v!r} (allowed: {', '.join(sorted(enums[k]))})"
            for k, v in data.items()
            if isinstance(v, str) and v and k in enums and v not in enums[k]
        ]

        checked = sum(1 for k, v in data.items() if isinstance(v, str) and k in enums)
        if bad_names or bad_enums:
            for b in bad_names:
                problems.append(f"{filename}: property '{b}' is not in the {resource} schema")
            for b in bad_enums:
                problems.append(f"{filename}: {b}")
        else:
            print(f"  ok  {filename}  ({len(data)} properties, {checked} enums verified)")
        problems += check_compliance_actions(filename, data)
        problems += check_edge_managed_configuration(filename, data)
        problems += check_android_tenant_tokens(filename, data)
        problems += check_ios_policy_safety(filename, data)
        problems += check_app_protection(filename, data)

        for prop in set(data) - POLICY_IDENTITY_FIELDS:
            property_owners.setdefault((resource, prop), set()).add(filename)

    for (resource, prop), files in sorted(property_owners.items()):
        # 01 and 05 are alternatives for the same device, never assigned together.
        if files == set(WINDOWS_COMPLIANCE_PAIR):
            continue
        if len(files) > 1:
            problems.append(
                f"unexpected cross-policy property overlap for {resource}.{prop}: "
                f"{', '.join(sorted(files))}"
            )
    return problems


def iter_setting_instances(node):
    if isinstance(node, list):
        for value in node:
            yield from iter_setting_instances(value)
    elif isinstance(node, dict):
        if "settingDefinitionId" in node:
            yield node
        for value in node.values():
            yield from iter_setting_instances(value)


def check_generated(catalog):
    problems = []
    definitions = {item.get("id"): item for item in catalog}
    used_by = {}
    generated = set(
        p for p in HERE.glob("[12]*.json") if p.name not in HAND_AUTHORED
    )
    generated.add(HERE / "34-ios-managed-software-updates.json")
    generated = sorted(generated)
    for path in generated:
        raw = path.read_text(encoding="utf-8")
        try:
            data = json.loads(raw)
        except json.JSONDecodeError as exc:
            problems.append(f"{path.name}: invalid JSON - {exc}")
            continue

        for needle, why in FORBIDDEN_IN_GENERATED:
            if needle in raw:
                problems.append(f"{path.name}: contains '{needle}' ({why}) - re-run build.py")

        missing = [k for k in ("name", "platforms", "technologies", "settings") if k not in data]
        if missing:
            problems.append(f"{path.name}: missing required field(s) {missing}")
        elif not data["settings"]:
            problems.append(f"{path.name}: settings array is empty")
        else:
            instances = list(iter_setting_instances(data["settings"]))
            ids = [item["settingDefinitionId"] for item in instances]
            duplicates = sorted({setting_id for setting_id in ids if ids.count(setting_id) > 1})
            if duplicates:
                problems.append(f"{path.name}: duplicate settingDefinitionId values: {duplicates}")

            for instance in instances:
                setting_id = instance["settingDefinitionId"]
                used_by.setdefault(setting_id, set()).add(path.name)
                definition = definitions.get(setting_id)
                if not definition:
                    problems.append(f"{path.name}: unknown current CIPP settingDefinitionId '{setting_id}'")
                    continue
                if "deprecated" in (definition.get("displayName") or "").lower():
                    problems.append(f"{path.name}: uses deprecated setting '{definition['displayName']}' ({setting_id})")

                choice = instance.get("choiceSettingValue")
                if isinstance(choice, dict) and isinstance(choice.get("value"), str):
                    options = definition.get("options") or []
                    if isinstance(options, dict):
                        options = [options]
                    allowed = {
                        option.get("id") for option in options if isinstance(option, dict)
                    }
                    if choice["value"] not in allowed:
                        problems.append(
                            f"{path.name}: invalid choice {choice['value']!r} for {setting_id}"
                        )

                simple = instance.get("simpleSettingValue")
                if isinstance(simple, dict):
                    value_type = simple.get("@odata.type", "")
                    value = simple.get("value")
                    if "IntegerSettingValue" in value_type and not isinstance(value, int):
                        problems.append(f"{path.name}: {setting_id} must have an integer value")
                    if "StringSettingValue" in value_type and not isinstance(value, str):
                        problems.append(f"{path.name}: {setting_id} must have a string value")

            # templateReference and settingInstanceTemplateReference are null, not absent, in a
            # policy built with "build.py --plain" (and on plain Settings Catalog instances).
            if (data.get("templateReference") or {}).get("templateId"):
                missing_refs = [
                    setting["settingInstance"].get("settingDefinitionId")
                    for setting in data["settings"]
                    if not (setting["settingInstance"].get("settingInstanceTemplateReference") or {}).get(
                        "settingInstanceTemplateId"
                    )
                ]
                if missing_refs:
                    problems.append(
                        f"{path.name}: endpoint-security settings missing template references: {missing_refs}"
                    )

            print(f"  ok  {path.name}  ({len(instances)} settings, {data['platforms']})")

            if path.name == "20-macos-sc-filevault.json":
                # Microsoft: "Defer = Enabled (required for successful FileVault application)".
                choices = {
                    item["settingDefinitionId"]: (item.get("choiceSettingValue") or {}).get("value")
                    for item in instances
                }
                if choices.get("com.apple.mcx.filevault2_defer") != "com.apple.mcx.filevault2_defer_true":
                    problems.append(
                        f"{path.name}: FileVault Defer must be enabled "
                        "(com.apple.mcx.filevault2_defer_true) - re-run build.py"
                    )

            if path.name == "34-ios-managed-software-updates.json":
                if data.get("technologies") != "mdm,appleRemoteManagement":
                    problems.append(
                        f"{path.name}: technologies must be mdm,appleRemoteManagement"
                    )
                by_id = {item["settingDefinitionId"]: item for item in instances}
                required = {
                    "ddm-latestsoftwareupdate_ddm-latestsoftwareupdate",
                    "ddm-latestsoftwareupdate_enforcelatestsoftwareupdateversion",
                    "ddm-latestsoftwareupdate_delayindays",
                    "ddm-latestsoftwareupdate_installtime",
                }
                missing = sorted(required - set(by_id))
                if missing:
                    problems.append(f"{path.name}: missing DDM update settings: {missing}")
                else:
                    enforce = by_id[
                        "ddm-latestsoftwareupdate_enforcelatestsoftwareupdateversion"
                    ].get("choiceSettingValue", {}).get("value")
                    delay = by_id["ddm-latestsoftwareupdate_delayindays"].get(
                        "simpleSettingValue", {}
                    ).get("value")
                    install_time = by_id["ddm-latestsoftwareupdate_installtime"].get(
                        "simpleSettingValue", {}
                    ).get("value")
                    if enforce != "ddm-latestsoftwareupdate_enforcelatestsoftwareupdateversion_0":
                        problems.append(f"{path.name}: latest-version enforcement is not enabled")
                    if delay != 7:
                        problems.append(f"{path.name}: enforcement delay must be seven days")
                    if install_time != "03:00":
                        problems.append(f"{path.name}: install time must be 03:00")

    allowed_overlap = {
        "11-win-sc-asr-rules-audit.json",
        "12-win-sc-asr-rules-enforced.json",
    }
    for setting_id, files in used_by.items():
        if len(files) > 1 and files != allowed_overlap:
            problems.append(
                f"unexpected cross-policy overlap for {setting_id}: {', '.join(sorted(files))}"
            )
    return problems


def read_cipp_row(filename, partition, guid):
    """Return (the JSON column as an object, problems) for a file in CIPP's own template format."""
    path = HERE / filename
    try:
        stored = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return None, [f"{filename}: cannot read valid JSON - {exc}"]
    if not isinstance(stored, dict):
        return None, [f"{filename}: must be a JSON object"]

    problems = []
    extra = sorted(set(stored) - {"PartitionKey", "RowKey", "GUID", "JSON"})
    if extra:
        # Package, SHA, Source and the like are set by CIPP; a file that carries them overrides CIPP.
        problems.append(f"{filename}: carries unexpected column(s): {extra}")
    if stored.get("PartitionKey") != partition:
        problems.append(f"{filename}: PartitionKey must be {partition}")
    if stored.get("RowKey") != guid or stored.get("GUID") != guid:
        problems.append(f"{filename}: RowKey and GUID must both be {guid}")
    body = stored.get("JSON")
    if not isinstance(body, dict):
        return None, problems + [f"{filename}: JSON must hold an object"]
    if body.get("GUID") != guid:
        problems.append(f"{filename}: the GUID inside JSON must match RowKey")
    return body, problems


def check_supporting_templates():
    """Assignment filters, the enrolment restriction, and no stray JSON for CIPP to import."""
    problems = []

    names = []
    for filename, (guid, name, platform, ownership) in ASSIGNMENT_FILTERS.items():
        body, found = read_cipp_row(filename, "AssignmentFilterTemplate", guid)
        problems += found
        if body is None:
            continue
        if set(body) != ASSIGNMENT_FILTER_KEYS:
            problems.append(f"{filename}: must hold exactly {sorted(ASSIGNMENT_FILTER_KEYS)}")
        if body.get("displayName") != name:
            problems.append(f"{filename}: displayName must be {name!r}; policies name the filter by it")
        if WILDCARD_CHARACTERS & set(str(body.get("displayName", ""))):
            problems.append(f"{filename}: displayName must not contain * ? [ or ]")
        if body.get("platform") != platform:
            problems.append(f"{filename}: platform must be {platform}")
        if body.get("assignmentFilterManagementType") != "devices":
            problems.append(f"{filename}: assignmentFilterManagementType must be devices")
        expected_rule = f'(device.deviceOwnership -eq "{ownership}")'
        if body.get("rule") != expected_rule:
            problems.append(f"{filename}: rule must be exactly {expected_rule}")
        if body.get("description") != ASSIGNMENT_FILTER_DESCRIPTIONS[filename]:
            problems.append(f"{filename}: description differs from the one in ASSIGNMENT_FILTER_DESCRIPTIONS")
        names.append(str(body.get("displayName", "")).lower())
    duplicates = sorted({name for name in names if names.count(name) > 1})
    if duplicates:
        problems.append(f"AssignmentFilterTemplate: duplicate display names: {duplicates}")

    body, found = read_cipp_row(ENROLMENT_RESTRICTION_FILE, "EnrollmentRestrictionTemplate", ENROLMENT_RESTRICTION_GUID)
    problems += found
    if body is not None:
        if body != ENROLMENT_RESTRICTION_SETTINGS:
            changed = sorted(
                key for key in set(body) | set(ENROLMENT_RESTRICTION_SETTINGS)
                if body.get(key, "<missing>") != ENROLMENT_RESTRICTION_SETTINGS.get(key, "<missing>")
            )
            problems.append(
                f"{ENROLMENT_RESTRICTION_FILE}: these settings differ from the pinned restriction: {changed}. "
                "It must block personal Windows devices only, set no priority and assign to nobody."
            )

    # CIPP imports every .json file in the repository, whatever folder it is in, hidden ones
    # included, and whatever the case of the ending. Only what git never holds is skipped.
    expected = set(ASSIGNMENT_FILTERS) | {ENROLMENT_RESTRICTION_FILE}
    for path in sorted(HERE.rglob("*")):
        relative = path.relative_to(HERE)
        if relative.parts[0] in (".git", CACHE.name) or not path.is_file():
            continue
        if not path.name.lower().endswith(".json"):
            continue
        name = relative.as_posix()
        if name in expected or re.match(r"^(IntuneTemplate/)?[0-9][0-9]-[^/]+\.json$", name):
            continue
        problems.append(f"{name}: unexpected JSON file. CIPP would import it; rename it or list it in validate.py")

    if not problems:
        print(f"  ok  assignment filters  ({len(ASSIGNMENT_FILTERS)} filters, fixed IDs, names, rules and descriptions)")
        print("  ok  enrolment restriction  (blocks personal Windows devices only, assigned to nobody)")
        print("  ok  no stray JSON files for CIPP to import")
    return problems


def check_manifest_and_tokens():
    problems = []
    manifest_path = HERE / "manifest.cipp"
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return [f"manifest.cipp: cannot read valid JSON - {exc}"]

    entries = manifest.get("policies")
    if not isinstance(entries, list):
        return ["manifest.cipp: policies must be an array"]

    listed = [entry.get("file") for entry in entries if isinstance(entry, dict)]
    duplicates = sorted({name for name in listed if name and listed.count(name) > 1})
    if duplicates:
        problems.append(f"manifest.cipp: duplicate policy entries: {duplicates}")

    actual = {
        path.relative_to(HERE).as_posix()
        for path in HERE.rglob("[0-9][0-9]-*.json")
        if not any(part.startswith(".") for part in path.relative_to(HERE).parts)
    }
    listed_set = {name for name in listed if isinstance(name, str)}
    missing = sorted(actual - listed_set)
    orphaned = sorted(listed_set - actual)
    if missing:
        problems.append(f"manifest.cipp: policy files not listed: {missing}")
    if orphaned:
        problems.append(f"manifest.cipp: entries without policy files: {orphaned}")

    allowed_types = {"AppConfiguration", "AppProtection", "Catalog", "Device", "deviceCompliancePolicies"}
    for index, entry in enumerate(entries):
        if not isinstance(entry, dict):
            problems.append(f"manifest.cipp: entry {index} is not an object")
            continue
        if entry.get("templateType") not in allowed_types:
            problems.append(
                f"manifest.cipp: {entry.get('file')}: unsupported templateType {entry.get('templateType')!r}"
            )
        if entry.get("assignOrder") not in {1, 2, 3, 4}:
            problems.append(
                f"manifest.cipp: {entry.get('file')}: assignOrder must be 1, 2, 3, or 4"
            )

    token_pattern = re.compile(r"%([a-zA-Z][a-zA-Z0-9_-]*)%")
    for path in sorted(
        path for path in HERE.rglob("[0-9][0-9]-*.json")
        if not any(part.startswith(".") for part in path.relative_to(HERE).parts)
    ):
        tokens = {match.lower() for match in token_pattern.findall(path.read_text(encoding="utf-8"))}
        unknown = sorted(tokens - ALLOWED_CIPP_TOKENS - PASSTHROUGH_PERCENT_VARS)
        if unknown:
            problems.append(
                f"{path.relative_to(HERE).as_posix()}: unapproved CIPP replacement token(s): {unknown}"
            )

    if not problems:
        print(f"  ok  manifest.cipp  ({len(actual)} policies, no orphans or duplicate entries)")
        print(f"  ok  CIPP replacement tokens  ({', '.join(sorted(ALLOWED_CIPP_TOKENS))})")
    return problems


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--refresh", action="store_true", help="force fresh Microsoft and CIPP schema data")
    parser.add_argument(
        "--max-cache-age-hours", type=float, default=24,
        help="refresh cached schema data older than this many hours (default: 24)",
    )
    args = parser.parse_args()

    print("Hand-authored policies (validated against Graph beta schemas):")
    problems = check_hand_authored(args.refresh, args.max_cache_age_hours)
    print("\nGenerated Settings Catalog policies:")
    catalog = cipp_catalog(args.refresh, args.max_cache_age_hours)
    print(f"  current CIPP catalog: {len(catalog)} definitions")
    problems += check_generated(catalog)

    print("\nBundle integrity:")
    problems += check_manifest_and_tokens()
    problems += check_windows_compliance_pair()
    problems += check_app_protection_pair()
    problems += check_supporting_templates()

    if problems:
        print(f"\n{len(problems)} problem(s):", file=sys.stderr)
        for p in problems:
            print(f"  - {p}", file=sys.stderr)
    if REFRESH_FAILURES:
        print(
            f"\n--refresh could not download {len(REFRESH_FAILURES)} source(s); "
            "the checks above used the old cached copy:",
            file=sys.stderr,
        )
        for url in REFRESH_FAILURES:
            print(f"  - {url}", file=sys.stderr)
    if problems or REFRESH_FAILURES:
        return 1
    print("\nAll policies valid.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
