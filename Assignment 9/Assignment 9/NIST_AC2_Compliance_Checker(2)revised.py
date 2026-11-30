"""
NIST SP 800-53 AC-2 Account Management
Windows Compliance Checker - Version 2

Features:
1. Windows account inventory
2. Account status analysis
3. Administrator identification
4. Inactive account detection
5. Password requirement checks
6. Guest account checks
7. Windows Security Event Log auditing
8. CSV report generation

Reports:
- AC2_Account_Inventory.csv
- AC2_Compliance_Report.csv
- AC2_Account_Audit_Events.csv
"""

import subprocess
import json
import csv
import os
from datetime import datetime, timedelta


# ==========================================
# CONFIGURATION
# ==========================================

INACTIVE_DAYS = 90

AUDIT_DAYS = 30

OUTPUT_DIRECTORY = os.getcwd()

INVENTORY_FILE = os.path.join(
    OUTPUT_DIRECTORY,
    "AC2_Account_Inventory.csv"
)

REPORT_FILE = os.path.join(
    OUTPUT_DIRECTORY,
    "AC2_Compliance_Report.csv"
)

AUDIT_FILE = os.path.join(
    OUTPUT_DIRECTORY,
    "AC2_Account_Audit_Events.csv"
)


# ==========================================
# POWERSHELL EXECUTION
# ==========================================

def run_powershell(script):

    result = subprocess.run(
        [
            "powershell.exe",
            "-NoProfile",
            "-Command",
            script
        ],
        capture_output=True,
        text=True,
        timeout=180
    )

    if result.returncode != 0:

        raise RuntimeError(result.stderr.strip())

    return result.stdout


# ==========================================
# COLLECT WINDOWS ACCOUNTS
# ==========================================

def collect_windows_accounts():

    print("\nCollecting Windows account information...")

    powershell_script = r"""
    $users = Get-LocalUser

    $results = foreach ($user in $users) {

        $groups = @()

        foreach ($group in Get-LocalGroup) {

            try {

                $members = Get-LocalGroupMember `
                    -Group $group.Name `
                    -ErrorAction Stop

                foreach ($member in $members) {

                    if ($member.SID.Value -eq $user.SID.Value) {

                        $groups += $group.Name

                    }
                }
            }
            catch {
                continue
            }
        }

        [PSCustomObject]@{

            Username = $user.Name

            Enabled = $user.Enabled

            LastLogon = if ($user.LastLogon) {
                $user.LastLogon.ToString("o")
            }
            else {
                ""
            }

            PasswordLastSet = if ($user.PasswordLastSet) {
                $user.PasswordLastSet.ToString("o")
            }
            else {
                ""
            }

            PasswordExpires = if ($user.PasswordExpires) {
                $user.PasswordExpires.ToString("o")
            }
            else {
                ""
            }

            PasswordRequired = $user.PasswordRequired

            Groups = $groups

        }
    }

    ConvertTo-Json -InputObject @($results) -Depth 5
    """

    try:

        output = run_powershell(powershell_script)

        accounts = json.loads(output)

        if isinstance(accounts, dict):
            accounts = [accounts]

        return accounts

    except Exception as error:

        print("\nAccount collection error:", error)

        return None


# ==========================================
# ANALYZE WINDOWS ACCOUNTS
# ==========================================

def analyze_accounts(accounts):

    print("\nAnalyzing Windows accounts...")

    inventory = []

    findings = []

    current_time = datetime.now()

    inactive_limit = current_time - timedelta(
        days=INACTIVE_DAYS
    )

    for account in accounts:

        username = account["Username"]

        enabled = account["Enabled"]

        last_logon = account["LastLogon"]

        password_last_set = account["PasswordLastSet"]

        password_expires = account["PasswordExpires"]

        password_required = account["PasswordRequired"]

        groups = account["Groups"]

        # ----------------------------------
        # Inactive Account Check
        # ----------------------------------

        if last_logon:

            try:

                login_date = datetime.fromisoformat(
                    last_logon.replace("Z", "+00:00")
                )

                login_date = login_date.replace(tzinfo=None)

                if login_date < inactive_limit:

                    activity_status = "Potentially Inactive"

                else:

                    activity_status = "Recently Active"

            except ValueError:

                activity_status = "Unable to Determine"

        else:

            activity_status = "No Login Recorded - Review"

        # ----------------------------------
        # Administrator Check
        # ----------------------------------

        is_admin = any(
            group.lower() == "administrators"
            for group in groups
        )

        if is_admin:

            account_type = "Administrator"

        else:

            account_type = "Standard User"

        # ----------------------------------
        # Guest Account Check
        # ----------------------------------

        if username.lower() == "guest" and enabled:

            findings.append({

                "Control": "AC-2",

                "Account": username,

                "Finding": "Guest account is enabled",

                "Severity": "High",

                "Recommendation":
                    "Review whether the Guest account is authorized."

            })

        # ----------------------------------
        # Inactive Account Check
        # ----------------------------------

        if enabled and activity_status == "Potentially Inactive":

            findings.append({

                "Control": "AC-2",

                "Account": username,

                "Finding": "Account may be inactive",

                "Severity": "Medium",

                "Recommendation":
                    "Verify account usage and authorization."

            })

        # ----------------------------------
        # Missing Login History
        # ----------------------------------

        if enabled and activity_status == "No Login Recorded - Review":

            findings.append({

                "Control": "AC-2",

                "Account": username,

                "Finding": "No login activity recorded",

                "Severity": "Low",

                "Recommendation":
                    "Verify account activity and authorization."

            })

        # ----------------------------------
        # Password Requirement Check
        # ----------------------------------

        if enabled and not password_required:

            findings.append({

                "Control": "AC-2",

                "Account": username,

                "Finding": "Password not required",

                "Severity": "High",

                "Recommendation":
                    "Review account authentication requirements."

            })

        # ----------------------------------
        # Save Inventory
        # ----------------------------------

        inventory.append({

            "Username": username,

            "Enabled": enabled,

            "Last Logon": last_logon,

            "Password Last Set": password_last_set,

            "Password Expires": password_expires,

            "Password Required": password_required,

            "Account Type": account_type,

            "Group Membership": ", ".join(groups),

            "Activity Status": activity_status

        })

    return inventory, findings


# ==========================================
# SECURITY EVENT LOG AUDITING
# ==========================================

def collect_account_audit_events():

    print("\nChecking Windows Security Event Logs...")

    event_ids = [
        4720,
        4722,
        4725,
        4726,
        4732,
        4733,
        4738
    ]

    event_list = ",".join(map(str, event_ids))

    powershell_script = f"""
    $startDate = (Get-Date).AddDays(-{AUDIT_DAYS})

    $events = Get-WinEvent -FilterHashtable @{{
        LogName = 'Security'
        ID = @({event_list})
        StartTime = $startDate
    }} -ErrorAction Stop

    $results = foreach ($event in $events) {{

        [xml]$xml = $event.ToXml()

        $data = @{{}}

        foreach ($item in $xml.Event.EventData.Data) {{

            $data[$item.Name] = $item.'#text'

        }}

        [PSCustomObject]@{{

            Timestamp = $event.TimeCreated.ToString("o")

            EventID = $event.Id

            AccountName = $data["TargetUserName"]

            ChangedBy = $data["SubjectUserName"]

            TargetDomain = $data["TargetDomainName"]

            GroupName = $data["TargetUserName"]

            Computer = $event.MachineName

        }}
    }}

    ConvertTo-Json -InputObject @($results) -Depth 5
    """

    try:

        output = run_powershell(powershell_script)

        if not output.strip():

            return []

        events = json.loads(output)

        if isinstance(events, dict):

            events = [events]

        return events

    except Exception as error:

        print("\nSecurity log collection warning:")
        print(error)

        print(
            "Security auditing may require Administrator "
            "permissions or access to the Security log."
        )

        return None


# ==========================================
# ANALYZE AUDIT EVENTS
# ==========================================

def analyze_audit_events(events):

    print("\nAnalyzing account-management events...")

    event_descriptions = {

        4720: "User account created",

        4722: "User account enabled",

        4725: "User account disabled",

        4726: "User account deleted",

        4732: "Member added to local security group",

        4733: "Member removed from local security group",

        4738: "User account modified"

    }

    audit_records = []

    findings = []

    if events is None:

        findings.append({

            "Control": "AC-2",

            "Account": "N/A",

            "Finding": "Security log could not be accessed",

            "Severity": "Informational",

            "Recommendation":
                "Verify Security log access and audit configuration."

        })

        return audit_records, findings

    for event in events:

        event_id = int(event["EventID"])

        description = event_descriptions.get(
            event_id,
            "Unknown account event"
        )

        account = event.get("AccountName", "")

        changed_by = event.get("ChangedBy", "")

        timestamp = event.get("Timestamp", "")

        audit_records.append({

            "Timestamp": timestamp,

            "Event ID": event_id,

            "Description": description,

            "Account": account,

            "Changed By": changed_by,

            "Computer": event.get("Computer", "")

        })

        findings.append({

            "Control": "AC-2",

            "Account": account,

            "Finding": description,

            "Severity": "Informational",

            "Recommendation":
                "Review event details and verify the activity was authorized."

        })

    return audit_records, findings


# ==========================================
# EXPORT CSV FILES
# ==========================================

def export_csv(filename, records, fields):

    with open(
        filename,
        "w",
        newline="",
        encoding="utf-8"
    ) as file:

        writer = csv.DictWriter(
            file,
            fieldnames=fields
        )

        writer.writeheader()

        writer.writerows(records)

    print("\nReport exported:")
    print(filename)


def export_inventory(inventory):

    if not inventory:

        print("\nNo account inventory available.")

        return

    export_csv(
        INVENTORY_FILE,
        inventory,
        list(inventory[0].keys())
    )


def export_compliance_report(findings):

    fields = [
        "Control",
        "Account",
        "Finding",
        "Severity",
        "Recommendation"
    ]

    export_csv(
        REPORT_FILE,
        findings,
        fields
    )


def export_audit_report(events):

    fields = [
        "Timestamp",
        "Event ID",
        "Description",
        "Account",
        "Changed By",
        "Computer"
    ]

    export_csv(
        AUDIT_FILE,
        events,
        fields
    )


# ==========================================
# DISPLAY RESULTS
# ==========================================

def display_results(inventory, findings, events):

    enabled = sum(
        1 for account in inventory
        if account["Enabled"]
    )

    disabled = len(inventory) - enabled

    print("\n" + "=" * 55)

    print("       NIST 800-53 AC-2 COMPLIANCE CHECK")

    print("=" * 55)

    print("\nComputer:",
          os.environ.get("COMPUTERNAME", "Unknown"))

    print("Date:", datetime.now().strftime(
        "%Y-%m-%d %H:%M:%S"
    ))

    print("\nTotal Accounts:", len(inventory))

    print("Enabled Accounts:", enabled)

    print("Disabled Accounts:", disabled)

    print("Security Audit Events:",
          "Unavailable" if events is None else len(events))

    print("Potential Findings:", len(findings))

    print("\n" + "-" * 55)

    print("ACCOUNT REVIEW FINDINGS")

    print("-" * 55)

    if findings:

        for finding in findings:

            print("\nAccount:", finding["Account"])

            print("Finding:", finding["Finding"])

            print("Severity:", finding["Severity"])

    else:

        print("\nNo automated findings identified.")

    print("\n" + "=" * 55)

    print("ASSESSMENT RESULT: MANUAL REVIEW REQUIRED")

    print("=" * 55)

    print("\nAll available reports have been exported.")


# ==========================================
# MAIN PROGRAM
# ==========================================

def main():

    print("=" * 55)

    print("       NIST 800-53 AC-2 COMPLIANCE CHECKER")

    print("                  VERSION 2")

    print("=" * 55)

    # Collect account information

    accounts = collect_windows_accounts()

    if accounts is None:

        print("\nUnable to collect account information.")

        return

    # Analyze accounts

    inventory, account_findings = analyze_accounts(accounts)

    # Collect security events

    events = collect_account_audit_events()

    # Analyze security events

    audit_records, audit_findings = analyze_audit_events(events)

    # Combine findings

    all_findings = account_findings + audit_findings

    # Export reports

    export_inventory(inventory)

    export_compliance_report(all_findings)

    export_audit_report(audit_records)

    # Display results

    display_results(
        inventory,
        all_findings,
        events
    )


if __name__ == "__main__":

    main()