"""
NIST SP 800-53 AC-2 Account Management
Windows Account Compliance Checker

Purpose:
Collect local Windows account information and identify
potential account-management security issues.

Reports:
1. AC2_Account_Inventory.csv
2. AC2_Compliance_Report.csv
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

OUTPUT_DIRECTORY = os.getcwd()

INVENTORY_FILE = os.path.join(
    OUTPUT_DIRECTORY,
    "AC2_Account_Inventory.csv"
)

REPORT_FILE = os.path.join(
    OUTPUT_DIRECTORY,
    "AC2_Compliance_Report.csv"
)


# ==========================================
# POWERSHELL DATA COLLECTION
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

        result = subprocess.run(
            [
                "powershell.exe",
                "-NoProfile",
                "-Command",
                powershell_script
            ],
            capture_output=True,
            text=True,
            timeout=120
        )

        if result.returncode != 0:

            print("PowerShell collection failed:")
            print(result.stderr)

            return None

        accounts = json.loads(result.stdout)

        if isinstance(accounts, dict):
            accounts = [accounts]

        return accounts

    except Exception as error:

        print("Error collecting account information:", error)

        return None


# ==========================================
# ACCOUNT ANALYSIS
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
        # Check account inactivity
        # ----------------------------------

        if last_logon:

            try:

                login_date = datetime.fromisoformat(
                    last_logon.replace("Z", "+00:00")
                )

                login_date = login_date.replace(tzinfo=None)

                if login_date < inactive_limit:

                    inactivity_status = "Potentially Inactive"

                else:

                    inactivity_status = "Recently Active"

            except ValueError:

                inactivity_status = "Unable to Determine"

        else:

            inactivity_status = "No Login Recorded - Review"

        # ----------------------------------
        # Check administrator membership
        # ----------------------------------

        if any(
            group.lower() == "administrators"
            for group in groups
        ):

            admin_status = "Administrator"

        else:

            admin_status = "Standard User"

        # ----------------------------------
        # Check Guest account
        # ----------------------------------

        if username.lower() == "guest" and enabled:

            findings.append({

                "Control": "AC-2",
                "Account": username,
                "Finding": "Guest account is enabled",
                "Severity": "High",
                "Recommendation": (
                    "Review whether the Guest account "
                    "is authorized and disable it if unnecessary."
                )

            })

        # ----------------------------------
        # Check enabled inactive accounts
        # ----------------------------------

        if enabled and inactivity_status == "Potentially Inactive":

            findings.append({

                "Control": "AC-2",
                "Account": username,
                "Finding": "Account may be inactive",
                "Severity": "Medium",
                "Recommendation": (
                    "Verify account ownership and usage. "
                    "Disable if no longer required."
                )

            })

        # ----------------------------------
        # Check accounts with no login history
        # ----------------------------------

        if enabled and inactivity_status == "No Login Recorded - Review":

            findings.append({

                "Control": "AC-2",
                "Account": username,
                "Finding": "No login activity recorded",
                "Severity": "Low",
                "Recommendation": (
                    "Verify whether the account is necessary "
                    "and authorized."
                )

            })

        # ----------------------------------
        # Check password requirements
        # ----------------------------------

        if enabled and not password_required:

            findings.append({

                "Control": "AC-2",
                "Account": username,
                "Finding": "Password not required",
                "Severity": "High",
                "Recommendation": (
                    "Review account authentication settings "
                    "and organizational policy."
                )

            })

        # ----------------------------------
        # Record inventory
        # ----------------------------------

        inventory.append({

            "Username": username,

            "Enabled": enabled,

            "Last Logon": last_logon,

            "Password Last Set": password_last_set,

            "Password Expires": password_expires,

            "Password Required": password_required,

            "Account Type": admin_status,

            "Group Membership": ", ".join(groups),

            "Activity Status": inactivity_status

        })

    return inventory, findings


# ==========================================
# EXPORT ACCOUNT INVENTORY
# ==========================================

def export_inventory(inventory):

    if not inventory:

        print("No account inventory available.")

        return

    with open(
        INVENTORY_FILE,
        "w",
        newline="",
        encoding="utf-8"
    ) as file:

        writer = csv.DictWriter(
            file,
            fieldnames=inventory[0].keys()
        )

        writer.writeheader()

        writer.writerows(inventory)

    print("\nAccount inventory exported:")
    print(INVENTORY_FILE)


# ==========================================
# EXPORT COMPLIANCE REPORT
# ==========================================

def export_report(findings):

    fields = [
        "Control",
        "Account",
        "Finding",
        "Severity",
        "Recommendation"
    ]

    with open(
        REPORT_FILE,
        "w",
        newline="",
        encoding="utf-8"
    ) as file:

        writer = csv.DictWriter(
            file,
            fieldnames=fields
        )

        writer.writeheader()

        writer.writerows(findings)

    print("\nCompliance report exported:")
    print(REPORT_FILE)


# ==========================================
# DISPLAY RESULTS
# ==========================================

def display_results(inventory, findings):

    print("\n" + "=" * 55)

    print("       NIST 800-53 AC-2 COMPLIANCE CHECK")

    print("=" * 55)

    print("\nComputer:", os.environ.get("COMPUTERNAME", "Unknown"))

    print("Date:", datetime.now().strftime("%Y-%m-%d %H:%M:%S"))

    print("\nTotal Accounts Found:", len(inventory))

    enabled_accounts = sum(
        1 for account in inventory
        if account["Enabled"]
    )

    disabled_accounts = len(inventory) - enabled_accounts

    print("Enabled Accounts:", enabled_accounts)

    print("Disabled Accounts:", disabled_accounts)

    print("Potential Findings:", len(findings))

    print("\n" + "-" * 55)

    print("ACCOUNT REVIEW FINDINGS")

    print("-" * 55)

    if findings:

        for finding in findings:

            print("\nAccount:", finding["Account"])

            print("Issue:", finding["Finding"])

            print("Severity:", finding["Severity"])

            print("Recommendation:", finding["Recommendation"])

    else:

        print("\nNo automated findings identified.")

    print("\n" + "=" * 55)

    print("ASSESSMENT RESULT: MANUAL REVIEW REQUIRED")

    print("=" * 55)

    print("\nReports have been saved successfully.")


# ==========================================
# MAIN PROGRAM
# ==========================================

def main():

    print("=" * 55)

    print("       NIST 800-53 AC-2 COMPLIANCE CHECKER")

    print("=" * 55)

    accounts = collect_windows_accounts()

    if accounts is None:

        print("\nUnable to collect Windows account information.")

        print("Try running Spyder as Administrator.")

        return

    inventory, findings = analyze_accounts(accounts)

    export_inventory(inventory)

    export_report(findings)

    display_results(inventory, findings)


if __name__ == "__main__":

    main()
