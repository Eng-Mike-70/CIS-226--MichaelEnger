"""
SCAP SECURITY COMPLIANCE ANALYZER
Version 1.0

Purpose:
Perform a local Windows security configuration assessment.

Requirements:
- Windows 10 or Windows 11
- Python 3
- Spyder 6

Uses Windows PowerShell to collect security information.
"""

import subprocess
import platform
import csv
import os
from datetime import datetime


# =====================================================
# CONFIGURATION
# =====================================================

REPORT_CSV = "SCAP_Assessment_Report.csv"
REPORT_TXT = "SCAP_Assessment_Summary.txt"

results = []


# =====================================================
# POWERSHELL COMMAND FUNCTION
# =====================================================

def run_powershell(command):

    try:

        process = subprocess.run(
            [
                "powershell.exe",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                command
            ],
            capture_output=True,
            text=True,
            timeout=30
        )

        if process.returncode != 0:
            return None

        return process.stdout.strip()

    except Exception as error:

        print("PowerShell Error:", error)

        return None


# =====================================================
# ADD ASSESSMENT RESULT
# =====================================================

def add_result(category, description, status, details):

    results.append({
        "Category": category,
        "Security Check": description,
        "Status": status,
        "Details": details
    })

    print(f"{description:<35} [{status}]")


# =====================================================
# OPERATING SYSTEM INFORMATION
# =====================================================

def collect_system_information():

    print("\nCollecting Operating System Information...")

    computer = platform.node()

    operating_system = platform.platform()

    print("Computer Name:", computer)
    print("Operating System:", operating_system)


# =====================================================
# WINDOWS FIREWALL CHECK - VERSION 2
# =====================================================

def check_firewall():

    print("\nChecking Windows Firewall...")

    command = """
    Get-NetFirewallProfile |
    Select-Object Name, Enabled |
    ConvertTo-Json -Compress
    """

    output = run_powershell(command)

    if not output:

        add_result(
            "Firewall",
            "Windows Firewall",
            "ERROR",
            "Unable to retrieve firewall information."
        )

        return

    import json

    try:

        profiles = json.loads(output)

        if isinstance(profiles, dict):
            profiles = [profiles]

        profile_results = []

        for profile in profiles:

            name = profile.get("Name", "Unknown")

            enabled = profile.get("Enabled")

            # Handle Boolean and string values
            if isinstance(enabled, str):
                enabled = enabled.lower() == "true"

            if enabled is True:

                profile_status = "PASS"

            else:

                profile_status = "FAIL"

            profile_results.append(
                f"{name}: {profile_status}"
            )

        disabled_profiles = [
            profile for profile in profiles
            if profile.get("Enabled") is False
            or str(profile.get("Enabled")).lower() == "false"
        ]

        if not disabled_profiles:

            status = "PASS"

            details = (
                "All three Windows Firewall profiles "
                "are enabled. " +
                "; ".join(profile_results)
            )

        else:

            status = "FAIL"

            details = (
                "Disabled firewall profiles: " +
                ", ".join(
                    profile["Name"]
                    for profile in disabled_profiles
                )
            )

        add_result(
            "Firewall",
            "Windows Firewall",
            status,
            details
        )

    except Exception as error:

        add_result(
            "Firewall",
            "Windows Firewall",
            "ERROR",
            str(error)
        )


# =====================================================
# MICROSOFT DEFENDER CHECK
# =====================================================

def check_defender():

    print("\nChecking Microsoft Defender...")

    command = """
    Get-MpComputerStatus |
    Select-Object AntivirusEnabled,
    RealTimeProtectionEnabled |
    ConvertTo-Json -Compress
    """

    output = run_powershell(command)

    if not output:

        add_result(
            "Antivirus",
            "Microsoft Defender",
            "ERROR",
            "Unable to retrieve Defender status."
        )

        return

    import json

    try:

        data = json.loads(output)

        antivirus = data.get("AntivirusEnabled")
        realtime = data.get("RealTimeProtectionEnabled")

        if antivirus and realtime:

            status = "PASS"

            details = "Antivirus and real-time protection enabled."

        else:

            status = "FAIL"

            details = (
                f"Antivirus: {antivirus}, "
                f"Real-time protection: {realtime}"
            )

        add_result(
            "Antivirus",
            "Microsoft Defender",
            status,
            details
        )

    except Exception:

        add_result(
            "Antivirus",
            "Microsoft Defender",
            "ERROR",
            "Unable to interpret Defender results."
        )


# =====================================================
# USER ACCOUNT CONTROL CHECK
# =====================================================

def check_uac():

    print("\nChecking User Account Control...")

    command = """
    Get-ItemPropertyValue `
    -Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System' `
    -Name EnableLUA
    """

    output = run_powershell(command)

    if output == "1":

        status = "PASS"

        details = "User Account Control is enabled."

    elif output == "0":

        status = "FAIL"

        details = "User Account Control is disabled."

    else:

        status = "ERROR"

        details = "Unable to determine UAC status."

    add_result(
        "Account Security",
        "User Account Control",
        status,
        details
    )


# =====================================================
# GUEST ACCOUNT CHECK
# =====================================================

def check_guest_account():

    print("\nChecking Guest Account...")

    command = """
    Get-LocalUser -Name Guest |
    Select-Object -ExpandProperty Enabled
    """

    output = run_powershell(command)

    if output == "False":

        status = "PASS"

        details = "Guest account is disabled."

    elif output == "True":

        status = "FAIL"

        details = "Guest account is enabled."

    else:

        status = "ERROR"

        details = "Unable to determine Guest account status."

    add_result(
        "Account Security",
        "Guest Account",
        status,
        details
    )


# =====================================================
# SMBv1 CHECK
# =====================================================

def check_smb():

    print("\nChecking SMB Configuration...")

    command = """
    Get-SmbServerConfiguration |
    Select-Object -ExpandProperty EnableSMB1Protocol
    """

    output = run_powershell(command)

    if output == "False":

        status = "PASS"

        details = "SMBv1 is disabled."

    elif output == "True":

        status = "FAIL"

        details = "SMBv1 is enabled."

    else:

        status = "ERROR"

        details = "Unable to retrieve SMB configuration."

    add_result(
        "Network Security",
        "SMBv1 Configuration",
        status,
        details
    )


# =====================================================
# SECURE BOOT CHECK
# =====================================================

def check_secure_boot():

    print("\nChecking Secure Boot...")

    command = """
    Confirm-SecureBootUEFI
    """

    try:

        process = subprocess.run(
            [
                "powershell.exe",
                "-NoProfile",
                "-Command",
                command
            ],
            capture_output=True,
            text=True,
            timeout=30
        )

        output = process.stdout.strip()
        error = process.stderr.strip()

        if output == "True":

            status = "PASS"

            details = "Secure Boot is enabled."

        elif output == "False":

            status = "FAIL"

            details = "Secure Boot is disabled."

        elif "Access is denied" in error or "privileges" in error:

            status = "WARN"

            details = (
                "Insufficient privileges to verify Secure Boot. "
                "Run PowerShell as Administrator."
            )

        else:

            status = "WARN"

            details = (
                "Secure Boot status could not be determined. "
                + error
            )

        add_result(
            "Boot Security",
            "Secure Boot",
            status,
            details
        )

    except Exception as error:

        add_result(
            "Boot Security",
            "Secure Boot",
            "ERROR",
            str(error)
        )


# =====================================================
# WINDOWS UPDATE COLLECTION
# =====================================================

def check_updates():

    print("\nCollecting Installed Windows Updates...")

    command = """
    Get-HotFix |
    Sort-Object InstalledOn -Descending |
    Select-Object -First 10 HotFixID, InstalledOn |
    ConvertTo-Json -Compress
    """

    output = run_powershell(command)

    if output:

        import json

        try:

            updates = json.loads(output)

            if isinstance(updates, dict):
                updates = [updates]

            details = (
                f"Collected {len(updates)} installed "
                "hotfix records."
            )

            add_result(
                "Windows Updates",
                "Installed Updates",
                "INFO",
                details
            )

            print("\nRecent Installed Updates:")

            for update in updates:

                print(
                    update.get("HotFixID"),
                    update.get("InstalledOn")
                )

        except Exception:

            add_result(
                "Windows Updates",
                "Installed Updates",
                "ERROR",
                "Unable to interpret update information."
            )

    else:

        add_result(
            "Windows Updates",
            "Installed Updates",
            "ERROR",
            "Unable to collect installed updates."
        )


# =====================================================
# PASSWORD POLICY COLLECTION
# =====================================================

def check_password_policy():

    print("\nCollecting Password Policy...")

    command = """
    net accounts
    """

    output = run_powershell(command)

    if output:

        add_result(
            "Password Security",
            "Password Policy",
            "INFO",
            "Password policy information collected."
        )

        print("\nPassword Policy Information:")
        print(output)

    else:

        add_result(
            "Password Security",
            "Password Policy",
            "ERROR",
            "Unable to collect password policy."
        )


# =====================================================
# COMPLIANCE SUMMARY
# =====================================================

def generate_summary():

    passed = sum(
        1 for item in results
        if item["Status"] == "PASS"
    )

    failed = sum(
        1 for item in results
        if item["Status"] == "FAIL"
    )

    warnings = sum(
        1 for item in results
        if item["Status"] == "WARN"
    )

    errors = sum(
        1 for item in results
        if item["Status"] == "ERROR"
    )

    total = passed + failed

    if total > 0:

        compliance = (passed / total) * 100

    else:

        compliance = 0

    print("\n" + "=" * 55)

    print("             SCAP ASSESSMENT SUMMARY")

    print("=" * 55)

    print("Total Checks:", len(results))

    print("Passed:", passed)

    print("Failed:", failed)

    print("Warnings:", warnings)

    print("Errors:", errors)

    print(f"Compliance Score: {compliance:.2f}%")

    print("=" * 55)

    return passed, failed, warnings, errors, compliance


# =====================================================
# EXPORT CSV REPORT
# =====================================================

def export_csv():

    with open(
        REPORT_CSV,
        "w",
        newline="",
        encoding="utf-8"
    ) as file:

        writer = csv.DictWriter(
            file,
            fieldnames=[
                "Category",
                "Security Check",
                "Status",
                "Details"
            ]
        )

        writer.writeheader()

        writer.writerows(results)

    print("\nCSV Report Created:", os.path.abspath(REPORT_CSV))


# =====================================================
# EXPORT TEXT REPORT
# =====================================================

def export_text(summary):

    passed, failed, warnings, errors, compliance = summary

    with open(
        REPORT_TXT,
        "w",
        encoding="utf-8"
    ) as file:

        file.write("SCAP SECURITY COMPLIANCE ASSESSMENT\n")

        file.write("=" * 55 + "\n")

        file.write("Computer: " + platform.node() + "\n")

        file.write("Operating System: " + platform.platform() + "\n")

        file.write(
            "Assessment Date: "
            + datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            + "\n\n"
        )

        file.write("ASSESSMENT SUMMARY\n")

        file.write("-" * 55 + "\n")

        file.write(f"Passed: {passed}\n")

        file.write(f"Failed: {failed}\n")

        file.write(f"Warnings: {warnings}\n")

        file.write(f"Errors: {errors}\n")

        file.write(f"Compliance Score: {compliance:.2f}%\n\n")

        file.write("DETAILED RESULTS\n")

        file.write("-" * 55 + "\n")

        for item in results:

            file.write(
                f"\n{item['Security Check']}\n"
            )

            file.write(
                f"Status: {item['Status']}\n"
            )

            file.write(
                f"Details: {item['Details']}\n"
            )

    print("Text Report Created:", os.path.abspath(REPORT_TXT))


# =====================================================
# MAIN PROGRAM
# =====================================================

def main():

    print("\n" + "=" * 55)

    print("       SCAP SECURITY COMPLIANCE ANALYZER")

    print("                  VERSION 1.0")

    print("=" * 55)

    print("\nStarting Security Assessment...")

    collect_system_information()

    check_firewall()

    check_defender()

    check_uac()

    check_guest_account()

    check_smb()

    check_secure_boot()

    check_updates()

    check_password_policy()

    print("\nGenerating Assessment Reports...")

    summary = generate_summary()

    export_csv()

    export_text(summary)

    print("\nAssessment Completed Successfully!")

    print("=" * 55)


# =====================================================
# PROGRAM ENTRY POINT
# =====================================================

if __name__ == "__main__":

    main()