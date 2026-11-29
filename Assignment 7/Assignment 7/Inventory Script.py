import platform
import subprocess
import json
import csv
import socket
from datetime import datetime


# ==========================================
# SYSTEM SECURITY INVENTORY
# ==========================================

print("=" * 55)
print("          SYSTEM SECURITY INVENTORY")
print("=" * 55)


# ==========================================
# FUNCTION 1: COLLECT OPERATING SYSTEM INFO
# ==========================================

def collect_os_information():

    print("\n[1] Collecting Operating System Information...")

    os_info = {
        "Computer Name": socket.gethostname(),
        "Operating System": platform.system(),
        "OS Release": platform.release(),
        "OS Version": platform.version(),
        "Architecture": platform.machine(),
        "Processor": platform.processor()
    }

    for key, value in os_info.items():
        print(f"{key}: {value}")

    return os_info


# ==========================================
# FUNCTION 2: COLLECT INSTALLED HOTFIXES
# ==========================================

def collect_hotfixes():

    print("\n[2] Collecting Installed Windows Hotfixes...")

    command = (
        "Get-HotFix | "
        "Select-Object HotFixID, Description, InstalledOn | "
        "ConvertTo-Json -Compress"
    )

    try:

        result = subprocess.run(
            ["powershell", "-NoProfile", "-Command", command],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=60
        )

        if result.returncode != 0:

            print("Error collecting hotfix information.")
            print(result.stderr)
            return []

        if not result.stdout.strip():

            print("No hotfix information returned.")
            return []

        hotfixes = json.loads(result.stdout)

        # Convert a single result into a list
        if isinstance(hotfixes, dict):
            hotfixes = [hotfixes]

        for hotfix in hotfixes:

            print(
                f"Hotfix: {hotfix.get('HotFixID')} | "
                f"Description: {hotfix.get('Description')} | "
                f"Installed: {hotfix.get('InstalledOn')}"
            )

        print(f"\nTotal Hotfixes Found: {len(hotfixes)}")

        return hotfixes

    except subprocess.TimeoutExpired:

        print("PowerShell command timed out.")
        return []

    except json.JSONDecodeError:

        print("Unable to process hotfix information.")
        return []

    except Exception as error:

        print(f"Hotfix collection error: {error}")
        return []


# ==========================================
# FUNCTION 3: COLLECT LISTENING TCP PORTS
# ==========================================

def collect_listening_ports():

    print("\n[3] Collecting Local Listening TCP Ports...")

    command = (
        "Get-NetTCPConnection -State Listen | "
        "Select-Object LocalAddress, LocalPort, OwningProcess | "
        "ConvertTo-Json -Compress"
    )

    try:

        result = subprocess.run(
            ["powershell", "-NoProfile", "-Command", command],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=60
        )

        if result.returncode != 0:

            print("Error collecting listening ports.")
            print(result.stderr)
            return []

        if not result.stdout.strip():

            print("No listening TCP ports found.")
            return []

        ports = json.loads(result.stdout)

        # Convert a single result into a list
        if isinstance(ports, dict):
            ports = [ports]

        for port in ports:

            print(
                f"Address: {port.get('LocalAddress')} | "
                f"Port: {port.get('LocalPort')} | "
                f"PID: {port.get('OwningProcess')}"
            )

        print(f"\nTotal Listening TCP Ports: {len(ports)}")

        return ports

    except subprocess.TimeoutExpired:

        print("PowerShell command timed out.")
        return []

    except json.JSONDecodeError:

        print("Unable to process listening port information.")
        return []

    except Exception as error:

        print(f"Port collection error: {error}")
        return []


# ==========================================
# FUNCTION 4: IDENTIFY PROCESS NAMES
# ==========================================

def identify_processes(ports):

    print("\n[4] Identifying Processes Using Listening Ports...")

    # Store process information to avoid repeated lookups
    process_cache = {}

    for port in ports:

        pid = port.get("OwningProcess")

        try:

            pid = int(pid)

            # Check whether we already looked up this PID
            if pid not in process_cache:

                command = (
                    f"Get-Process -Id {pid} "
                    "-ErrorAction Stop | "
                    "Select-Object -ExpandProperty ProcessName"
                )

                result = subprocess.run(
                    ["powershell", "-NoProfile", "-Command", command],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=15
                )

                if result.returncode == 0 and result.stdout.strip():

                    process_cache[pid] = result.stdout.strip()

                else:

                    process_cache[pid] = "Unknown"

            # Add process name to port information
            port["ProcessName"] = process_cache[pid]

        except (ValueError, TypeError):

            port["ProcessName"] = "Unknown"

        except subprocess.TimeoutExpired:

            port["ProcessName"] = "Lookup Timed Out"

        except Exception:

            port["ProcessName"] = "Unknown"

        print(
            f"Port: {port.get('LocalPort')} | "
            f"PID: {pid} | "
            f"Process: {port['ProcessName']}"
        )

    return ports


# ==========================================
# FUNCTION 5: EXPORT INFORMATION TO CSV
# ==========================================

def export_to_csv(filename, data, fieldnames):

    try:

        with open(
            filename,
            "w",
            newline="",
            encoding="utf-8"
        ) as file:

            writer = csv.DictWriter(
                file,
                fieldnames=fieldnames,
                extrasaction="ignore"
            )

            writer.writeheader()
            writer.writerows(data)

        print(f"Export successful: {filename}")

    except Exception as error:

        print(f"Export error for {filename}: {error}")


# ==========================================
# MAIN PROGRAM
# ==========================================

def main():

    print("\nStarting System Security Inventory...\n")

    # Collect operating system information
    os_info = collect_os_information()

    # Collect installed Windows hotfixes
    hotfixes = collect_hotfixes()

    # Collect listening TCP ports
    ports = collect_listening_ports()

    # Identify processes associated with listening ports
    ports = identify_processes(ports)

    # ======================================
    # EXPORT OPERATING SYSTEM INFORMATION
    # ======================================

    export_to_csv(
        "OS_Information.csv",
        [os_info],
        list(os_info.keys())
    )

    # ======================================
    # EXPORT INSTALLED HOTFIXES
    # ======================================

    export_to_csv(
        "Installed_Hotfixes.csv",
        hotfixes,
        ["HotFixID", "Description", "InstalledOn"]
    )

    # ======================================
    # EXPORT LISTENING TCP PORTS
    # ======================================

    export_to_csv(
        "Listening_TCP_Ports.csv",
        ports,
        [
            "LocalAddress",
            "LocalPort",
            "OwningProcess",
            "ProcessName"
        ]
    )

    # ======================================
    # COMPLETION MESSAGE
    # ======================================

    print("\n" + "=" * 55)
    print("       SYSTEM INVENTORY COMPLETED")
    print("=" * 55)

    print("\nReports have been saved as CSV files.")

    print(
        "\nCollection completed:",
        datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    )


# ==========================================
# RUN THE PROGRAM
# ==========================================

if __name__ == "__main__":

    main()