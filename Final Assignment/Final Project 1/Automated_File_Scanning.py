import re
from pathlib import Path


# ==========================================
# AUTOMATED FILE SCANNING AND REMEDIATION
# ==========================================

print("=" * 60)
print("       AUTOMATED FILE SCANNING AND REMEDIATION")
print("=" * 60)


# Locate the directory containing the text files
script_directory = Path(__file__).resolve().parent
text_directory = script_directory / "text_files"


# Check whether the directory exists
if not text_directory.exists():
    print("\nERROR: The text_files directory was not found.")
    raise SystemExit


# Locate all TXT files
text_files = sorted(text_directory.glob("*.txt"))

print(f"\nDirectory: {text_directory}")
print(f"TXT files found: {len(text_files)}")


# Define the target word
target_word = re.compile(r"\bmalicious\b", re.IGNORECASE)


# Track investigation results
files_scanned = 0
files_affected = 0
total_detections = 0
successful_removals = 0


# ==========================================
# PHASE 1: SCANNING AND REMEDIATION
# ==========================================

print("\n" + "=" * 60)
print("PHASE 1: SCANNING FILES")
print("=" * 60)


for file_path in text_files:

    files_scanned += 1

    # Read the original file
    with open(file_path, "r", encoding="utf-8") as file:
        lines = file.readlines()

    corrected_lines = []
    file_has_detection = False

    # Examine each line
    for line_number, line in enumerate(lines, start=1):

        matches = list(target_word.finditer(line))

        if matches:

            file_has_detection = True
            total_detections += len(matches)

            print("\n[!] INDICATOR DETECTED")
            print(f"File: {file_path.name}")
            print(f"Line Number: {line_number}")
            print(f"Original Line: {line.rstrip()}")

            # Remove only the identified word
            corrected_line = target_word.sub("", line)

            print(f"Corrected Line: {corrected_line.rstrip()}")

            corrected_lines.append(corrected_line)

        else:
            corrected_lines.append(line)

    # Save the corrected file only if a detection occurred
    if file_has_detection:

        files_affected += 1

        with open(file_path, "w", encoding="utf-8") as file:
            file.writelines(corrected_lines)

        print("\n[+] Corrected file saved.")

        
# ==========================================
# PHASE 2: VERIFICATION
# ==========================================

print("\n" + "=" * 60)
print("PHASE 2: VERIFYING REMEDIATION")
print("=" * 60)


remaining_detections = 0

# Rescan every TXT file
for file_path in text_files:

    with open(file_path, "r", encoding="utf-8") as file:
        contents = file.read()

    matches = target_word.findall(contents)

    if matches:
        remaining_detections += len(matches)

        print(f"\n[!] WARNING: Indicator still detected in {file_path.name}")


# Calculate successful removals
if remaining_detections == 0:
    successful_removals = total_detections

    print("\n[+] VERIFICATION SUCCESSFUL")
    print("The target word was successfully removed.")
    print("No remaining occurrences were detected.")

else:
    print("\n[!] VERIFICATION FAILED")
    print("The target word still exists in one or more files.")


# ==========================================
# PHASE 3: INVESTIGATION SUMMARY
# ==========================================

print("\n" + "=" * 60)
print("          INVESTIGATION SUMMARY")
print("=" * 60)

print(f"Total TXT files scanned: {files_scanned}")
print(f"Files containing indicator: {files_affected}")
print(f"Total occurrences detected: {total_detections}")
print(f"Successful removals verified: {successful_removals}")
print(f"Remaining occurrences: {remaining_detections}")

print("-" * 60)

if remaining_detections == 0 and total_detections > 0:

    print("FINAL STATUS: REMEDIATION SUCCESSFUL")

elif total_detections == 0:

    print("FINAL STATUS: NO INDICATORS DETECTED")

else:

    print("FINAL STATUS: REMEDIATION INCOMPLETE")

print("=" * 60)