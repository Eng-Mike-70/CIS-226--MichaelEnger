import pandas as pd
from pathlib import Path

# 1. LOAD DATA
base_dir = Path(__file__).parent
controls_file = base_dir / "control_requirements.csv"
evidence_file = base_dir / "assessment_evidence.csv"

df_controls = pd.read_csv(controls_file)
df_evidence = pd.read_csv(evidence_file)

# 2. MERGE & IDENTIFY GAPS
df_merged = pd.merge(df_controls, df_evidence, on="Control_ID", how="left")
df_merged["Assessment_Status"] = df_merged["Assessment_Status"].fillna("Untested")
df_merged["Status_Clean"] = df_merged["Assessment_Status"].str.strip().str.title()

# Exclude both Passing and Not Applicable controls from the remediation list
non_gap_statuses = ["Passed", "Pass", "Compliant", "Not Applicable", "N/A"]
gaps_df = df_merged[~df_merged["Status_Clean"].isin(non_gap_statuses)].copy()

# 3. SUMMARIZE COMPLIANCE STATUS
applicable_df = df_merged[~df_merged["Status_Clean"].isin(["Not Applicable", "N/A"])]
total_applicable = len(applicable_df)
passed_controls = applicable_df["Status_Clean"].isin(["Passed", "Pass", "Compliant"]).sum()
compliance_rate = (passed_controls / total_applicable) * 100 if total_applicable > 0 else 0

print("=== COMPLIANCE SUMMARY ===")
print(f"Total Controls Evaluated:    {len(df_merged)}")
print(f"Applicable Controls:         {total_applicable}")
print(f"Applicable Compliance Rate:  {compliance_rate:.1f}%\n")
print(df_merged["Status_Clean"].value_counts().to_string())

# 4. PRIORITIZE & EXPORT REMEDIATION REPORT
priority_map = {"Critical": 1, "High": 2, "Medium": 3, "Low": 4}
gaps_df["Priority_Rank"] = gaps_df["Severity"].str.strip().str.title().map(priority_map).fillna(5)

remediation_report = gaps_df.sort_values(by=["Priority_Rank", "Status_Clean"], ascending=[True, True])
remediation_report = remediation_report.drop(columns=["Status_Clean", "Priority_Rank"])

output_file = base_dir / "prioritized_remediation_report.csv"
remediation_report.to_csv(output_file, index=False)
print(f"\nSaved {len(remediation_report)} remediation items to {output_file.name}")
