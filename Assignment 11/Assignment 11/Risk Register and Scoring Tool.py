from pathlib import Path
import pandas as pd

# Fixed assessment date specified by the lab guide
ASSESSMENT_DATE = pd.Timestamp("2026-11-22")

REQUIRED_COLUMNS = [
    "Risk_ID",
    "Risk_Description",
    "Inherent_Likelihood",
    "Inherent_Impact",
    "Residual_Likelihood",
    "Residual_Impact",
    "Treatment_Strategy",
    "Due_Date",
    "Treatment_Status",
    "Owner",
]

SCORE_COLUMNS = [
    "Inherent_Likelihood",
    "Inherent_Impact",
    "Residual_Likelihood",
    "Residual_Impact",
]


def load_and_inspect(csv_path: Path) -> pd.DataFrame:
    """Read the input CSV safely and print initial inspection diagnostics."""
    if not csv_path.exists():
        raise FileNotFoundError(f"Input file not found: {csv_path}")

    df = pd.read_csv(csv_path)

    if df.empty:
        raise ValueError("Input CSV is empty. Cannot generate a risk register.")

    print("=== DATA INSPECTION ===")
    print("First 5 rows (df.head()):")
    print(df.head(), "\n")
    print("DataFrame info (df.info()):")
    df.info()
    print("\nColumns (df.columns):")
    print(list(df.columns), "\n")
    print("Missing values per column (df.isna().sum()):")
    print(df.isna().sum(), "\n")

    return df


def validate_data(df: pd.DataFrame) -> pd.DataFrame:
    """Strictly validate schema, IDs, 1-5 numeric scores, and due dates."""
    # 1. Validate required columns
    missing_cols = [col for col in REQUIRED_COLUMNS if col not in df.columns]
    if missing_cols:
        raise ValueError(f"Missing required column(s): {missing_cols}")

    # 2. Validate unique, non-null Risk_IDs
    if df["Risk_ID"].isna().any():
        raise ValueError("Null Risk_ID detected. Every record must have a Risk_ID.")
    if df["Risk_ID"].duplicated().any():
        dupes = df.loc[df["Risk_ID"].duplicated(), "Risk_ID"].tolist()
        raise ValueError(f"Duplicate Risk_ID(s) detected: {dupes}")

    # 3. Validate numeric 1-5 scores without silent coercion
    for col in SCORE_COLUMNS:
        if df[col].isna().any():
            raise ValueError(f"Missing score value(s) detected in column '{col}'.")
        try:
            numeric_series = pd.to_numeric(df[col], errors="raise")
        except (ValueError, TypeError) as exc:
            raise ValueError(f"Non-numeric score detected in column '{col}'.") from exc

        # Ensure integer values within [1, 5]
        if not (numeric_series % 1 == 0).all():
            raise ValueError(f"Non-integer score detected in column '{col}'.")
        if not numeric_series.between(1, 5).all():
            invalid_vals = numeric_series[~numeric_series.between(1, 5)].tolist()
            raise ValueError(
                f"Out-of-range score(s) {invalid_vals} in '{col}'. Must be between 1 and 5."
            )
        df[col] = numeric_series.astype(int)

    # 4. Validate Due_Date values strictly
    if df["Due_Date"].isna().any():
        raise ValueError("Missing Due_Date value(s) detected.")
    try:
        df["Due_Date"] = pd.to_datetime(df["Due_Date"], format="%Y-%m-%d", errors="raise")
    except (ValueError, TypeError) as exc:
        raise ValueError("Malformed date detected in 'Due_Date'. Expected YYYY-MM-DD.") from exc

    # 5. Validate Treatment_Status is present
    if df["Treatment_Status"].isna().any():
        raise ValueError("Missing Treatment_Status value(s) detected.")

    return df


def assign_risk_level(score: int) -> str:
    """Map numeric risk scores (1-25) to classroom risk bands."""
    if 1 <= score <= 5:
        return "Low"
    if 6 <= score <= 11:
        return "Medium"
    if 12 <= score <= 19:
        return "High"
    if 20 <= score <= 25:
        return "Critical"
    raise ValueError(f"Unexpected risk score outside 1-25 range: {score}")


def score_and_prioritize(df: pd.DataFrame) -> pd.DataFrame:
    """Calculate risk scores, levels, anomaly flags, overdue status, and sort."""
    # Vectorized risk multiplication
    df["Inherent_Risk"] = df["Inherent_Likelihood"] * df["Inherent_Impact"]
    df["Residual_Risk"] = df["Residual_Likelihood"] * df["Residual_Impact"]

    # Assign risk bands based on Residual Risk
    df["Inherent_Risk_Level"] = df["Inherent_Risk"].apply(assign_risk_level)
    df["Risk_Level"] = df["Residual_Risk"].apply(assign_risk_level)

    # Flag anomalous records where Residual_Risk > Inherent_Risk (do not auto-correct)
    df["Review_Flag"] = df["Residual_Risk"] > df["Inherent_Risk"]

    # Overdue if Due_Date < 2026-11-22 AND Treatment_Status is not Closed
    normalized_status = df["Treatment_Status"].astype(str).str.strip().str.lower()
    df["Overdue"] = (df["Due_Date"] < ASSESSMENT_DATE) & (normalized_status != "closed")

    # Sort by Residual_Risk descending, then Risk_ID ascending for deterministic ties
    df = df.sort_values(
        by=["Residual_Risk", "Risk_ID"],
        ascending=[False, True],
    ).reset_index(drop=True)

    # Format Due_Date cleanly as YYYY-MM-DD string for CSV export
    df["Due_Date"] = df["Due_Date"].dt.strftime("%Y-%m-%d")

    return df


def main() -> None:
    base_dir = Path(__file__).resolve().parent
    input_file = base_dir / "risk_register_input.csv"
    output_file = base_dir / "management_risk_register.csv"

    df = load_and_inspect(input_file)
    df = validate_data(df)
    register_df = score_and_prioritize(df)

    # Export without modifying the original source file
    register_df.to_csv(output_file, index=False)

    print("=== MANAGEMENT RISK REGISTER SUMMARY ===")
    print(f"Total Risks Evaluated : {len(register_df)}")
    print(f"Overdue Treatments    : {int(register_df['Overdue'].sum())}")
    print(f"Anomaly Review Flags  : {int(register_df['Review_Flag'].sum())}\n")

    print("Residual Risk-Level Distribution:")
    level_order = ["Critical", "High", "Medium", "Low"]
    counts = register_df["Risk_Level"].value_counts().reindex(level_order, fill_value=0)
    for level, count in counts.items():
        print(f"  {level:<10}: {count}")

    print("\nTop Prioritized Risks:")
    cols_to_show = [
        "Risk_ID",
        "Risk_Description",
        "Inherent_Risk",
        "Residual_Risk",
        "Risk_Level",
        "Due_Date",
        "Treatment_Status",
        "Overdue",
    ]
    print(register_df[cols_to_show].to_string(index=False))
    print(f"\nExported management register to: {output_file}")


if __name__ == "__main__":
    main()