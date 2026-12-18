from pathlib import Path
import pandas as pd

DATA_PATH = (
    Path(__file__).resolve().parents[1]
    / "data"
    / "Phishing_Email.csv"
)

def main():
    df = pd.read_csv(DATA_PATH)

    print("\n=== DATASET OVERVIEW ===")
    print(f"Total records: {len(df):,}")
    print(f"Total columns: {len(df.columns)}")

    print("\n=== COLUMN NAMES ===")
    print(df.columns.tolist())

    print("\n=== DATA TYPES ===")
    print(df.dtypes)

    print("\n=== MISSING VALUES ===")
    print(df.isnull().sum())

    print("\n=== DUPLICATE RECORDS ===")
    print(df.duplicated().sum())

    if "Email Type" in df.columns:
        print("\n=== CLASS DISTRIBUTION ===")
        print(df["Email Type"].value_counts())

        print("\n=== CLASS PERCENTAGES ===")
        print(
            df["Email Type"]
            .value_counts(normalize=True)
            .mul(100)
            .round(2)
        )

if __name__ == "__main__":
    main()
