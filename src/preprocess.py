from pathlib import Path
import pandas as pd

DATA_DIR = Path(__file__).resolve().parents[1] / "data"
RAW_PATH = DATA_DIR / "Phishing_Email.csv"
CLEAN_PATH = DATA_DIR / "cleaned_emails.csv"


def clean_data():
    df = pd.read_csv(RAW_PATH)
    original_count = len(df)

    # Keep only relevant columns
    df = df[["Email Text", "Email Type"]].copy()

    # Remove missing values
    df = df.dropna()

    # Standardize column names
    df = df.rename(columns={
        "Email Text": "text",
        "Email Type": "label"
    })

    # Remove surrounding whitespace
    df["text"] = df["text"].str.strip()
    df = df[df["text"] != ""].copy()

    # Convert labels to numerical values
    df["label"] = df["label"].map({
        "Safe Email": 0,
        "Phishing Email": 1
    })

    df = df.dropna(subset=["label"])
    df["label"] = df["label"].astype(int)

    # Identify emails with conflicting labels
    conflicts = df.groupby("text")["label"].nunique()
    conflicting_texts = conflicts[conflicts > 1].index
    df = df[~df["text"].isin(conflicting_texts)]

    # Remove duplicate email content
    df = df.drop_duplicates(subset=["text"])
    df = df.reset_index(drop=True)

    # Save cleaned dataset
    df.to_csv(CLEAN_PATH, index=False)

    print("\n=== DATA CLEANING RESULTS ===")
    print(f"Original records: {original_count:,}")
    print(f"Cleaned records: {len(df):,}")
    print(f"Removed records: {original_count - len(df):,}")
    print(f"Conflicting email texts: {len(conflicting_texts):,}")

    print("\n=== CLEANED CLASS DISTRIBUTION ===")
    print(df["label"].value_counts().sort_index())

    print("\nLabel 0 = Safe Email")
    print("Label 1 = Phishing Email")
    print(f"\nSaved to: {CLEAN_PATH}")

    return df


if __name__ == "__main__":
    clean_data()
