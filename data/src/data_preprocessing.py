
import pandas as pd
from pathlib import Path

# Project paths
BASE_DIR = Path(__file__).resolve().parent.parent
INPUT_FILE = BASE_DIR / "data" / "sample_cloud_logs.csv"
OUTPUT_FILE = BASE_DIR / "data" / "processed_cloud_logs.csv"


def load_cloud_logs():
    """Load and validate cloud security activity logs."""

    if not INPUT_FILE.exists():
        raise FileNotFoundError(f"Dataset not found: {INPUT_FILE}")

    df = pd.read_csv(INPUT_FILE)

    required_columns = [
        "timestamp",
        "username",
        "event_name",
        "source_ip",
        "region",
        "status"
    ]

    missing = set(required_columns) - set(df.columns)

    if missing:
        raise ValueError(f"Missing columns: {sorted(missing)}")

    return df


def preprocess_logs(df):
    """Clean logs and create initial security features."""

    df = df.copy()

    df["timestamp"] = pd.to_datetime(
        df["timestamp"], errors="coerce", utc=True
    )

    df = df.dropna(subset=["timestamp", "username", "event_name"])

    df["status"] = df["status"].astype(str).str.strip().str.lower()

    df["failed_login"] = (
        (df["event_name"] == "ConsoleLogin") &
        (df["status"] == "failed")
    ).astype(int)

    privileged_events = [
        "CreateAccessKey",
        "AttachUserPolicy",
        "DeleteTrail",
        "AssumeRole"
    ]

    df["privileged_activity"] = (
        df["event_name"].isin(privileged_events)
    ).astype(int)

    df["hour"] = df["timestamp"].dt.hour

    df["is_night_activity"] = (
        (df["hour"] < 6) | (df["hour"] >= 22)
    ).astype(int)

    return df


def main():
    logs = load_cloud_logs()
    processed = preprocess_logs(logs)

    processed.to_csv(OUTPUT_FILE, index=False)

    print("Cloud log preprocessing completed.")
    print(f"Total records: {len(processed)}")
    print(f"Failed login events: {processed['failed_login'].sum()}")
    print(f"Privileged activities: {processed['privileged_activity'].sum()}")
    print(f"Output saved to: {OUTPUT_FILE}")


if __name__ == "__main__":
    main()
