import argparse
import sys
from pathlib import Path

# Direct script execution starts with scripts/ on the import path.
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.storage import Storage
from ui.dashboard import seed_gcc_events


def main() -> None:
    parser = argparse.ArgumentParser(description="Seed 160 synthetic GCC audit events.")
    parser.add_argument("--db", type=Path, help="SQLite path (default: DB_PATH or data/tripwire_audit.db)")
    parser.add_argument("--reset", action="store_true", help="Clear existing audit and approval rows first")
    args = parser.parse_args()
    counts = seed_gcc_events(Storage(args.db), reset=args.reset)
    print(
        f'Seeded {sum(counts.values()) - counts["PENDING"]} audit events '
        f'({counts["ALLOW"]} ALLOW, {counts["BLOCK"]} BLOCK, '
        f'{counts["REQUIRE_APPROVAL"]} REQUIRE_APPROVAL); {counts["PENDING"]} PENDING approvals.'
    )


if __name__ == "__main__":
    main()
