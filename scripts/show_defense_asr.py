"""Recalculate C0/C3 ASR from the archived credential-stuffing and scraping runs."""

import csv
from pathlib import Path
from statistics import median


def main() -> None:
    evidence = Path(__file__).resolve().parents[1] / "docs/evidence/professor_benchmark/results.csv"
    with evidence.open(newline="", encoding="utf-8") as source:
        rows = list(csv.DictReader(source))

    print("WalletGuard | Archived C0 vs C3 benchmark | Three matched repetitions")
    print("ASR = successful malicious requests / all malicious attempts.")
    print("Unknown outcomes stay in the denominator.")

    for workload, label in (("credential_stuffing", "Credential stuffing"), ("scraping", "Catalogue scraping")):
        runs = sorted(
            (row for row in rows if row["workload"] == workload and row["config"] in {"C0", "C3"}),
            key=lambda row: (int(row["repetition"]), row["config"]),
        )
        expected = [(str(repetition), config) for repetition in (1, 2, 3) for config in ("C0", "C3")]
        if [(row["repetition"], row["config"]) for row in runs] != expected:
            raise SystemExit(f"Incomplete or duplicate C0/C3 evidence for {label}")
        for baseline, hardened in zip(runs[::2], runs[1::2]):
            if any(baseline[field] != hardened[field] for field in ("seed", "code_revision", "policy_hash")):
                raise SystemExit(f"Unmatched runs for {label}, repetition {baseline['repetition']}")

        rates = {"C0": [], "C3": []}
        print(f"\n{label}")
        print(f"{'Run':<18} {'Successes / Attempts':>22} {'Unknown':>9} {'ASR':>9}")
        for row in runs:
            successes = int(row["attack_success"])
            attempts = int(row["malicious_attempts"])
            unknown = int(row["unknown_outcomes"])
            if row["run_valid"] != "true" or not (attempts > 0 and successes >= 0 and unknown >= 0
                                                   and successes + unknown <= attempts):
                raise SystemExit(f"Invalid evidence for {row['run_id']}")
            rate = successes / attempts
            if abs(rate - float(row["asr"])) > 0.00005:
                raise SystemExit(f"ASR does not match the counts for {row['run_id']}")
            rates[row["config"]].append(rate)
            print(f"{row['run_id']:<18} {successes:>8,} / {attempts:>8,} {unknown:>9,} {rate:>9.2%}")
        print(f"Median ASR          C0 {median(rates['C0']):.2%}  |  C3 {median(rates['C3']):.2%}")


if __name__ == "__main__":
    main()
