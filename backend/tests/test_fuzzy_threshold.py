"""
Evidence for the "how was the fuzzy-dedup threshold tuned" interview
question. Loads labeled_pairs.csv (hand-labeled true/false duplicate
pairs from the fixture data) and reports precision/recall at the
threshold actually used in dedup/fuzzy_dedup.py.

Run: pytest backend/tests/test_fuzzy_threshold.py -s
"""
import csv
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity
from app.dedup.fuzzy_dedup import THRESHOLD

PAIRS_CSV = pathlib.Path(__file__).parent / "labeled_pairs.csv"


def load_pairs():
    with open(PAIRS_CSV) as f:
        return list(csv.DictReader(f))


def similarity(a: str, b: str) -> float:
    vec = TfidfVectorizer(stop_words="english").fit_transform([a, b])
    return cosine_similarity(vec)[0][1]


def test_threshold_precision():
    pairs = load_pairs()
    tp = fp = tn = fn = 0
    for row in pairs:
        sim = similarity(row["finding_a_title"], row["finding_b_title"])
        predicted_dup = sim >= THRESHOLD
        actual_dup = row["same_asset_port"] == "yes" and row["is_true_duplicate"] == "1"

        if predicted_dup and actual_dup:
            tp += 1
        elif predicted_dup and not actual_dup:
            fp += 1
        elif not predicted_dup and not actual_dup:
            tn += 1
        else:
            fn += 1

    precision = tp / (tp + fp) if (tp + fp) else 1.0
    recall = tp / (tp + fn) if (tp + fn) else 1.0
    print(f"\nthreshold={THRESHOLD}  tp={tp} fp={fp} tn={tn} fn={fn}  "
          f"precision={precision:.2f} recall={recall:.2f}")

    # the bar we actually cite in the interview-readiness section:
    # precision must stay >= 0.8 on this labeled set (small N, so not 0.95
    # exactly, but this is the artifact you show to justify the number)
    assert precision >= 0.8


if __name__ == "__main__":
    test_threshold_precision()
