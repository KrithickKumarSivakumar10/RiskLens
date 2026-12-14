"""
Fuzzy dedup in plain Python (no compiled libraries).

Same method as before: TF-IDF over title + description, cosine similarity,
merge above THRESHOLD, only within the same asset+port.
"""
import math
import re
import runpy
from collections import Counter, defaultdict
from importlib.util import find_spec
from pathlib import Path

THRESHOLD = 0.55

# Read scikit-learn's stop-word list (a plain text .py file) without importing
# scikit-learn itself, which would load the blocked DLLs.
STOP_WORDS = runpy.run_path(
    str(Path(find_spec("sklearn").origin).parent / "feature_extraction" / "_stop_words.py")
)["ENGLISH_STOP_WORDS"]


def _tokens(text: str) -> list[str]:
    return [t for t in re.findall(r"(?u)\b\w\w+\b", text.lower()) if t not in STOP_WORDS]


def _similarity(texts: list[str]) -> list[list[float]]:
    counts = [Counter(_tokens(t)) for t in texts]
    n = len(texts)
    df = Counter(term for c in counts for term in c)
    if not df:
        raise ValueError("empty vocabulary")

    vectors = []
    for c in counts:
        v = {term: tf * (math.log((1 + n) / (1 + df[term])) + 1) for term, tf in c.items()}
        norm = math.sqrt(sum(x * x for x in v.values())) or 1.0
        vectors.append({term: x / norm for term, x in v.items()})

    return [[sum(x * b.get(term, 0.0) for term, x in a.items()) for b in vectors] for a in vectors]


def _bucket_key(f: dict) -> tuple:
    return (f["asset"].lower(), f["port"])


def fuzzy_dedup(findings: list[dict], threshold: float = THRESHOLD) -> list[dict]:
    buckets = defaultdict(list)
    for f in findings:
        buckets[_bucket_key(f)].append(f)

    output = []
    for group in buckets.values():
        if len(group) < 2:
            output.extend(group)
            continue

        texts = [f"{g['title']} {g.get('description','')}" for g in group]
        try:
            sim = _similarity(texts)
        except ValueError:
            output.extend(group)
            continue

        n = len(group)
        parent = list(range(n))

        def find(x):
            while parent[x] != x:
                parent[x] = parent[parent[x]]
                x = parent[x]
            return x

        for i in range(n):
            for j in range(i + 1, n):
                if sim[i][j] >= threshold:
                    ri, rj = find(i), find(j)
                    if ri != rj:
                        parent[rj] = ri

        clusters = defaultdict(list)
        for i in range(n):
            clusters[find(i)].append(group[i])

        for cluster in clusters.values():
            if len(cluster) == 1:
                output.append(cluster[0])
                continue
            base = max(cluster, key=lambda r: len(r.get("description", "") or ""))
            rec = dict(base)
            rec["contributing_scanners"] = sorted({
                s for g in cluster
                for s in (g.get("contributing_scanners") or ([g.get("source_scanner")] if g.get("source_scanner") else []))
                if s
            })
            rec["dedup_type"] = "fuzzy_merge"
            if not rec.get("cve_id"):
                for g in cluster:
                    if g.get("cve_id"):
                        rec["cve_id"] = g["cve_id"]
                        break
            output.append(rec)

    return output