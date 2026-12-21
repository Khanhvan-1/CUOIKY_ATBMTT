"""Ranking / classification metrics, paired stratified bootstrap, tie bounds,
McNemar + Holm, calibration and decision-curve utilities (numpy only)."""
import hashlib
import math

import numpy as np


# ------------------------------------------------------------------ ordering
def tie_keys(cves, seed):
    """Deterministic pseudo-random tie-break key per CVE (same idea as midterm core.ranked)."""
    return np.array([int(hashlib.sha256(f"{seed}_{c}".encode()).hexdigest()[:12], 16) for c in cves],
                    dtype=np.int64)


def order(scores, ties):
    """Indices sorted by score desc, then tie key desc."""
    return np.lexsort((-ties, -np.asarray(scores, dtype=float)))


def positive_ranks(scores, labels, ties):
    """0-based ranks of positives in the ordering (sorted ascending)."""
    o = order(scores, ties)
    lab = np.asarray(labels)[o]
    return np.flatnonzero(lab == 1)


def bounded_ranks(scores, labels, optimistic):
    """Positive ranks when positives are placed first (optimistic) or last inside each tie block."""
    s = np.asarray(scores, dtype=float)
    y = np.asarray(labels)
    sec = -y if optimistic else y
    o = np.lexsort((sec, -s))
    return np.flatnonzero(y[o] == 1)


def budget_k(n, budget):
    return max(1, int(math.ceil(budget * n)))


# ------------------------------------------------------- metrics from ranks
def metrics_from_ranks(ranks, n, n_pos, budgets, ks):
    """ranks: sorted 0-based ranks of each positive copy (len == n_pos)."""
    r = np.asarray(ranks, dtype=float)
    out = {}
    if n_pos == 0:
        return out
    for b in budgets:
        k = budget_k(n, b)
        hits = int(np.sum(r < k))
        out[f"recall@{b:.0%}"] = hits / n_pos
        out[f"precision@{b:.0%}"] = hits / k
    for k in ks:
        hits = int(np.sum(r < k))
        out[f"recall@{k}"] = hits / n_pos
        out[f"precision@{k}"] = hits / k
        dcg = float(np.sum(1.0 / np.log2(r[r < k] + 2)))
        idcg = float(np.sum(1.0 / np.log2(np.arange(min(n_pos, k)) + 2)))
        out[f"ndcg@{k}"] = dcg / idcg
    out["ap"] = float(np.mean(np.arange(1, n_pos + 1) / (r + 1)))
    need = int(math.ceil(0.5 * n_pos))
    out["workload50"] = int(r[need - 1] + 1)
    out["workload50_frac"] = out["workload50"] / n
    return out


def evaluate_scores(scores, labels, cves, budgets, ks, tie_seed):
    y = np.asarray(labels)
    ranks = positive_ranks(scores, y, tie_keys(cves, tie_seed))
    return metrics_from_ranks(ranks, len(y), int(y.sum()), budgets, ks)


def tie_bounds(scores, labels, budgets, ks):
    """Min/max of recall at each budget/K over all orderings consistent with the scores."""
    y = np.asarray(labels)
    n, p = len(y), int(y.sum())
    lo = metrics_from_ranks(bounded_ranks(scores, y, False), n, p, budgets, ks)
    hi = metrics_from_ranks(bounded_ranks(scores, y, True), n, p, budgets, ks)
    out = {}
    for key in lo:
        if key.startswith("recall@"):
            out[key + "_min"] = lo[key]
            out[key + "_max"] = hi[key]
    s = np.asarray(scores, dtype=float)
    for b in budgets:
        k = budget_k(n, b)
        srt = np.sort(s)[::-1]
        boundary = srt[k - 1]
        out[f"tieblock@{b:.0%}_size"] = int(np.sum(s == boundary))
    return out


# ------------------------------------------------------- paired bootstrap
class PairedBootstrap:
    """Stratified (positives / negatives resampled separately inside every cutoff)
    paired bootstrap. All policies share the same resampled multiplicities."""

    def __init__(self, groups, resamples, seed):
        """groups: list of (labels array, cves) per cutoff, in a fixed order."""
        self.groups = groups
        self.B = resamples
        self.seed = seed

    def run(self, policy_scores, budgets, ks, tie_seed):
        """policy_scores: {policy: [scores per group]}. Returns {policy: {metric: array(B)}} with
        the macro average over groups."""
        rng = np.random.default_rng(self.seed)
        prep = {}
        for name, per_group in policy_scores.items():
            items = []
            for (y, cves), s in zip(self.groups, per_group):
                y = np.asarray(y)
                o = order(s, tie_keys(cves, tie_seed))
                ys = y[o]
                pos_idx_sorted = o[ys == 1]                 # original indices of positives in rank order
                # bin of each negative = number of positives ranked above it
                cum_pos = np.cumsum(ys)
                neg_orig = o[ys == 0]
                neg_bin = cum_pos[ys == 0]
                items.append((pos_idx_sorted, neg_orig, neg_bin))
            prep[name] = items
        sums = {name: {} for name in policy_scores}
        for g, (y, cves) in enumerate(self.groups):
            y = np.asarray(y)
            pos_ids = np.flatnonzero(y == 1)
            neg_ids = np.flatnonzero(y == 0)
            n, P, N = len(y), len(pos_ids), len(neg_ids)
            pos_slot = {i: j for j, i in enumerate(pos_ids)}
            neg_slot = np.empty(n, dtype=np.int64)
            neg_slot[neg_ids] = np.arange(N)
            per_policy = {name: [] for name in policy_scores}
            slots = {name: np.array([pos_slot[i] for i in prep[name][g][0]], dtype=np.int64)
                     for name in policy_scores}
            negmap = {name: neg_slot[prep[name][g][1]] for name in policy_scores}
            for b in range(self.B):
                m_pos = rng.multinomial(P, np.full(P, 1.0 / P))
                w_neg = rng.multinomial(N, np.full(N, 1.0 / N))
                for name in policy_scores:
                    neg_bin = prep[name][g][2]
                    counts = np.bincount(neg_bin, weights=w_neg[negmap[name]], minlength=P + 1)
                    neg_before = np.cumsum(counts)[:P]   # negatives before j-th ranked positive
                    mult = m_pos[slots[name]]
                    rep = np.repeat(np.arange(P), mult)
                    ranks = neg_before[rep] + np.arange(P)
                    per_policy[name].append(metrics_from_ranks(ranks, n, P, budgets, ks))
            for name, lst in per_policy.items():
                for key in lst[0]:
                    arr = np.array([d[key] for d in lst], dtype=float)
                    sums[name][key] = sums[name].get(key, 0) + arr
        G = len(self.groups)
        return {name: {k: v / G for k, v in d.items()} for name, d in sums.items()}


def ci(arr, alpha=0.05):
    return float(np.quantile(arr, alpha / 2)), float(np.quantile(arr, 1 - alpha / 2))


# ------------------------------------------------------- hypothesis tests
def mcnemar_exact(b, c):
    n = b + c
    if n == 0:
        return 1.0
    return min(1.0, 2 * sum(math.comb(n, i) for i in range(min(b, c) + 1)) / 2 ** n)


def holm(pvalues):
    """Holm step-down adjusted p-values (same order as input)."""
    p = np.asarray(pvalues, dtype=float)
    m = len(p)
    idx = np.argsort(p)
    adj = np.empty(m)
    running = 0.0
    for rank, i in enumerate(idx):
        running = max(running, (m - rank) * p[i])
        adj[i] = min(1.0, running)
    return adj


def hits_at_budget(scores, labels, cves, budget, tie_seed):
    """Boolean hit indicator for each positive (in original order of positives)."""
    y = np.asarray(labels)
    o = order(scores, tie_keys(cves, tie_seed))
    k = budget_k(len(y), budget)
    top = np.zeros(len(y), dtype=bool)
    top[o[:k]] = True
    return top[y == 1]


# ------------------------------------------------------- calibration
def _binned(p, y, idx, bins, strategy):
    rows, ece = [], 0.0
    for b in range(bins):
        m = idx == b
        if m.sum() == 0:
            continue
        conf, acc = p[m].mean(), y[m].mean()
        ece += m.sum() / len(p) * abs(conf - acc)
        rows.append({"strategy": strategy, "bin": b, "lo": float(p[m].min()), "hi": float(p[m].max()),
                     "n": int(m.sum()), "positives": int(y[m].sum()), "mean_pred": float(conf), "obs_rate": float(acc)})
    return ece, rows


def calibration(prob, labels, bins=10):
    """ECE with equal-width bins (standard) and with equal-frequency bins (adaptive ECE,
    more informative for rare events), Brier score and the prevalence-only Brier baseline."""
    p = np.clip(np.asarray(prob, dtype=float), 0, 1)
    y = np.asarray(labels, dtype=float)
    edges = np.linspace(0, 1, bins + 1)
    ece_w, rows_w = _binned(p, y, np.clip(np.digitize(p, edges[1:-1]), 0, bins - 1), bins, "equal_width")
    ranks = np.argsort(np.argsort(p, kind="stable"), kind="stable")
    ece_q, rows_q = _binned(p, y, (ranks * bins // len(p)).astype(int), bins, "equal_frequency")
    brier = float(np.mean((p - y) ** 2))
    return ({"ece": float(ece_w), "ece_adaptive": float(ece_q), "brier": brier,
             "brier_baseline": float(np.mean((y.mean() - y) ** 2))}, rows_w + rows_q)


def decision_curve(prob, labels, thresholds):
    p = np.asarray(prob, dtype=float)
    y = np.asarray(labels)
    n = len(y)
    prev = y.mean()
    out = []
    for t in thresholds:
        flag = p >= t
        tp = np.sum(flag & (y == 1))
        fp = np.sum(flag & (y == 0))
        nb = tp / n - fp / n * t / (1 - t)
        out.append({"threshold": t, "net_benefit": nb, "treat_all": prev - (1 - prev) * t / (1 - t),
                    "flagged_frac": flag.mean()})
    return out


def confusion(flag, labels):
    f = np.asarray(flag, dtype=bool)
    y = np.asarray(labels) == 1
    return {"tp": int(np.sum(f & y)), "fp": int(np.sum(f & ~y)), "fn": int(np.sum(~f & y)),
            "tn": int(np.sum(~f & ~y))}
