"""Temporal-split evaluation of prioritisation policies on DT137-PIT-2025-2026.

Protocol (frozen before looking at test):
  * train cutoffs  -> fit learned models
  * validation     -> choose weights, hyper-parameters, operating threshold tau*
  * test           -> evaluate once with everything frozen
"""
import itertools
import json
import math
import os
import time

import numpy as np
import pandas as pd

import metrics_final as M

LOG_FEATURES = {"age_days", "n_refs", "edb_before", "msf_before"}
FIXED_POLICIES = ["CVSS", "EPSS", "CVSSxEPSS", "SH_TIERS"]
TUNED_POLICIES = ["CVSS_EPSS_W", "CVSS_EPSS_EXPL_W"]
LEARNED = ["LR", "GBM"]
PROPOSED = "GBM"
PROPOSED_NAME = "PITRank-GBM"


# ------------------------------------------------------------------ data
def load_panel(path):
    df = pd.read_csv(path, dtype={"cve": str, "cutoff": str, "panel": str, "kev_date": str,
                                  "vendor_products": str, "cvss_version": str},
                     keep_default_na=True)
    for c in ("vendor_products", "kev_date", "cvss_version"):
        df[c] = df[c].fillna("")
    return df


def cohort(df, panel, cutoffs, label="label_90"):
    m = (df["panel"] == panel) & (df["kev_before"] == 0) & df[label].notna() & df["cutoff"].isin(cutoffs)
    out = df.loc[m].copy()
    out["y"] = out[label].astype(int)
    return out


def split_cutoffs(df, cfg):
    cuts = sorted(df.loc[df["panel"] == "pit", "cutoff"].unique())
    out = {}
    for name, (a, b) in ((k, cfg["split"][k]) for k in ("train", "validation", "test")):
        out[name] = [c for c in cuts if a <= c <= b]
    out["all"] = cuts
    return out


def groups_of(d):
    return [g for _, g in d.groupby("cutoff", sort=True)]


def features(d, cols):
    X = d[cols].astype(float).copy()
    if "cvss" in X:
        X["cvss"] = X["cvss"].fillna(0.0)
    for c in cols:
        if c in LOG_FEATURES:
            X[c] = np.log1p(X[c].clip(lower=0))
    return X.fillna(0.0).to_numpy(dtype=np.float64)


def all_features(cfg, drop=()):
    return [f for g, fs in cfg["feature_groups"].items() if g not in drop for f in fs]


# ------------------------------------------------------------ fixed scores
def score_policy(d, name, params, cfg):
    cvss = d["cvss"].fillna(0.0).to_numpy() / 10.0
    epss = d["epss"].to_numpy()
    pct = d["epss_pct"].to_numpy()
    if name == "CVSS":
        return cvss
    if name == "CVSS_SNAPSHOT":          # midterm-style, uses post-cutoff NVD snapshot (leaky reference)
        return d["snap_cvss"].fillna(0.0).to_numpy() / 10.0
    if name == "MIDTERM_70_30_SNAPSHOT":
        return 0.7 * d["snap_cvss"].fillna(0.0).to_numpy() / 10.0 + 0.3 * pct
    if name == "EPSS":
        return epss
    if name == "CVSSxEPSS":
        return cvss * epss
    if name == "SH_TIERS":
        sh = cfg["shimizu_hashimoto"]
        kev = d["kev_before"].to_numpy()
        return np.where(kev == 1, 3, np.where(epss >= sh["epss_threshold"], 2,
                                             np.where(cvss * 10 >= sh["cvss_threshold"], 1, 0))).astype(float)
    if name == "CVSS_EPSS_W":
        w = params["w_cvss"]
        return w * cvss + (1 - w) * pct
    if name == "CVSS_EPSS_EXPL_W":
        expl = ((d["edb_before"] > 0) | (d["msf_before"] > 0) | (d["exploit_ref"] > 0)).astype(float).to_numpy()
        return params["w_cvss"] * cvss + params["w_epss"] * pct + params["w_expl"] * expl
    raise KeyError(name)


def macro(groups, scorer, cfg, tie_seed):
    """Average per-cutoff metrics; scorer(g) -> scores."""
    rows = []
    for g in groups:
        rows.append(M.evaluate_scores(scorer(g), g["y"].to_numpy(), g["cve"].to_numpy(),
                                      cfg["budgets"], cfg["k_values"], tie_seed))
    keys = rows[0].keys()
    return {k: float(np.mean([r[k] for r in rows])) for k in keys}, rows


def objective(m, cfg):
    return (m[f"recall@{cfg['primary_budget']:.0%}"], m["ap"])


def tune_weights(val_groups, cfg, log):
    step = cfg["grid_step"]
    grid = np.round(np.arange(0, 1 + 1e-9, step), 4)
    rec = []
    best2 = None
    for w in grid:
        m, _ = macro(val_groups, lambda g: score_policy(g, "CVSS_EPSS_W", {"w_cvss": w}, cfg), cfg, cfg["tie_break_seed"])
        rec.append({"policy": "CVSS_EPSS_W", "w_cvss": w, "w_epss": 1 - w, "w_expl": 0, **m})
        if best2 is None or objective(m, cfg) > best2[0]:
            best2 = (objective(m, cfg), {"w_cvss": float(w)})
    best3 = None
    for wc in grid:
        for we in grid:
            wx = round(1 - wc - we, 4)
            if wx < -1e-9:
                continue
            p = {"w_cvss": float(wc), "w_epss": float(we), "w_expl": float(max(wx, 0))}
            m, _ = macro(val_groups, lambda g: score_policy(g, "CVSS_EPSS_EXPL_W", p, cfg), cfg, cfg["tie_break_seed"])
            rec.append({"policy": "CVSS_EPSS_EXPL_W", **p, **m})
            if best3 is None or objective(m, cfg) > best3[0]:
                best3 = (objective(m, cfg), p)
    log(f"  tuned CVSS_EPSS_W {best2[1]}  CVSS_EPSS_EXPL_W {best3[1]}")
    return {"CVSS_EPSS_W": best2[1], "CVSS_EPSS_EXPL_W": best3[1]}, rec


# ------------------------------------------------------------ learned models
def make_model(kind, hp, seed):
    from sklearn.ensemble import HistGradientBoostingClassifier
    from sklearn.linear_model import LogisticRegression
    from sklearn.pipeline import make_pipeline
    from sklearn.preprocessing import StandardScaler
    if kind == "LR":
        return make_pipeline(StandardScaler(), LogisticRegression(C=hp["C"], max_iter=5000))
    return HistGradientBoostingClassifier(learning_rate=hp["learning_rate"], max_depth=hp["max_depth"],
                                          max_iter=hp["max_iter"], l2_regularization=1.0,
                                          early_stopping=False, random_state=seed)


def fit(kind, train, feats, hp, seed, rate):
    """Negative down-sampling with the seed (seeds change the training sample), all positives kept."""
    rng = np.random.default_rng(seed)
    y = train["y"].to_numpy()
    keep = (y == 1) | (rng.random(len(y)) < rate)
    X = features(train.loc[keep], feats)
    model = make_model(kind, hp, seed)
    model.fit(X, y[keep])
    return model


def predict(model, d, feats, rate):
    p = model.predict_proba(features(d, feats))[:, 1]
    # prior correction for negative down-sampling: odds * rate
    odds = p / np.clip(1 - p, 1e-12, None) * rate
    return odds / (1 + odds)


def hp_grid(kind, cfg):
    if kind == "LR":
        return [{"C": c} for c in cfg["lr_C_grid"]]
    g = cfg["gbm_grid"]
    return [dict(zip(g, v)) for v in itertools.product(*g.values())]


def tune_learned(kind, train, val_groups, feats, cfg, log, seeds=(0, 1, 2)):
    rate = cfg["negative_sampling_rate"]
    rec, best = [], None
    for hp in hp_grid(kind, cfg):
        ms = []
        for s in seeds:
            model = fit(kind, train, feats, hp, s, rate)
            m, _ = macro(val_groups, lambda g: predict(model, g, feats, rate), cfg, cfg["tie_break_seed"])
            ms.append(m)
        avg = {k: float(np.mean([m[k] for m in ms])) for k in ms[0]}
        rec.append({"policy": kind, **hp, **avg})
        if best is None or objective(avg, cfg) > best[0]:
            best = (objective(avg, cfg), hp)
    log(f"  tuned {kind}: {best[1]}")
    return best[1], rec


def seed_ensemble(kind, train, feats, hp, cfg, seeds):
    rate = cfg["negative_sampling_rate"]
    return [fit(kind, train, feats, hp, s, rate) for s in seeds]


def ens_predict(models, d, feats, cfg):
    rate = cfg["negative_sampling_rate"]
    return np.mean([predict(m, d, feats, rate) for m in models], axis=0)


def tau_star(val_groups, scorer, budget):
    """Operating threshold: mean over validation cutoffs of the score at the budget boundary."""
    taus = []
    for g in val_groups:
        s = np.sort(scorer(g))[::-1]
        taus.append(float(s[M.budget_k(len(s), budget) - 1]))
    return float(np.mean(taus))


# ------------------------------------------------------------------ main
def run(panel_path, cfg, out_dir, log=print, quick=False):
    t_start = time.time()
    res = os.path.join(out_dir, "results")
    os.makedirs(res, exist_ok=True)
    df = load_panel(panel_path)
    sp = split_cutoffs(df, cfg)
    log(f"Splits: { {k: (v[0], v[-1], len(v)) for k, v in sp.items() if v} }")
    tr = cohort(df, "pit", sp["train"])
    va = cohort(df, "pit", sp["validation"])
    te = cohort(df, "pit", sp["test"])
    val_groups, test_groups = groups_of(va), groups_of(te)
    split_rows = []
    for name, d in (("train", tr), ("validation", va), ("test", te)):
        split_rows.append({"split": name, "cutoffs": len(d["cutoff"].unique()), "first": d["cutoff"].min(),
                           "last": d["cutoff"].max(), "rows": len(d), "positives": int(d["y"].sum()),
                           "unique_cves": d["cve"].nunique(), "unique_positive_cves": d.loc[d.y == 1, "cve"].nunique()})
    pd.DataFrame(split_rows).to_csv(os.path.join(res, "split_summary.csv"), index=False)
    seeds = cfg["model_seeds"][:3] if quick else cfg["model_seeds"]
    budget = cfg["primary_budget"]
    tie = cfg["tie_break_seed"]
    feats = all_features(cfg)
    timing = {}

    # 1. tuning on validation only
    t0 = time.time()
    params, grid_rec = tune_weights(val_groups, cfg, log)
    hps = {}
    for kind in LEARNED:
        hps[kind], rec = tune_learned(kind, tr, val_groups, feats, cfg, log)
        grid_rec += rec
    pd.DataFrame(grid_rec).to_csv(os.path.join(res, "tuning_validation.csv"), index=False)
    timing["tuning_s"] = time.time() - t0

    # 2. freeze: learned models (seed ensembles) trained on train only
    t0 = time.time()
    models = {kind: seed_ensemble(kind, tr, feats, hps[kind], cfg, seeds) for kind in LEARNED}
    timing["training_s"] = time.time() - t0

    def scorer_for(name):
        if name in LEARNED:
            return lambda g: ens_predict(models[name], g, feats, cfg)
        return lambda g: score_policy(g, name, params.get(name, {}), cfg)

    policies = FIXED_POLICIES + TUNED_POLICIES + LEARNED
    references = ["CVSS_SNAPSHOT", "MIDTERM_70_30_SNAPSHOT"]
    taus = {p: tau_star(val_groups, scorer_for(p), budget) for p in policies + references}
    frozen = {"weights": params, "hyperparameters": hps, "tau_star_budget": budget, "tau_star": taus,
              "features": feats, "seeds": seeds, "negative_sampling_rate": cfg["negative_sampling_rate"],
              "train_cutoffs": sp["train"], "validation_cutoffs": sp["validation"], "test_cutoffs": sp["test"]}
    with open(os.path.join(res, "frozen_params.json"), "w", encoding="utf-8") as f:
        json.dump(frozen, f, indent=2)
    log("  frozen parameters written; evaluating on test")

    # 3. test: point estimates, per cutoff, tie bounds, tau* operating point
    t0 = time.time()
    test_scores = {p: [scorer_for(p)(g) for g in test_groups] for p in policies + references}
    point_rows, per_cut, tie_rows, op_rows = [], [], [], []
    for p, per_g in test_scores.items():
        ms = []
        for g, s in zip(test_groups, per_g):
            y = g["y"].to_numpy()
            m = M.evaluate_scores(s, y, g["cve"].to_numpy(), cfg["budgets"], cfg["k_values"], tie)
            ms.append(m)
            per_cut.append({"policy": p, "cutoff": g["cutoff"].iloc[0], "n": len(y), "positives": int(y.sum()), **m})
            tb = M.tie_bounds(s, y, cfg["budgets"], cfg["k_values"])
            tie_rows.append({"policy": p, "cutoff": g["cutoff"].iloc[0], **tb})
        point_rows.append({"policy": p, **{k: float(np.mean([m[k] for m in ms])) for k in ms[0]}})
        s_all = np.concatenate(per_g)
        y_all = np.concatenate([g["y"].to_numpy() for g in test_groups])
        flag = s_all >= taus[p]
        cm = M.confusion(flag, y_all)
        op_rows.append({"policy": p, "tau_star": taus[p], "flagged": int(flag.sum()), "flagged_frac": float(flag.mean()),
                        **cm, "recall": cm["tp"] / max(cm["tp"] + cm["fn"], 1),
                        "precision": cm["tp"] / max(cm["tp"] + cm["fp"], 1)})
    pd.DataFrame(per_cut).to_csv(os.path.join(res, "test_metrics_per_cutoff.csv"), index=False)
    tops = []
    for g, s in zip(test_groups, test_scores[PROPOSED]):
        o = M.order(s, M.tie_keys(g["cve"].to_numpy(), tie))[:100]
        top = g.iloc[o].assign(rank=np.arange(1, len(o) + 1), p_kev_90d=s[o])
        tops.append(top[["cutoff", "rank", "cve", "p_kev_90d", "cvss", "epss", "epss_pct", "edb_before", "msf_before",
                         "exploit_ref", "ssvc_exploitation", "age_days", "label_90", "kev_date", "vendor_products"]])
    pd.concat(tops).to_csv(os.path.join(res, "test_rankings_top.csv"), index=False)
    pd.DataFrame(tie_rows).to_csv(os.path.join(res, "tie_bounds.csv"), index=False)
    pd.DataFrame(op_rows).to_csv(os.path.join(res, "operating_point_tau.csv"), index=False)

    # 4. paired stratified bootstrap CIs (+ differences vs proposed)
    B = 200 if quick else cfg["bootstrap"]["resamples"]
    bs = M.PairedBootstrap([(g["y"].to_numpy(), g["cve"].to_numpy()) for g in test_groups], B, cfg["bootstrap"]["seed"])
    boot = bs.run(test_scores, cfg["budgets"], cfg["k_values"], tie)
    key_metrics = [f"recall@{b:.0%}" for b in cfg["budgets"]] + [f"precision@{budget:.0%}", "ap", "ndcg@100",
                                                                 "recall@100", "workload50_frac"]
    table = []
    for row in point_rows:
        p = row["policy"]
        out = {"policy": p, "kind": "reference_leaky" if p in references else ("learned" if p in LEARNED else "rule")}
        for k in row:
            if k == "policy":
                continue
            out[k] = row[k]
            if k in boot[p]:
                lo, hi = M.ci(boot[p][k])
                out[k + "_lo"], out[k + "_hi"] = lo, hi
        table.append(out)
    pd.DataFrame(table).to_csv(os.path.join(res, "test_metrics.csv"), index=False)
    diff_rows = []
    for p in test_scores:
        if p == PROPOSED:
            continue
        for k in key_metrics:
            d = boot[PROPOSED][k] - boot[p][k]
            lo, hi = M.ci(d)
            diff_rows.append({"comparison": f"{PROPOSED} - {p}", "metric": k, "mean_diff": float(d.mean()),
                              "ci_lo": lo, "ci_hi": hi, "p_boot_two_sided": float(min(1, 2 * min((d <= 0).mean(), (d >= 0).mean())))})
    pd.DataFrame(diff_rows).to_csv(os.path.join(res, "bootstrap_differences.csv"), index=False)
    timing["test_eval_bootstrap_s"] = time.time() - t0

    # 5. McNemar exact on hit/miss of every (cutoff, positive) at the primary budget, Holm-adjusted
    hits = {p: np.concatenate([M.hits_at_budget(s, g["y"].to_numpy(), g["cve"].to_numpy(), budget, tie)
                               for g, s in zip(test_groups, test_scores[p])]) for p in test_scores}
    mc = []
    for p in test_scores:
        if p == PROPOSED:
            continue
        b = int(np.sum(hits[PROPOSED] & ~hits[p]))
        c = int(np.sum(~hits[PROPOSED] & hits[p]))
        mc.append({"comparison": f"{PROPOSED} vs {p}", "budget": budget, "positives": len(hits[p]),
                   "hits_proposed": int(hits[PROPOSED].sum()), "hits_other": int(hits[p].sum()),
                   "only_proposed": b, "only_other": c, "p_exact": M.mcnemar_exact(b, c)})
    adj = M.holm([r["p_exact"] for r in mc])
    for r, a in zip(mc, adj):
        r["p_holm"] = float(a)
    pd.DataFrame(mc).to_csv(os.path.join(res, "mcnemar_holm.csv"), index=False)

    # 6. stability across all cutoffs (rules; learned only where not trained on)
    stab = []
    for cut in sp["all"]:
        g = cohort(df, "pit", [cut])
        if g.empty or g["y"].sum() == 0:
            stab.append({"cutoff": cut, "positives": int(g["y"].sum()) if not g.empty else 0})
            continue
        split = next((k for k in ("train", "validation", "test") if cut in sp[k]), "embargo")
        for p in FIXED_POLICIES + TUNED_POLICIES + LEARNED:
            m = M.evaluate_scores(scorer_for(p)(g), g["y"].to_numpy(), g["cve"].to_numpy(), cfg["budgets"], cfg["k_values"], tie)
            stab.append({"cutoff": cut, "split": split, "policy": p, "n": len(g), "positives": int(g["y"].sum()),
                         "in_sample": int(p in LEARNED and split == "train"), **m})
    pd.DataFrame(stab).to_csv(os.path.join(res, "stability_cutoffs.csv"), index=False)

    # 7. seed stability (each seed a separate model)
    seed_rows = []
    for kind in LEARNED:
        for s, model in zip(seeds, models[kind]):
            m, _ = macro(test_groups, lambda g: predict(model, g, feats, cfg["negative_sampling_rate"]), cfg, tie)
            seed_rows.append({"model": kind, "seed": s, **m})
    pd.DataFrame(seed_rows).to_csv(os.path.join(res, "seed_stability.csv"), index=False)

    # 8. ablation: drop each feature group from the proposed model (same frozen hyper-parameters)
    t0 = time.time()
    abl = []
    abl_seeds = seeds[:3]
    for drop in [None] + list(cfg["feature_groups"]):
        fs = all_features(cfg, drop=(drop,) if drop else ())
        for kind in LEARNED:
            ms = seed_ensemble(kind, tr, fs, hps[kind], cfg, abl_seeds)
            m, _ = macro(test_groups, lambda g: ens_predict(ms, g, fs, cfg), cfg, tie)
            abl.append({"model": kind, "removed_group": drop or "(none)", "n_features": len(fs), **m})
    pd.DataFrame(abl).to_csv(os.path.join(res, "ablation.csv"), index=False)
    timing["ablation_s"] = time.time() - t0

    # 9. calibration + decision curve (pooled test)
    y_all = np.concatenate([g["y"].to_numpy() for g in test_groups])
    cal_rows, rel_rows, dca_rows = [], [], []
    probs = {"LR": np.concatenate(test_scores["LR"]), "GBM": np.concatenate(test_scores["GBM"]),
             "EPSS (raw probability)": np.concatenate(test_scores["EPSS"])}
    for name, p in probs.items():
        summ, bins = M.calibration(p, y_all, cfg["calibration_bins"])
        cal_rows.append({"model": name, **summ, "mean_pred": float(p.mean()), "prevalence": float(y_all.mean())})
        rel_rows += [{"model": name, **b} for b in bins]
        dca_rows += [{"model": name, **r} for r in M.decision_curve(p, y_all, np.round(np.arange(0.002, 0.2, 0.002), 4))]
    pd.DataFrame(cal_rows).to_csv(os.path.join(res, "calibration.csv"), index=False)
    pd.DataFrame(rel_rows).to_csv(os.path.join(res, "reliability_bins.csv"), index=False)
    pd.DataFrame(dca_rows).to_csv(os.path.join(res, "decision_curve.csv"), index=False)

    # 10. error analysis: positives missed by the proposed model at the primary budget
    err = []
    for g, s in zip(test_groups, test_scores[PROPOSED]):
        o = M.order(s, M.tie_keys(g["cve"].to_numpy(), tie))
        rank = np.empty(len(o), dtype=int)
        rank[o] = np.arange(1, len(o) + 1)
        k = M.budget_k(len(g), budget)
        gg = g.assign(score=s, rank=rank, budget_k=k)
        err.append(gg.loc[gg.y == 1])
    err = pd.concat(err)
    err["missed"] = (err["rank"] > err["budget_k"]).astype(int)

    def reason(r):
        if r["missed"] == 0:
            return "caught"
        if r["has_cvss"] == 0:
            return "no CVSS at cutoff"
        if r["epss"] < 0.01 and r["edb_before"] == 0 and r["msf_before"] == 0 and r["exploit_ref"] == 0:
            return "low EPSS and no exploit evidence"
        if r["epss"] < 0.01:
            return "low EPSS (exploit evidence present)"
        return "other (moderate signals)"
    err["reason"] = err.apply(reason, axis=1)
    cols = ["cutoff", "cve", "rank", "budget_k", "missed", "reason", "score", "cvss", "has_cvss", "cvss_version",
            "epss", "epss_pct", "edb_before", "msf_before", "exploit_ref", "ssvc_exploitation", "age_days",
            "nvd_analyzed", "kev_date", "vendor_products"]
    err[cols].sort_values(["missed", "cutoff", "rank"], ascending=[False, True, True]).to_csv(
        os.path.join(res, "error_analysis.csv"), index=False)

    # 11. other datasets (benchmark): 180-day labels, midterm cohort, legacy CVEs
    bench = []
    bench_policies = FIXED_POLICIES + TUNED_POLICIES + LEARNED

    def bench_eval(name, groups, policy_list, scorers):
        for p in policy_list:
            m, _ = macro(groups, scorers[p], cfg, tie)
            bench.append({"dataset": name, "policy": p, "cutoffs": len(groups),
                          "rows": int(sum(len(g) for g in groups)), "positives": int(sum(g["y"].sum() for g in groups)), **m})
    scorers = {p: scorer_for(p) for p in bench_policies + references}
    bench_eval("D1 PIT test, label 90d", test_groups, bench_policies + references, scorers)
    c180 = [c for c in sp["all"] if c in cfg["sensitivity_180_cutoffs"] or
            cfg["sensitivity_180_cutoffs"][0] <= c <= cfg["sensitivity_180_cutoffs"][-1]]
    d180 = cohort(df, "pit", c180, label="label_180")
    if not d180.empty and d180["y"].sum():
        bench_eval("D2 PIT 2026-04..06, label 180d", groups_of(d180), bench_policies + references, scorers)
    mid_cfg = cfg.get("midterm_cutoff")
    mid = df.loc[(df["panel"] == "midterm") & (df["kev_before"] == 0)].copy()
    if mid_cfg and not mid.empty:
        cand_path = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
                                 mid_cfg["candidates"])
        cand = pd.read_csv(cand_path, encoding="utf-8-sig", usecols=["cve", "future_kev", "kev_before_cutoff"])
        cand = cand.loc[cand["kev_before_cutoff"] == 0]
        mid = mid.merge(cand[["cve", "future_kev"]], on="cve", how="inner")
        mid["y"] = mid["future_kev"].astype(int)
        mid_summary = {"midterm_candidates_not_kev": int(len(cand)), "matched_in_pit": int(len(mid)),
                       "positives_matched": int(mid["y"].sum()), "positives_midterm": int(cand["future_kev"].sum())}
        with open(os.path.join(res, "midterm_benchmark_match.json"), "w", encoding="utf-8") as f:
            json.dump(mid_summary, f, indent=2)
        bench_eval("D3 midterm cohort 2026-06-17 (PIT features)", [mid], bench_policies + references, scorers)
    leg = cohort(df, "legacy", sp["test"])
    if not leg.empty and leg["y"].sum():
        port = ["cvss", "has_cvss", "cvss_v4", "av_network", "ac_low", "pr_none", "ui_none",
                "epss", "epss_pct", "epss_delta", "edb_before", "msf_before"]
        port_models = {k: seed_ensemble(k, tr, port, hps[k], cfg, abl_seeds) for k in LEARNED}
        leg_scorers = {p: scorer_for(p) for p in FIXED_POLICIES + TUNED_POLICIES}
        for k in LEARNED:
            leg_scorers[k] = (lambda ms: (lambda g: ens_predict(ms, g, port, cfg)))(port_models[k])
        lg = groups_of(leg)
        bench_eval("D4 legacy CVEs (published 2023-2024), test cutoffs; snapshot CVSS", lg,
                   FIXED_POLICIES + TUNED_POLICIES + LEARNED, leg_scorers)
        # same portable models on D1 for a like-for-like comparison
        for k in LEARNED:
            m, _ = macro(test_groups, leg_scorers[k], cfg, tie)
            bench.append({"dataset": "D1 PIT test, label 90d (portable feature subset)", "policy": k + "_portable",
                          "cutoffs": len(test_groups), "rows": len(te), "positives": int(te["y"].sum()), **m})
    pd.DataFrame(bench).to_csv(os.path.join(res, "benchmark_datasets.csv"), index=False)

    # 12b. CVSS provenance sensitivity (outside the Holm family): NVD-scored vector only vs any source
    prov = []
    for name, fn in (("CVSS any source (main)", lambda g: g["cvss"].fillna(0.0).to_numpy()),
                     ("CVSS only if selected vector scored by NVD", lambda g: np.where(g["cvss_nvd_source"] == 1, g["cvss"].fillna(0.0), 0.0)),
                     ("CVSS v3.x only (drop v4.0)", lambda g: np.where(g["cvss_v4"] == 1, 0.0, g["cvss"].fillna(0.0)))):
        ms, tbs = [], []
        for g in test_groups:
            sc, y = fn(g), g["y"].to_numpy()
            ms.append(M.evaluate_scores(sc, y, g["cve"].to_numpy(), cfg["budgets"], cfg["k_values"], tie))
            tbs.append(M.tie_bounds(sc, y, cfg["budgets"], cfg["k_values"]))
        prov.append({"variant": name, **{k: float(np.mean([m[k] for m in ms])) for k in ("recall@5%", "recall@10%", "ap")},
                     "recall@5%_min": float(np.mean([t["recall@5%_min"] for t in tbs])),
                     "recall@5%_max": float(np.mean([t["recall@5%_max"] for t in tbs])),
                     "share_rows_nvd_scored": float(te["cvss_nvd_source"].mean())})
    pd.DataFrame(prov).to_csv(os.path.join(res, "cvss_source_sensitivity.csv"), index=False)

    # 12. SHAP for the proposed model (first seed) on all test positives + a negative sample
    shap_info = {}
    try:
        import shap
        rng = np.random.default_rng(0)
        pos = te.loc[te.y == 1]
        neg = te.loc[te.y == 0].sample(n=min(3000, int((te.y == 0).sum())), random_state=0)
        sample = pd.concat([pos, neg])
        X = features(sample, feats)
        explainer = shap.TreeExplainer(models[PROPOSED][0])
        sv = explainer.shap_values(X)
        sv = sv[1] if isinstance(sv, list) else sv
        imp = pd.DataFrame({"feature": feats, "mean_abs_shap": np.abs(sv).mean(axis=0),
                            "mean_shap_positives": sv[: len(pos)].mean(axis=0)}).sort_values("mean_abs_shap", ascending=False)
        imp.to_csv(os.path.join(res, "shap_importance.csv"), index=False)
        np.save(os.path.join(res, "shap_values.npy"), sv)
        sample[["cutoff", "cve", "y"]].to_csv(os.path.join(res, "shap_sample.csv"), index=False)
        np.save(os.path.join(res, "shap_X.npy"), X)
        shap_info = {"library": "shap " + shap.__version__, "explained_rows": int(len(sample)), "model_seed": seeds[0]}
        del rng
    except Exception as e:  # pragma: no cover - optional dependency
        shap_info = {"error": repr(e)}
    timing["total_eval_s"] = time.time() - t_start
    summary = {"splits": split_rows, "frozen": frozen, "timing": timing, "shap": shap_info,
               "bootstrap_resamples": B, "proposed": PROPOSED_NAME}
    with open(os.path.join(res, "evaluation_summary.json"), "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2, default=str)
    return summary
