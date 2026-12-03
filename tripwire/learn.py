"""Learned risk scores and cut-offs, in place of hand-set weights and thresholds.

- scikit-learn fits the login risk model on earlier data only (Feb–Apr 2020; May–Jun for choosing it).
- Optuna chooses the model's settings on that validation slice, then the step-up and block cut-offs
  against a stated cost: a missed takeover costs 100, a real customer stepped up costs 1, a real
  customer blocked costs 25. The cost is a parameter, not a hidden judgement.
- The fitted model is frozen and saved with a hash; the test period (Jul 2020 onwards) is scored once.
- SHAP gives every decision its feature contributions, so "why" comes from the model itself.

Both arms (login agent alone, and with Meko patterns) get exactly the same treatment.
"""
from __future__ import annotations

import hashlib
import json
import pickle
from datetime import datetime
from pathlib import Path

import numpy as np

from .rba import HISTORY_FEATURES, MEMORY_FEATURES, TRAIN_END, at_equal_friction

VAL_START = datetime(2020, 5, 1)
COST = {"missed_takeover": 100.0, "legit_step_up": 1.0, "legit_block": 25.0}


def _xy(rows, feats):
    X = np.array([[r[k] for k in feats] for r in rows], dtype=float)
    y = np.array([int(r["ato"]) for r in rows])
    return X, y


def _model(params: dict):
    from sklearn.ensemble import HistGradientBoostingClassifier
    from sklearn.linear_model import LogisticRegression
    if params["kind"] == "logistic":
        return LogisticRegression(C=params["C"], class_weight="balanced", max_iter=2000)
    return HistGradientBoostingClassifier(max_depth=params["depth"], learning_rate=params["lr"],
                                         min_samples_leaf=params["leaf"], l2_regularization=params["l2"],
                                         class_weight="balanced", random_state=0)


def _ap(y, s) -> float:
    from sklearn.metrics import average_precision_score
    return float(average_precision_score(y, s)) if y.sum() else 0.0


def fit_arm(rows: list[dict], feats: list[str], trials: int = 40, seed: int = 0) -> dict:
    import optuna
    optuna.logging.set_verbosity(optuna.logging.WARNING)
    fit = [r for r in rows if r["ts"] < VAL_START]
    val = [r for r in rows if VAL_START <= r["ts"] < TRAIN_END]
    Xf, yf = _xy(fit, feats)
    Xv, yv = _xy(val, feats)

    def objective(t):
        kind = t.suggest_categorical("kind", ["logistic", "boosting"])
        p = {"kind": kind}
        if kind == "logistic":
            p["C"] = t.suggest_float("C", 1e-3, 10, log=True)
        else:
            p.update(depth=t.suggest_int("depth", 2, 4), lr=t.suggest_float("lr", 0.02, 0.3, log=True),
                     leaf=t.suggest_int("leaf", 20, 400, log=True), l2=t.suggest_float("l2", 1e-3, 10, log=True))
        return _ap(yv, _model(p).fit(Xf, yf).predict_proba(Xv)[:, 1])

    study = optuna.create_study(direction="maximize", sampler=optuna.samplers.TPESampler(seed=seed))
    study.optimize(objective, n_trials=trials)
    params = {"kind": study.best_params["kind"], **{k: v for k, v in study.best_params.items() if k != "kind"}}
    # refit on all training data (Feb–Jun), then freeze
    train = [r for r in rows if r["ts"] < TRAIN_END]
    X, y = _xy(train, feats)
    model = _model(params).fit(X, y)
    cut = choose_cutoffs(model.predict_proba(X)[:, 1], y, seed)
    blob = pickle.dumps(model)
    return {"model": model, "features": feats, "params": params, "val_average_precision": round(study.best_value, 3),
            "cutoffs": cut, "sha256": hashlib.sha256(blob).hexdigest()[:16], "trained_on": "2020-02-03 to 2020-06-30"}


def choose_cutoffs(scores, y, seed: int = 0, trials: int = 200) -> dict:
    """Step-up and block cut-offs that minimise the stated cost on the training period."""
    import optuna
    qs = np.unique(np.quantile(scores, np.linspace(0.5, 0.99999, 400)))

    def cost(su, bl):
        legit, ato = y == 0, y == 1
        return (COST["missed_takeover"] * np.sum(ato & (scores < su)) + COST["legit_step_up"] * np.sum(legit & (scores >= su) & (scores < bl))
                + COST["legit_block"] * np.sum(legit & (scores >= bl)))

    def objective(t):
        i = t.suggest_int("su", 0, len(qs) - 1)
        j = t.suggest_int("bl", i, len(qs) - 1)
        return cost(qs[i], qs[j])

    st = optuna.create_study(direction="minimize", sampler=optuna.samplers.TPESampler(seed=seed))
    st.optimize(objective, n_trials=trials)
    return {"step_up": float(qs[st.best_params["su"]]), "block": float(qs[st.best_params["bl"]]), "train_cost": float(st.best_value)}


def outcomes(scores, y, cut) -> dict:
    legit, ato = y == 0, y == 1
    stopped = ato & (scores >= cut["step_up"])
    return {"takeovers_stopped": f"{int(stopped.sum())}/{int(ato.sum())}",
            "takeovers_blocked_outright": int((ato & (scores >= cut["block"])).sum()),
            "legit_step_up_rate": round(float((legit & (scores >= cut["step_up"])).sum() / legit.sum()), 4),
            "legit_blocks": int((legit & (scores >= cut["block"])).sum()),
            "cost": float(COST["missed_takeover"] * (ato & ~stopped).sum() + COST["legit_step_up"] * (legit & (scores >= cut["step_up"]) & (scores < cut["block"])).sum()
                          + COST["legit_block"] * (legit & (scores >= cut["block"])).sum())}


def explain(arm: dict, rows: list[dict], top: int = 4) -> list[list[tuple[str, float]]]:
    """SHAP contributions per decision (log-odds), largest first."""
    import shap
    X, _ = _xy(rows, arm["features"])
    m = arm["model"]
    bg = X[np.random.default_rng(0).choice(len(X), size=min(200, len(X)), replace=False)]
    ex = shap.Explainer(m.predict_proba if arm["params"]["kind"] == "boosting" else m, bg)
    sv = ex(X)
    vals = sv.values[..., 1] if sv.values.ndim == 3 else sv.values
    out = []
    for row in vals:
        pairs = sorted(zip(arm["features"], row), key=lambda p: -abs(p[1]))[:top]
        out.append([(k, round(float(v), 3)) for k, v in pairs if abs(v) > 1e-4])
    return out


def run(rows: list[dict], out_dir: Path) -> dict:
    test = [r for r in rows if r["ts"] >= TRAIN_END]
    res, arms = {}, {}
    for name, feats in (("alone", HISTORY_FEATURES), ("with_meko", HISTORY_FEATURES + MEMORY_FEATURES)):
        arm = fit_arm(rows, feats)
        Xt, yt = _xy(test, feats)
        s = arm["model"].predict_proba(Xt)[:, 1]
        arms[name] = arm
        res[name] = {"model": arm["params"], "sha256": arm["sha256"], "val_average_precision": arm["val_average_precision"],
                     "test_average_precision": round(_ap(yt, s), 3),
                     "caught_at_equal_friction": at_equal_friction(test, list(s)),
                     "with_learned_cutoffs": outcomes(s, yt, arm["cutoffs"]), "cutoffs": arm["cutoffs"]}
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / f"rba_{name}.pkl").write_bytes(pickle.dumps(arm["model"]))
    # how sure: resample the test takeovers (and legit logins) 1,000 times; 95% interval of the gain
    import random
    rng = random.Random(0)
    Xa, y = _xy(test, arms["alone"]["features"]); Xm, _ = _xy(test, arms["with_meko"]["features"])
    sa, sm = arms["alone"]["model"].predict_proba(Xa)[:, 1], arms["with_meko"]["model"].predict_proba(Xm)[:, 1]
    ai, li = [i for i in range(len(test)) if y[i]], [i for i in range(len(test)) if not y[i]]
    gains = {"1%": [], "5%": []}
    for _ in range(1000):
        idx = [rng.choice(ai) for _ in ai] + [rng.choice(li) for _ in range(20000)]
        sub = [test[i] for i in idx]
        ga, gm = at_equal_friction(sub, [sa[i] for i in idx], (0.01, 0.05)), at_equal_friction(sub, [sm[i] for i in idx], (0.01, 0.05))
        for k in gains:
            gains[k].append(gm[k] - ga[k])
    res["gain_95ci"] = {k: [round(float(np.percentile(v, 2.5)), 3), round(float(np.percentile(v, 97.5)), 3)] for k, v in gains.items()}
    # SHAP for the takeovers in the test period, with Meko
    atos = [r for r in test if r["ato"]]
    expl = explain(arms["with_meko"], atos)
    res["example_explanations"] = [{"ts": str(r["ts"]), "contributions": e} for r, e in list(zip(atos, expl))[:5]]
    res["cost"] = COST
    (out_dir / "rba_models.json").write_text(json.dumps({k: {kk: vv for kk, vv in v.items() if kk != "model"} for k, v in arms.items()}, indent=1, default=str))
    return res
