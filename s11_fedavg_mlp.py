"""STEP 11 (optional) - neural head-to-head: FedAvg with a small MLP in YOUR setup (same data, same 5 institutions,
same test set, same metrics), optionally with the same Secure Aggregation. Pure NumPy, runs on CPU in a few minutes.

Usage:  python s11_fedavg_mlp.py                    # FedAvg MLP + Secure Aggregation
        python s11_fedavg_mlp.py --balanced         # also weight the loss for rare classes (reported as an extra row)
        python s11_fedavg_mlp.py --central          # also train the same MLP on pooled data (reference)
        python s11_fedavg_mlp.py --no-secagg --rounds 20 --epochs 2 --lr 0.001 --hidden 128 64

Input to the MLP = the SAME binned features the trees use, scaled to [0, 1] (bin index / (n_bins - 1)), i.e. a shared
quantile transform fitted on the public sample. The institutions' files only store binned data, so this is the fair choice.
"""
import argparse, json, time
import numpy as np
from config import ART, OUT, N_CLIENTS, INSTITUTIONS, SECAGG_SCALE, SEED
from common import metrics, save_json, load_meta
from fl.secagg import SecureAggregator, PlainAggregator


def softmax(z):
    z = z - z.max(1, keepdims=True)
    e = np.exp(z)
    return e / e.sum(1, keepdims=True)


class MLP:
    def __init__(self, sizes, rng):
        self.sizes = sizes
        self.W = [(rng.normal(0, np.sqrt(2.0 / a), (a, b))).astype(np.float32) for a, b in zip(sizes[:-1], sizes[1:])]
        self.b = [np.zeros(b, np.float32) for b in sizes[1:]]

    def copy(self):
        m = MLP.__new__(MLP)
        m.sizes, m.W, m.b = self.sizes, [w.copy() for w in self.W], [b.copy() for b in self.b]
        return m

    def get(self):                                   # all parameters as one flat float64 vector
        return np.concatenate([p.ravel() for p in self.W + self.b]).astype(np.float64)

    def set(self, flat):
        i = 0
        for p in self.W + self.b:
            p[...] = flat[i:i + p.size].reshape(p.shape).astype(np.float32)
            i += p.size

    def forward(self, X):
        h, acts, zs = X, [X], []
        for i, (W, b) in enumerate(zip(self.W, self.b)):
            z = h @ W + b
            zs.append(z)
            h = np.maximum(z, 0) if i < len(self.W) - 1 else z
            acts.append(h)
        return acts, zs

    def predict_proba(self, X):
        return softmax(self.forward(X)[1][-1])


def local_train(model, X, y, epochs, batch, lr, rng, cw=None):
    """Mini-batch Adam on cross-entropy (optionally class-weighted). Adam state restarts every round (standard in FedAvg)."""
    params = model.W + model.b
    m = [np.zeros_like(p) for p in params]
    v = [np.zeros_like(p) for p in params]
    L, t, n = len(model.W), 0, len(y)
    for _ in range(epochs):
        perm = rng.permutation(n)
        for s in range(0, n, batch):
            idx = perm[s:s + batch]
            acts, zs = model.forward(X[idx])
            g = softmax(zs[-1])
            g[np.arange(len(idx)), y[idx]] -= 1.0
            if cw is not None:
                g *= cw[y[idx]][:, None]
            g /= len(idx)
            gW, gb = [None] * L, [None] * L
            for i in reversed(range(L)):
                gW[i], gb[i] = acts[i].T @ g, g.sum(0)
                if i > 0:
                    g = (g @ model.W[i].T) * (zs[i - 1] > 0)
            t += 1
            for k, (p, gr) in enumerate(zip(params, gW + gb)):
                m[k] = 0.9 * m[k] + 0.1 * gr
                v[k] = 0.999 * v[k] + 0.001 * gr * gr
                p -= lr * (m[k] / (1 - 0.9 ** t)) / (np.sqrt(v[k] / (1 - 0.999 ** t)) + 1e-8)


def class_weights(y, K):
    c = np.bincount(y, minlength=K).astype(float)
    w = np.where(c > 0, (c.sum() / (K * np.maximum(c, 1))) ** 0.5, 0.0)     # sqrt inverse frequency, computed locally
    return np.clip(w / w[c > 0].min(), 1.0, 10.0).astype(np.float32)


def evaluate(model, Xte, yte, classes):
    return metrics(yte, model.predict_proba(Xte).argmax(1), classes)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rounds", type=int, default=30)
    ap.add_argument("--epochs", type=int, default=1, help="local epochs per round")
    ap.add_argument("--batch", type=int, default=512)
    ap.add_argument("--lr", type=float, default=1e-3)
    ap.add_argument("--hidden", type=int, nargs="+", default=[128, 64])
    ap.add_argument("--no-secagg", action="store_true")
    ap.add_argument("--balanced", action="store_true")
    ap.add_argument("--central", action="store_true")
    ap.add_argument("--seed", type=int, default=SEED, help="initialisation / shuffling seed (use 3 different seeds for mean +- std)")
    a = ap.parse_args()

    meta = load_meta(); classes, K, B = meta["classes"], len(meta["classes"]), meta["n_bins"]
    scale = float(B - 1)
    te = np.load(ART / "test.npz"); Xte, yte = te["Xb"].astype(np.float32) / scale, te["y"]
    data = [np.load(ART / f"client_{i}.npz") for i in range(N_CLIENTS)]
    X = [d["Xb"].astype(np.float32) / scale for d in data]
    y = [d["y"].astype(np.int64) for d in data]
    n = [len(v) for v in y]
    cw = [class_weights(v, K) if a.balanced else None for v in y]
    sizes = [X[0].shape[1]] + a.hidden + [K]
    rng = np.random.default_rng(a.seed)
    glob = MLP(sizes, rng)
    n_params = glob.get().size
    agg = PlainAggregator() if a.no_secagg else SecureAggregator(N_CLIENTS, SECAGG_SCALE, master_secret=a.seed)
    tag_name = "fedavg_mlp" + ("_balanced" if a.balanced else "") + ("" if a.seed == SEED else f"_seed{a.seed}")
    print(f"MLP {sizes} = {n_params} parameters | {N_CLIENTS} institutions | {'Secure Aggregation' if agg.secure else 'plain aggregation'}")

    log, t0 = [], time.time()
    for r in range(a.rounds):
        payloads = []
        for i in range(N_CLIENTS):
            local = glob.copy()
            local_train(local, X[i], y[i], a.epochs, a.batch, a.lr, rng, cw[i])
            payloads.append(np.concatenate([n[i] * local.get(), [float(n[i])]]))      # sample-weighted FedAvg
        total = agg(payloads, r)
        glob.set(total[:-1] / total[-1])
        m = evaluate(glob, Xte, yte, classes)
        log.append({"round": r + 1, "seconds": round(time.time() - t0, 1), "accuracy": m["accuracy"], "macro_f1": m["macro_f1"],
                    "far": m["far"], "amr": m["amr"], "bytes_up": int(agg.bytes_up)})
        print(f"[{tag_name}] round {r + 1}/{a.rounds}  {log[-1]['seconds']}s  acc={m['accuracy']:.4f} macroF1={m['macro_f1']:.4f}", flush=True)
    res = {"metrics": m, "log": log, "secure": agg.secure, "comm_MB_uploaded": agg.bytes_up / 1e6, "n_params": int(n_params),
           "hyper": {"hidden": a.hidden, "rounds": a.rounds, "local_epochs": a.epochs, "batch": a.batch, "lr": a.lr, "balanced": a.balanced}}
    if agg.secure:
        res["secagg_verified_aggregations"] = agg.verified_ok
        print(f"SecAgg: {agg.verified_ok}/{agg.calls} aggregates equal the plain sum exactly")
    rows = {"Federated trees + SecAgg (ours)": None, "FedAvg MLP" + (" (balanced loss)" if a.balanced else "") + (" + SecAgg" if agg.secure else ""): m}

    if a.central:                                           # same MLP, pooled data, same total number of epochs
        Xp, yp = np.vstack(X), np.concatenate(y)
        cm = MLP(sizes, np.random.default_rng(a.seed))
        local_train(cm, Xp, yp, a.rounds * a.epochs, a.batch, a.lr, np.random.default_rng(a.seed), class_weights(yp, K) if a.balanced else None)
        res["central_mlp_metrics"] = evaluate(cm, Xte, yte, classes)
        rows["Centralised MLP (pooled data)"] = res["central_mlp_metrics"]
    save_json(res, OUT / f"results_{tag_name}.json")

    # ---- comparison table against the tree models
    try: rows["Federated trees + SecAgg (ours)"] = json.load(open(OUT / "results_federated.json"))["metrics"]
    except FileNotFoundError: rows.pop("Federated trees + SecAgg (ours)")
    try: rows["Centralised trees"] = json.load(open(OUT / "results_baselines.json"))["centralised"]
    except (FileNotFoundError, KeyError): pass
    import pandas as pd
    tab = pd.DataFrame({k: {"Accuracy": v["accuracy"], "Macro-F1": v["macro_f1"], "FAR": v["far"], "AMR": v["amr"]} for k, v in rows.items()}).T
    rare = [c for c in classes if c != "BENIGN"]
    rec = pd.DataFrame({k: {c: v["per_class"][c]["recall"] for c in rare} for k, v in rows.items()}).T
    out = pd.concat([tab, rec.add_prefix("recall ")], axis=1).round(4)
    out.to_csv(OUT / "table_neural_vs_trees.csv")
    print("\n" + out.T.to_string())


if __name__ == "__main__":
    main()
