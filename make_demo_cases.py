"""Builds test material for the 'Test the model' tab from YOUR real held-out data (never seen in training):
  1) outputs/sample_flows.csv  - 3 real held-out flows per class, for the 'Upload a CSV' mode
  2) prints test-flow NUMBERS to type into 'Random test flow' mode (incl. flows the model gets wrong)
  3) prints single-feature what-if changes that flip the model's prediction, for the 'What-if' mode
Usage: python make_demo_cases.py
"""
import json, pickle
import numpy as np, pandas as pd
from config import ART, OUT, SEED, TEST_FRAC
from common import load_meta
from fl.gbdt import bin_data
from predict_utils import representative_values

meta = load_meta(); classes, feats = meta["classes"], meta["features"]
info = json.load(open(ART / "clean_info.json"))
dfm = pd.read_pickle(ART / "clean_meta.pkl")
X = np.load(ART / "clean_X.npy", mmap_mode="r")
te = np.load(ART / "test.npz")
model = pickle.load(open(ART / "global_model.pkl", "rb"))
edges = [np.array(e) for e in meta["edges"]]

# ---- recover WHICH rows of the cleaned data are the held-out test flows (same seeded split as s2_partition.py)
y_all = dfm.y.values.astype(int)
rng = np.random.default_rng(SEED)
mask = np.zeros(len(y_all), bool)
for c in range(len(classes)):
    idx = np.where(y_all == c)[0]; rng.shuffle(idx)
    mask[idx[:max(1, int(round(TEST_FRAC * len(idx))))]] = True
te_idx = np.where(mask)[0]
cols = [info["features"].index(f) for f in feats]
Xraw = np.asarray(X[te_idx])[:, cols]
if not np.array_equal(bin_data(Xraw, edges), te["Xb"]):
    raise SystemExit("Could not match the held-out rows to artifacts/test.npz (was s2_partition.py re-run with other settings?). "
                     "The what-if and random-flow parts still work in the app; this script cannot build a verified CSV.")
print("Held-out rows recovered and verified against artifacts/test.npz.\n")

proba = model.predict_proba(te["Xb"]); pred, conf = proba.argmax(1), proba.max(1)
y = te["y"]

# ---- 1) sample CSV for the upload mode (original-style labels so the app can score them)
ORIG = {"BENIGN": "BENIGN", "DoS": "DoS Hulk", "DDoS": "DDoS", "PortScan": "PortScan", "BruteForce": "FTP-Patator",
        "Botnet": "Bot", "WebAttack": "Web Attack - XSS", "Infiltration": "Infiltration"}
rs = np.random.default_rng(0)
pick = np.concatenate([rs.choice(np.where(y == c)[0], min(3, (y == c).sum()), replace=False) for c in range(len(classes))])
sample = pd.DataFrame(Xraw[pick], columns=feats)
sample.insert(0, "Source IP", dfm.src.values[te_idx][pick])
sample["Label"] = [ORIG[classes[c]] for c in y[pick]]
sample.to_csv(OUT / "sample_flows.csv", index=False)
print(f"1) Wrote outputs/sample_flows.csv ({len(sample)} real held-out flows). What the app should show after you upload it:")
print(pd.DataFrame({"row": range(len(pick)), "test_flow_no": pick, "true": [classes[c] for c in y[pick]],
                    "model_says": [classes[c] for c in pred[pick]], "confidence": conf[pick].round(3)}).to_string(index=False))

# ---- 2) flow numbers for the random-flow mode
print("\n2) 'Random test flow' mode: type these numbers into 'Specific test-flow number':")
for c in range(len(classes)):
    ids = np.where((y == c) & (pred == y))[0][:2]
    print(f"   {classes[c]:12} correct examples -> {list(map(int, ids))}")
wrong = np.where(pred != y)[0]
order = wrong[np.argsort(-conf[wrong])]
rare = [classes.index(c) for c in ("Botnet", "WebAttack", "Infiltration") if c in classes]
show = [i for i in order if y[i] in rare][:3] + [i for i in order if y[i] not in rare][:2]
print("   Confident MISTAKES (good screenshot for the limitations):")
for i in show:
    print(f"     flow {int(i):6}: true={classes[y[i]]:12} model says {classes[pred[i]]:12} confidence {conf[i]:.3f}")

# ---- 3) single-feature what-if flips
def rep_value(f, b):                                 # the value the app shows / accepts for bin b of feature f
    return representative_values([b], [edges[f]])[0]


ok = np.ones(len(y), bool)                           # do the what-if starting values (rounded to 4 decimals) map back to the stored bins?
for f in range(len(feats)):
    vals = np.round([rep_value(f, b) for b in range(len(edges[f]) + 1)], 4)
    ok &= np.searchsorted(edges[f], vals[te["Xb"][:, f]], side="right") == te["Xb"][:, f]
print(f"   (check: the what-if starting values reproduce the stored bins for {100 * ok.mean():.2f}% of the held-out flows)")

print("\n3) 'What-if' mode: open the flow number, change ONE value as shown, and watch the prediction flip:")
done = 0
for cname in ("DDoS", "DoS", "PortScan", "BruteForce"):
    if cname not in classes or done >= 3: continue
    c = classes.index(cname)
    for i in np.where((y == c) & (pred == y) & (conf > 0.95))[0][:300]:
        xb0 = te["Xb"][i]
        rows, tags = [], []
        for f in range(len(feats)):
            for b in range(len(edges[f]) + 1):
                if b != xb0[f]:
                    r = xb0.copy(); r[f] = b; rows.append(r); tags.append((f, b))
        pp = model.predict_proba(np.array(rows)); pr = pp.argmax(1)
        best = {}
        for k, (f, b) in enumerate(tags):
            if pr[k] != pred[i]:
                d = abs(int(b) - int(xb0[f]))
                if f not in best or d < best[f][0]: best[f] = (d, b, pr[k], pp[k].max())
        if best:
            print(f"\n   Flow {int(i)} (true {cname}, model says {cname}, {conf[i]:.3f}). Any ONE of these changes flips it:")
            for f, (d, b, newc, nconf) in sorted(best.items(), key=lambda kv: (kv[1][0], kv[0]))[:3]:
                old = rep_value(f, xb0[f])
                print(f"     set '{feats[f]}' from {old:.4f} to {rep_value(f, b):.4f}  ->  model says {classes[newc]} ({nconf:.3f})")
            done += 1
            break
if done == 0:
    print("   No single-feature flip found on the first flows tried; change 2-3 features of the top-ranked ones instead.")
print("\nTop features by importance:", ", ".join(feats[:6]), "...")
