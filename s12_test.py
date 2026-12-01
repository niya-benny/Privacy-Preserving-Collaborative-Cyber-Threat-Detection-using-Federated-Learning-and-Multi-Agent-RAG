# import numpy as np
# import pandas as pd
# import joblib

# te = np.load("artifacts/test.npz")
# model = joblib.load("artifacts/global_model.pkl")

# df = pd.DataFrame(te["Xb"], columns=model.features)
# df["Label"] = [model.classes[int(i)] for i in te["y"]]

# samples = []

# for cls in model.classes:
#     rows = df[df["Label"] == cls]

#     n = min(2, len(rows))

#     samples.append(
#         rows.sample(n=n, random_state=42)
#     )

# demo = pd.concat(samples).reset_index(drop=True)

# demo.to_csv("demo_attack_flows.csv", index=False)

# print(demo["Label"].value_counts())
# print("\nSaved demo_attack_flows.csv")
# import numpy as np
# import joblib

# te = np.load("artifacts/test.npz")

# model = joblib.load("artifacts/global_model.pkl")

# X = te["Xb"][:20]
# y = te["y"][:20]

# pred = model.predict(X)

# print("True :", y)
# print("Pred :", pred)

from sklearn.metrics import classification_report
import numpy as np
import joblib

te = np.load("artifacts/test.npz")
model = joblib.load("artifacts/global_model.pkl")

pred = model.predict(te["Xb"])

print(classification_report(
    te["y"],
    pred,
    target_names=model.classes
))

from collections import Counter

pred = model.predict(te["Xb"])

print(Counter(pred))