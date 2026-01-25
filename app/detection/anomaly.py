import joblib
import numpy as np

model = joblib.load("ml_models/model.pkl")

def predict(features):
    features = np.array(features).reshape(1, -1)
    pred = model.predict(features)

    return "Anomaly" if pred[0] == -1 else "Normal"
