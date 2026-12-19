import pandas as pd
import joblib

from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier

from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    roc_auc_score
)

# 1. Load training data

X = pd.read_csv("../X_train_refined.csv")

y = pd.read_csv(
    "../y_train_refined.csv"
)["status"]

# 2. Load existing 77 features

features_77 = joblib.load(
    "phishing_rf_77_features.pkl"
)

# 3. Remove random_domain

features_76 = [
    feature for feature in features_77
    if feature != "random_domain"
]

X = X[features_76]

print("Total features:", len(features_76))
print("Dataset shape:", X.shape)

# 4. Create the same validation split

X_train, X_val, y_train, y_val = train_test_split(
    X,
    y,
    test_size=0.20,
    random_state=42,
    stratify=y
)

print("Training shape:", X_train.shape)
print("Validation shape:", X_val.shape)

# 5. Train Random Forest candidate

rf_76 = RandomForestClassifier(
    n_estimators=200,
    max_depth=20,
    min_samples_split=5,
    min_samples_leaf=1,
    max_features="log2",
    bootstrap=True,
    random_state=42,
    n_jobs=-1
)

rf_76.fit(X_train, y_train)

# 6. Make validation predictions

y_pred = rf_76.predict(X_val)

y_prob = rf_76.predict_proba(X_val)[:, 1]

# 7. Evaluate candidate model

print("\n76-FEATURE RANDOM FOREST RESULTS")

print("Accuracy:", accuracy_score(y_val, y_pred))
print("Precision:", precision_score(y_val, y_pred))
print("Recall:", recall_score(y_val, y_pred))
print("F1 Score:", f1_score(y_val, y_pred))
print("ROC-AUC:", roc_auc_score(y_val, y_prob))

# 8. Retrain on complete training dataset

rf_76.fit(X, y)

# 9. Save final deployment model

joblib.dump(
    rf_76,
    "phishing_rf_76_model.pkl"
)

# 10. Save required feature names

joblib.dump(
    features_76,
    "phishing_rf_76_features.pkl"
)

print("\nFINAL 76-FEATURE MODEL SAVED")

print("Training records:", X.shape[0])
print("Total features:", len(features_76))

print("Model: phishing_rf_76_model.pkl")
print("Features: phishing_rf_76_features.pkl")