import joblib
import pandas as pd

from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    roc_auc_score,
    confusion_matrix,
    classification_report
)

# Load final deployment model
model = joblib.load("phishing_rf_76_model.pkl")

required_features = joblib.load(
    "phishing_rf_76_features.pkl"
)

# Load existing test dataset
X_test = pd.read_csv("../X_test_refined.csv")

y_test = pd.read_csv(
    "../y_test_refined.csv"
)["status"]

# Select the required 76 features
X_test = X_test[required_features]

# Generate predictions
y_pred = model.predict(X_test)

y_prob = model.predict_proba(X_test)[:, 1]

# Dataset information
print("FINAL 76-FEATURE MODEL EVALUATION")

print("\nTest input shape:", X_test.shape)

print("\nActual class distribution:")
print(y_test.value_counts().sort_index())

# Evaluation metrics
print("\nAccuracy:", accuracy_score(y_test, y_pred))

print("Precision:", precision_score(y_test, y_pred))

print("Recall:", recall_score(y_test, y_pred))

print("F1 Score:", f1_score(y_test, y_pred))

print("ROC-AUC:", roc_auc_score(y_test, y_prob))

# Confusion matrix
print("\nConfusion Matrix:")
print(confusion_matrix(y_test, y_pred))

# Classification report
print("\nClassification Report:")
print(classification_report(
    y_test,
    y_pred,
    target_names=["Legitimate", "Phishing"]
))