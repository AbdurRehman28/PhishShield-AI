import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix, recall_score
import joblib
import os

os.chdir(os.path.dirname(os.path.abspath(__file__)))

df = pd.read_csv('phishing_dataset.csv')

# Final 10 features (verified: no dead APIs, no WHOIS dependency)
features_10 = [
    'having_IP_Address', 'URL_Length', 'Shortining_Service',
    'having_At_Symbol', 'double_slash_redirecting', 'Prefix_Suffix',
    'having_Sub_Domain', 'HTTPS_token', 'Redirect', 'Favicon'
]

X = df[features_10]
y = df['Result']

X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.20, random_state=42, stratify=y
)

rf = RandomForestClassifier(n_estimators=100, random_state=42)
rf.fit(X_train, y_train)

y_pred = rf.predict(X_test)

print("Accuracy:", accuracy_score(y_test, y_pred))
print("\nLegitimate-Class Recall:", recall_score(y_test, y_pred, pos_label=1))
print("Phishing-Class Recall:", recall_score(y_test, y_pred, pos_label=-1))

print("\nClassification Report:")
print(classification_report(y_test, y_pred))

print("\nConfusion Matrix:")
print(confusion_matrix(y_test, y_pred))

# Train final model on FULL dataset for deployment (max data used)
rf_final = RandomForestClassifier(n_estimators=100, random_state=42)
rf_final.fit(X, y)
joblib.dump(rf_final, 'phishing_model.pkl')
print("\nModel saved to phishing_model.pkl")