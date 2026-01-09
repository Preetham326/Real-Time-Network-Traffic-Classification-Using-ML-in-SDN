import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.tree import DecisionTreeClassifier
from sklearn.neighbors import KNeighborsClassifier
from sklearn.metrics import accuracy_score, classification_report
import joblib
import numpy as np

# Load the new multi-class dataset
dataset_filename = 'multi_class_dataset.csv'

print(f"Loading dataset: {dataset_filename}...")
try:
    df = pd.read_csv(dataset_filename)
    print("Dataset loaded successfully.")
except FileNotFoundError:
    print(f"ERROR: Dataset file '{dataset_filename}' not found. Please run generate_dataset.py first.")
    exit()

print("Preprocessing data...")
df.replace([np.inf, -np.inf], np.nan, inplace=True)
df.dropna(inplace=True)

print("Data preprocessing complete.")
print("\nTraffic types found in this dataset:")
print(df['label'].value_counts().sort_index())

# Define features and target
# Features: in_port, packets, bytes
# Target: label (0-4)
X = df[['in_port', 'packets', 'bytes']]
y = df['label']

# Split data
X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.3, random_state=42, stratify=y)
print(f"\nTraining data size: {len(X_train)} samples")
print(f"Testing data size: {len(X_test)} samples\n")

# --- Train Models ---
print("Training models...")

# 1. Decision Tree
dt_model = DecisionTreeClassifier(random_state=42)
dt_model.fit(X_train, y_train)
dt_pred = dt_model.predict(X_test)
accuracy_dt = accuracy_score(y_test, dt_pred)

# 2. Random Forest
rf_model = RandomForestClassifier(n_estimators=100, random_state=42)
rf_model.fit(X_train, y_train)
rf_pred = rf_model.predict(X_test)
accuracy_rf = accuracy_score(y_test, rf_pred)

# 3. KNN
knn_model = KNeighborsClassifier(n_neighbors=5)
knn_model.fit(X_train, y_train)
knn_pred = knn_model.predict(X_test)
accuracy_knn = accuracy_score(y_test, knn_pred)

# --- Summary & Selection ---
print("\n--- Model Comparison ---")
print(f"Decision Tree Accuracy: {accuracy_dt * 100:.2f}%")
print(f"Random Forest Accuracy: {accuracy_rf * 100:.2f}%")
print(f"KNN Accuracy:           {accuracy_knn * 100:.2f}%")

# Select best model
best_accuracy = max(accuracy_dt, accuracy_rf, accuracy_knn)
if best_accuracy == accuracy_dt:
    best_model = dt_model
    best_name = "Decision Tree"
elif best_accuracy == accuracy_rf:
    best_model = rf_model
    best_name = "Random Forest"
else:
    best_model = knn_model
    best_name = "KNN"

print(f"\nBest Model: {best_name} ({best_accuracy * 100:.2f}%)")

# --- Save Best Model ---
model_filename = 'traffic.joblib'
joblib.dump(best_model, model_filename)
print(f"Best model saved as '{model_filename}'.")

# Print classification report for the best model
print(f"\nClassification Report ({best_name}):")
target_names = ["Normal", "DDoS", "Port Scan", "Brute Force", "Malware"]
# Use the prediction from the best model
if best_name == "Decision Tree":
    final_pred = dt_pred
elif best_name == "Random Forest":
    final_pred = rf_pred
else:
    final_pred = knn_pred
    
print(classification_report(y_test, final_pred, target_names=target_names))