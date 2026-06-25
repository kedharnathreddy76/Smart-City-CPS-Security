# ======================================================================
#  SMART CITY IDS — MULTI-AGENT BRAIN TRAINING
#  File: ids_full.py
# ======================================================================

import pandas as pd
import numpy as np
import os
import joblib
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report
from sklearn.preprocessing import LabelEncoder
import warnings
warnings.filterwarnings('ignore')

CSV_FOLDER = "MachineLearningCVE"

def train_mas_brain():
    print("STEP 1: Loading all CSV datasets...")
    all_files = [f for f in os.listdir(CSV_FOLDER) if f.endswith('.csv')]
    
    dataframes = []
    for filename in all_files:
        path = os.path.join(CSV_FOLDER, filename)
        df = pd.read_csv(path, low_memory=False)
        df.columns = df.columns.str.strip() # Clean column names
        dataframes.append(df)

    full_data = pd.concat(dataframes, ignore_index=True)
    full_data.replace([np.inf, -np.inf], np.nan, inplace=True)
    full_data.dropna(inplace=True)

    print("STEP 2: Encoding Labels...")
    le = LabelEncoder()
    full_data['Label'] = le.fit_transform(full_data['Label'])

    # Separate features and target
    X = full_data.drop(columns=['Label', 'Destination Port'], errors='ignore')
    y = full_data['Label']

    print("STEP 3: Training the Master Random Forest Model...")
    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42)
    
    # We use a fast, robust configuration for the agents
    model = RandomForestClassifier(n_estimators=50, max_depth=15, n_jobs=-1, random_state=42)
    model.fit(X_train, y_train)

    print("STEP 4: Saving Brain for Autonomous Agents...")
    joblib.dump(model, 'model.pkl')
    joblib.dump(le, 'label_encoder.pkl')
    
    print("\n✅ Training Complete. model.pkl and label_encoder.pkl are ready for the Agents.")

if __name__ == "__main__":
    train_mas_brain()