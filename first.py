import pandas as pd
import numpy as np
import matplotlib.pyplot as plt

# Load the file — change the path to wherever you saved it
df = pd.read_csv('MachineLearningCVE/Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv')

# See the first 5 rows
print(df.head())