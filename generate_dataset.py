import pandas as pd
import numpy as np
import random

# Define classes
classes = {
    0: "Normal Traffic",
    1: "DDoS Attacks",
    2: "Port Scans",
    3: "Brute Force",
    4: "Malware"
}

# Number of samples per class
samples_per_class = 2000

data = []

for label, class_name in classes.items():
    print(f"Generating data for: {class_name}")
    
    # Generate MORE samples for Normal traffic to bias the model slightly towards it
    num_samples = samples_per_class * 2 if label == 0 else samples_per_class
    
    for _ in range(num_samples):
        if label == 0: # Normal Traffic
            # Random ports
            in_port = random.randint(1, 100) 
            
            rand_val = random.random()
            if rand_val < 0.2:
                 # Low traffic (Ping/Idle)
                 packets = random.randint(1, 100)
                 bytes_transferred = packets * random.randint(64, 128)
            elif rand_val < 0.5:
                 # Moderate traffic (Browsing)
                 packets = random.randint(100, 10000)
                 bytes_transferred = packets * random.randint(500, 1500)
            elif rand_val < 0.8:
                 # High Speed Traffic (Large File Transfer / iperf Data)
                 packets = random.randint(10000, 1000000) 
                 bytes_transferred = packets * random.randint(1000, 1514)
            else:
                 # Normal ACKs (High Speed TCP ACKs) - CRITICAL for iperf
                 # High packets, but small size (approx 66 bytes for TCP ACK)
                 packets = random.randint(10000, 500000)
                 bytes_transferred = packets * random.randint(60, 74) 
            
        elif label == 1: # DDoS Attacks
            # EXTREME packet counts, but SMALL packets (Flood)
            in_port = random.randint(1, 100)
            
            # DDoS can also range from high to extreme
            packets = random.randint(10000, 1000000)
            # Make DDoS slightly different from ACKs (e.g., randomized small sizes)
            # Avoid the exact 60-74 range if possible to help the model
            bytes_transferred = packets * random.choice([random.randint(40, 59), random.randint(75, 120)]) 
            
        elif label == 2: # Port Scans
            # Low packet count per flow (scanning), low bytes, iterating ports (simulated here as random)
            in_port = random.randint(1, 100)
            packets = random.randint(1, 5) # Very few packets (SYN/SYN-ACK)
            bytes_transferred = packets * 64 # Minimum size
            
        elif label == 3: # Brute Force
            # High packet count (many attempts), low byte count (auth failures), specific ports (22, 80, 443)
            in_port = random.choice([22, 23, 80, 443, 3389]) 
            # Note: In our simple model 'in_port' is switch port, not TCP port, 
            # but we'll use this feature to represent "distinctive" port behavior if possible,
            # or just rely on the packet/byte ratio.
            # Let's stick to switch ports for consistency with the model input, 
            # but give it a distinctive packet/byte profile.
            in_port = random.randint(1, 100) 
            packets = int(np.random.normal(loc=2000, scale=500)) # Many attempts
            packets = max(500, packets)
            bytes_transferred = packets * random.randint(60, 100) # Small packets (auth requests)
            
        elif label == 4: # Malware
            # C2 communication: Periodic, small-medium packets, or Exfiltration: High bytes
            # Let's simulate C2 beaconing or similar
            in_port = random.randint(1, 100)
            packets = int(np.random.normal(loc=100, scale=30))
            packets = max(20, packets)
            bytes_transferred = packets * random.randint(200, 1000) # Variable payload
            
        data.append([in_port, packets, bytes_transferred, label])

# Create DataFrame
df = pd.DataFrame(data, columns=['in_port', 'packets', 'bytes', 'label'])

# Shuffle
df = df.sample(frac=1).reset_index(drop=True)

# Save
filename = 'multi_class_dataset.csv'
df.to_csv(filename, index=False)
print(f"Dataset saved to {filename}")
print(df['label'].value_counts())
