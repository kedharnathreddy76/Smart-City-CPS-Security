# ======================================================================
#  AUTONOMOUS MULTI-AGENT CYBER-PHYSICAL SIMULATION
#  File: simulation.py
# ======================================================================

import random
import time
import joblib
import networkx as nx
import warnings
warnings.filterwarnings('ignore')

# 1. Define the Autonomous Agent Class
class AutonomousAgent:
    def __init__(self, name, sector, model, le):
        self.name = name
        self.sector = sector
        self.model = model
        self.le = le

    def monitor_and_mitigate(self, node, traffic_data, city_graph):
        """Agent checks traffic and takes autonomous action if needed."""
        # 1. Detection Phase
        pred_idx = self.model.predict([traffic_data])[0]
        prediction = self.le.inverse_transform([pred_idx])[0]

        if prediction != "BENIGN":
            print(f"\n🚨 [{self.name}] THREAT DETECTED: {prediction} on {node}!")
            
            # 2. Autonomous Mitigation Phase (Isolate the node)
            if city_graph.nodes[node]['status'] != 'isolated':
                print(f"🛡️  [{self.name}] AUTONOMOUS ACTION: Severing network connections to {node} to prevent spread.")
                city_graph.nodes[node]['status'] = 'isolated'
                
                # Remove edges to actually isolate it in the network
                edges_to_remove = list(city_graph.edges(node))
                city_graph.remove_edges_from(edges_to_remove)
                
            return prediction, True # Attack detected and mitigated
        
        return "BENIGN", False # No attack

# 2. Setup the Smart City
def build_city():
    G = nx.Graph()
    sectors = {
        "Traffic": ["Traffic_HQ", "Traffic_North", "Traffic_South"],
        "Power": ["Power_Main", "Power_SubA", "Power_SubB"],
        "Water": ["Water_Central", "Water_PumpA"],
    }
    
    # Add nodes with initial healthy status
    for sector, nodes in sectors.items():
        for node in nodes:
            G.add_node(node, sector=sector, status="healthy")
            
    # Connect the infrastructure
    G.add_edges_from([
        ("Traffic_HQ", "Traffic_North"), ("Traffic_HQ", "Traffic_South"),
        ("Power_Main", "Power_SubA"), ("Power_Main", "Power_SubB"),
        ("Water_Central", "Water_PumpA"),
        ("Power_Main", "Traffic_HQ"), ("Power_Main", "Water_Central") # Cross-sector power dependencies
    ])
    return G

# 3. Run the Simulation
if __name__ == "__main__":
    print("Loading Agent Brains (ML Models)...")
    master_model = joblib.load('model.pkl')
    master_le = joblib.load('label_encoder.pkl')

    city = build_city()

    # Deploy Multi-Agents
    agents = {
        "Traffic": AutonomousAgent("Traffic-Agent-1", "Traffic", master_model, master_le),
        "Power": AutonomousAgent("Power-Grid-Agent", "Power", master_model, master_le),
        "Water": AutonomousAgent("Water-Sec-Agent", "Water", master_model, master_le),
    }

    print("\nStarting Multi-Agent Simulation...")
    
    # Simulate 5 network events
    for step in range(5):
        time.sleep(2)
        print("-" * 50)
        
        # Pick a random node that hasn't been isolated yet
        active_nodes = [n for n, attr in city.nodes(data=True) if attr['status'] != 'isolated']
        if not active_nodes:
            print("All nodes isolated. City is completely locked down.")
            break
            
        target_node = random.choice(active_nodes)
        node_sector = city.nodes[target_node]['sector']
        responsible_agent = agents[node_sector]

        # Generate fake dummy traffic data (In real life, this comes from the CSVs)
        # We will randomly simulate a malicious traffic packet or a benign one
        is_attack = random.choice([True, False])
        if is_attack:
            # Fake "attack" data feature array (needs to match your model's expected feature count)
            # Assuming your model takes 77 features (replace 77 with your actual feature count)
            dummy_traffic = [random.uniform(1000, 50000) for _ in range(master_model.n_features_in_)] 
        else:
            # Fake "benign" data
            dummy_traffic = [0 for _ in range(master_model.n_features_in_)] 

        print(f"Traffic arriving at {target_node}... [{node_sector} Sector]")
        
        # The specific agent takes over
        responsible_agent.monitor_and_mitigate(target_node, dummy_traffic, city)

    print("\nSimulation Complete. Check city network graph to see isolated nodes.")