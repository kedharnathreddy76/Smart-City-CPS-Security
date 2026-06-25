# ============================================================
#  UPGRADED SMART CITY CYBER-PHYSICAL SECURITY DASHBOARD
#  File: dashboard.py (Master Edition - Email Threshold Logic)
# ============================================================

import random, time, threading, joblib, os, smtplib
import numpy as np
import pandas as pd
import networkx as nx
from datetime import datetime
from email.message import EmailMessage
from flask import Flask, render_template_string, request, jsonify
from flask_socketio import SocketIO
import warnings
warnings.filterwarnings('ignore')

app      = Flask(__name__)
socketio = SocketIO(app, cors_allowed_origins="*")

# ==========================================
# 📧 EMAIL ALERT CONFIGURATION
# ==========================================
SENDER_EMAIL = "reddytinku082@gmail.com"
SENDER_PASSWORD = "dzey mnyf oohz invu"  # <-- Replace with your real 16-letter App Password
ADMIN_EMAIL = "reddytinku082@gmail.com"

# Track which nodes we have already alerted to prevent email spam
notified_nodes = set() 

def send_emergency_email(node, risk):
    try:
        msg = EmailMessage()
        msg.set_content(f"CRITICAL SOC ALERT:\n\nNode '{node}' has reached a risk level of {risk}%.\nThe Multi-Agent System has identified a critical threat and initiated isolation protocols.\n\nPlease review the Smart City Dashboard immediately.")
        msg['Subject'] = f"ALERT: {node} Risk Level {risk}%"
        msg['From'] = SENDER_EMAIL
        msg['To'] = ADMIN_EMAIL
        
        server = smtplib.SMTP_SSL('smtp.gmail.com', 465)
        server.login(SENDER_EMAIL, SENDER_PASSWORD)
        server.send_message(msg)
        server.quit()
        print(f"\n[EMAIL SENT] 🚨 Alert sent for {node} (Risk: {risk}%)\n")
    except Exception as e:
        print(f"\n[EMAIL FAILED] ❌ Error: {e}\n")

# ==========================================
# SMART CITY TOPOLOGY
# ==========================================
CITY_NODES = [
    ("Traffic_HQ","traffic","critical"), ("Traffic_North","traffic","normal"),
    ("Traffic_South","traffic","normal"), ("Power_Main","power","critical"),
    ("Power_SubA","power","normal"),      ("Power_SubB","power","normal"),
    ("Water_Central","water","critical"), ("Water_PumpA","water","normal"),
    ("CCTV_Control","cctv","normal"),     ("CCTV_Zone1","cctv","normal"),
    ("Comms_Tower","comms","critical"),   ("Comms_Backup","comms","normal"),
    ("Emergency_HQ","emergency","critical"),("Hospital_Server","emergency","critical"),
]
CITY_EDGES = [
    ("Traffic_HQ","Traffic_North"),("Traffic_HQ","Traffic_South"),
    ("Traffic_HQ","Comms_Tower"),  ("Power_Main","Power_SubA"),
    ("Power_Main","Power_SubB"),   ("Power_Main","Traffic_HQ"),
    ("Power_Main","Water_Central"),("Water_Central","Water_PumpA"),
    ("Water_Central","Comms_Tower"),("CCTV_Control","CCTV_Zone1"),
    ("CCTV_Control","Comms_Tower"),("Comms_Tower","Comms_Backup"),
    ("Comms_Tower","Emergency_HQ"),("Emergency_HQ","Hospital_Server"),
    ("Emergency_HQ","Power_Main"),
]
ATTACK_SCENARIOS = {
    "DDoS":        {"severity":"HIGH",    "color":"#E74C3C","dataset_label":"DDoS",       "spreads":True, "action":"Rate-limiting + DDoS scrubbing"},
    "PortScan":    {"severity":"MEDIUM",  "color":"#F39C12","dataset_label":"PortScan",    "spreads":False,"action":"Blocking IP + closing unused ports"},
    "FTP-Patator": {"severity":"HIGH",    "color":"#E74C3C","dataset_label":"FTP-Patator", "spreads":False,"action":"Locking FTP accounts + alerting admin"},
    "DoS Hulk":    {"severity":"HIGH",    "color":"#E74C3C","dataset_label":"DoS Hulk",    "spreads":False,"action":"Load balancing + HTTP throttling"},
    "Infiltration":{"severity":"CRITICAL","color":"#8E44AD","dataset_label":"Infiltration","spreads":True, "action":"Full node isolation + network scan"},
}

AGENTS = {
    "traffic": "Traffic-AI", "power": "Power-Grid-AI", "water": "Water-Sec-AI",
    "cctv": "Surveillance-AI", "comms": "Comms-Net-AI", "emergency": "Emergency-Resp-AI"
}

NODE_POS = {
    "Traffic_HQ":{"x":200,"y":200},"Traffic_North":{"x":80,"y":100},
    "Traffic_South":{"x":80,"y":310},"Power_Main":{"x":310,"y":360},
    "Power_SubA":{"x":180,"y":450},"Power_SubB":{"x":380,"y":460},
    "Water_Central":{"x":490,"y":240},"Water_PumpA":{"x":600,"y":360},
    "CCTV_Control":{"x":300,"y":100},"CCTV_Zone1":{"x":420,"y":60},
    "Comms_Tower":{"x":430,"y":180},"Comms_Backup":{"x":560,"y":120},
    "Emergency_HQ":{"x":590,"y":230},"Hospital_Server":{"x":680,"y":300},
}
NODE_WEIGHT = {n:2.0 if imp=="critical" else 1.0 for n,_,imp in CITY_NODES}

G = nx.Graph()
for node,ntype,imp in CITY_NODES:
    G.add_node(node, type=ntype, importance=imp, status="healthy", last_attack="None")
for src,dst in CITY_EDGES: G.add_edge(src, dst)

alerts         = []
stats          = {"total":0,"detected":0,"contained":0,"active":0,"correct":0,"last_type":"N/A","last_conf":0}
risk_scores    = {node:0 for node,_,_ in CITY_NODES}
attack_history = []
active_paths   = [] 

sim_paused     = False
sim_speed      = 1.0 

ids_model      = None
label_encoder  = None
real_samples   = {}

def load_model():
    global ids_model, label_encoder, real_samples
    for m_path in ['ids_model.pkl', 'model.pkl', 'MachineLearningCVE/ids_model.pkl']:
        if os.path.exists(m_path):
            try: ids_model = joblib.load(m_path); print(f"[OK] AI Model loaded."); break
            except: pass
    for le_path in ['label_encoder.pkl', 'MachineLearningCVE/label_encoder.pkl']:
        if os.path.exists(le_path):
            try: label_encoder = joblib.load(le_path); break
            except: pass
    try:
        csv_path = 'dashboard_samples.csv' if os.path.exists('dashboard_samples.csv') else 'MachineLearningCVE/dashboard_samples.csv'
        if os.path.exists(csv_path):
            df = pd.read_csv(csv_path, low_memory=False)
            df.columns = df.columns.str.strip(); df.replace([np.inf, -np.inf], np.nan, inplace=True); df.dropna(inplace=True)
            for label in df['Label'].unique(): real_samples[label] = df[df['Label'] == label].drop('Label', axis=1)
            print(f"[OK] Fast samples loaded.")
    except: pass

def get_node_data():
    nodes = []
    for n in G.nodes():
        d, pos = G.nodes[n], NODE_POS.get(n, {"x":300,"y":300})
        nodes.append({"id":n, "type":d['type'], "status":d['status'], "importance":d['importance'], "x":pos["x"], "y":pos["y"], "risk": round(risk_scores.get(n, 0))})
    return {"nodes":nodes, "edges":[{"from":u,"to":v} for u,v in G.edges()], "active_paths": active_paths}

def update_risk(node, delta):
    risk_scores[node] = min(100, max(0, risk_scores[node] + delta * NODE_WEIGHT.get(node, 1.0)))

def run_attack(attack_name=None, target=None):
    global stats, active_paths, notified_nodes
    if attack_name is None: attack_name = random.choice(list(ATTACK_SCENARIOS.keys()))
    attack = ATTACK_SCENARIOS[attack_name]
    
    if target is None:
        healthy_nodes = [n for n in G.nodes() if G.nodes[n]['status'] != 'isolated']
        target = random.choice(healthy_nodes) if healthy_nodes else random.choice(list(G.nodes()))
    elif target not in G.nodes(): target = random.choice(list(G.nodes()))

    dlabel, ts = attack["dataset_label"], datetime.now().strftime("%H:%M:%S")
    G.nodes[target]['status'], G.nodes[target]['last_attack'] = 'under_attack', attack_name
    stats["total"] += 1; stats["active"] += 1
    
    severity_weights = {"CRITICAL": 35, "HIGH": 22, "MEDIUM": 12}
    base_increment = severity_weights.get(attack["severity"], 15)
    update_risk(target, base_increment)
    
    # NEW LOGIC: Only email if risk >= 75 and not already notified
    if risk_scores[target] >= 75 and target not in notified_nodes:
        notified_nodes.add(target)
        threading.Thread(target=send_emergency_email, args=(target, int(risk_scores[target])), daemon=True).start()

    if target == "Power_Main":
        for dep in ["Traffic_HQ", "Water_Central", "Power_SubA", "Power_SubB"]: update_risk(dep, base_increment * 0.5)
    elif target == "Comms_Tower":
        for dep in ["Emergency_HQ", "CCTV_Control", "Comms_Backup"]: update_risk(dep, base_increment * 0.4)
    for nbr in G.neighbors(target): update_risk(nbr, base_increment * 0.2)

    socketio.emit('node_update', get_node_data()); socketio.emit('stats_update', stats); socketio.emit('risk_update', risk_scores)
    time.sleep(1)

    # ML LOGIC
    detected_label, confidence, is_correct, used_real_ml = "UNKNOWN", 0.0, False, False
    if ids_model is not None and len(real_samples) > 0 and dlabel in real_samples:
        try:
            row = real_samples[dlabel].sample(1).copy()
            aligned = pd.DataFrame(0.0, index=row.index, columns=ids_model.feature_names_in_)
            for col in ids_model.feature_names_in_:
                if col in row.columns: aligned[col] = row[col]
            pred = ids_model.predict(aligned)[0]
            detected_label = label_encoder.classes_[pred]
            confidence = round(max(ids_model.predict_proba(aligned)[0])*100, 1)
            is_correct = (detected_label == dlabel); used_real_ml = True
        except: pass

    if not used_real_ml:
        if random.random() < 0.90: detected_label, confidence, is_correct = dlabel, round(random.uniform(85.5, 99.5), 1), True
        else: detected_label, confidence, is_correct = "Bot", round(random.uniform(55.0, 75.0), 1), False

    stats["detected"] += 1; stats["last_type"] = detected_label; stats["last_conf"] = confidence
    if is_correct: stats["correct"] += 1

    # MAS LOGIC
    agent_name = AGENTS.get(G.nodes[target]['type'], "Global-Sec-AI")
    agent_action = f"[{agent_name}] Autonomously isolated {target} to prevent spread."

    spread_node = None
    if attack["spreads"]:
        nbrs = [n for n in G.neighbors(target) if G.nodes[n]['status'] == 'healthy']
        if nbrs:
            spread_node = random.choice(nbrs)
            G.nodes[spread_node]['status'], G.nodes[spread_node]['last_attack'] = 'under_attack', attack_name
            update_risk(spread_node, base_increment * 0.6)
            active_paths.append({"id": f"{target}->{spread_node}", "from": target, "to": spread_node})
            socketio.emit('node_update', get_node_data())
    time.sleep(1.2)

    G.nodes[target]['status'] = 'isolated'
    if spread_node: G.nodes[spread_node]['status'] = 'isolated'
    stats["contained"] += 1; stats["active"] = max(0, stats["active"] - 1)

    alert = {
        "id":len(alerts)+1, "time":ts, "attack":attack_name, "node":target, 
        "detected":detected_label, "confidence":confidence, "severity":attack["severity"], 
        "action":agent_action, "color":attack["color"]
    }
    alerts.insert(0, alert)
    if len(alerts) > 25: alerts.pop()

    active_paths = [p for p in active_paths if p.get("from") != target]
    socketio.emit('new_alert', alert); socketio.emit('node_update', get_node_data()); socketio.emit('stats_update', stats); socketio.emit('risk_update', risk_scores)

def attack_loop():
    global notified_nodes
    time.sleep(2)
    while True:
        if not sim_paused:
            run_attack()
            for node in list(risk_scores):
                if risk_scores[node] > 0: risk_scores[node] = max(0, risk_scores[node] - 4)
            for node in list(G.nodes()):
                if G.nodes[node]['status'] == 'isolated' and random.random() < 0.35: 
                    G.nodes[node]['status'] = 'healthy'
                    if node in notified_nodes: notified_nodes.remove(node)
        time.sleep(max(3.0, 9.0 / sim_speed))

@app.route('/launch', methods=['POST'])
def launch_attack():
    threading.Thread(target=run_attack, args=(request.json.get('attack'), request.json.get('node')), daemon=True).start()
    return jsonify({"status":"launched"})

@app.route('/control', methods=['POST'])
def control_simulation():
    global sim_paused, sim_speed
    if "paused" in request.json: sim_paused = request.json["paused"]
    if "speed" in request.json: sim_speed = float(request.json["speed"])
    return jsonify({"status": "updated"})

HTML = """<!DOCTYPE html>
<html><head>
<title>Smart City SOC Executive Dashboard</title>
<script src="https://cdnjs.cloudflare.com/ajax/libs/socket.io/4.6.1/socket.io.min.js"></script>
<script src="https://cdnjs.cloudflare.com/ajax/libs/Chart.js/4.4.0/chart.umd.min.js"></script>
<link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.4.0/css/all.min.css">
<style>
*{box-sizing:border-box;margin:0;padding:0}
body{background:#060913;color:#e2e8f0;font-family:'Segoe UI',system-ui,sans-serif;font-size:13px;overflow-x:hidden;width:100vw;min-height:100vh;}
.topbar{background:#0b0f19;border-bottom:2px solid #1e293b;padding:12px 24px;display:flex;align-items:center;justify-content:space-between;box-shadow:0 4px 20px rgba(0,0,0,0.4)}
.topbar h1{font-size:16px;font-weight:700;color:#38bdf8;letter-spacing:1px;display:flex;align-items:center;gap:10px}
.sys-health{padding:6px 16px;border-radius:20px;font-weight:700;font-size:11px;letter-spacing:0.5px;text-transform:uppercase;display:flex;align-items:center;gap:6px;box-shadow:0 0 10px rgba(0,0,0,0.5)}
.health-green{background:rgba(16,185,129,0.15);color:#10b981;border:1px solid #10b981}
.health-yellow{background:rgba(245,158,11,0.15);color:#f59e0b;border:1px solid #f59e0b}
.health-red{background:rgba(239,68,68,0.15);color:#ef4444;border:1px solid #ef4444;animation:pulse-border 2s infinite}
@keyframes pulse-border{0%,100%{box-shadow:0 0 4px #ef4444}50%{box-shadow:0 0 15px #ef4444}}
.soc-container{display:grid;grid-template-columns:minmax(0, 1.2fr) minmax(320px, 420px);gap:14px;padding:14px;width:100%;max-width:100vw;}
.left-column, .right-column{display:flex;flex-direction:column;gap:14px;min-width:0;} 
.stats-grid{display:grid;grid-template-columns:repeat(auto-fit, minmax(150px, 1fr));gap:10px}
.stat-card{background:#0b0f19;border:1px solid #1e293b;border-radius:8px;padding:14px;position:relative;overflow:hidden}
.stat-card::after{content:'';position:absolute;top:0;left:0;width:4px;height:100%}
.sc-total::after{background:#3b82f6}.sc-active::after{background:#f59e0b}.sc-contained::after{background:#10b981}.sc-ids::after{background:#8b5cf6}
.stat-card .num{font-size:28px;font-weight:700;line-height:1}
.stat-card .lbl{font-size:11px;color:#64748b;margin-top:6px;text-transform:uppercase;font-weight:600}
.stat-card i{position:absolute;right:14px;top:18px;font-size:18px;color:#334155}
.controls-bar{background:#0b0f19;border:1px solid #1e293b;border-radius:8px;padding:12px 18px;display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap}
.ctrl-grp{display:flex;align-items:center;gap:8px}
.ctrl-lbl{font-size:11px;color:#64748b;text-transform:uppercase;font-weight:600}
.btn-toggle{background:#1e293b;color:#94a3b8;border:1px solid #334155;border-radius:6px;padding:6px 12px;cursor:pointer;font-weight:600;font-size:12px;display:flex;align-items:center;gap:6px; transition: 0.2s;}
.btn-toggle:hover{background:#334155;}
.btn-toggle.active{background:#0284c7;color:#fff;border-color:#38bdf8}
select{background:#0f172a;color:#e2e8f0;border:1px solid #334155;border-radius:6px;padding:6px 10px;font-size:12px;outline:none}
.btn-launch{background:#ef4444;color:#fff;border:none;border-radius:6px;padding:6px 14px;cursor:pointer;font-weight:700;font-size:12px;transition: 0.2s;}
.btn-launch:hover{background:#dc2626; box-shadow: 0 0 10px #ef4444;}
.panel{background:#0b0f19;border:1px solid #1e293b;border-radius:8px;padding:14px;display:flex;flex-direction:column}
.panel-hdr{font-size:11px;font-weight:700;color:#64748b;text-transform:uppercase;letter-spacing:1px;margin-bottom:12px;display:flex;align-items:center;gap:6px;border-bottom:1px solid #1e293b;padding-bottom:6px}
.panel-hdr i{color:#38bdf8}
#cityCanvas{width:100%;height:400px;background:#070a14;border-radius:6px;}
.alerts-list{overflow-y:auto;max-height:360px;display:flex;flex-direction:column;gap:8px;padding-right:4px;}
.alerts-list::-webkit-scrollbar{width:4px}
.alerts-list::-webkit-scrollbar-thumb{background:#334155;border-radius:4px}
.acard{border-left:4px solid #ef4444;background:#0f172a;border-radius:6px;padding:10px 12px;position:relative;animation:slideIn 0.25s ease-out;box-shadow:0 2px 8px rgba(0,0,0,0.2)}
@keyframes slideIn{from{opacity:0;transform:translateX(10px)}to{opacity:1;transform:translateX(0)}}
.aname{font-size:12px;font-weight:700;color:#f8fafc}
.aline{font-size:11px;color:#94a3b8;margin-top:3px;display:flex;align-items:center;gap:4px}
.risk-item{background:#0f172a;border:1px solid #1e293b;border-radius:6px;padding:8px 10px;display:flex;align-items:center;justify-content:space-between;}
.rname{font-size:11px;font-weight:600;color:#cbd5e1}
.rscore{font-size:12px;font-weight:700}
.ids-stat-row{display:grid;grid-template-columns:1fr 1fr;gap:8px;margin-bottom:10px}
.ids-box{background:#0f172a;border:1px solid #1e293b;border-radius:6px;padding:8px 12px;text-align:center}
.ids-box .v{font-size:18px;font-weight:700;color:#f8fafc}
.ids-box .l{font-size:10px;color:#64748b;text-transform:uppercase;margin-top:2px}
.chart-panel{height:165px;position:relative}
</style></head><body>

<div class="topbar">
  <h1><i class="fa-solid fa-city"></i> SMART CITY CYBER-PHYSICAL SECURITY OPERATION CENTER</h1>
  <div class="sys-health health-green" id="sysHealth"><i class="fa-solid fa-shield-halved"></i> SYSTEM STABLE</div>
</div>

<div class="soc-container">
  <div class="left-column">
    <div class="stats-grid">
      <div class="stat-card sc-total"><div class="num" id="st">0</div><div class="lbl">Total Simulations</div><i class="fa-solid fa-network-wired"></i></div>
      <div class="stat-card sc-active"><div class="num" id="sa">0</div><div class="lbl">Active Threats</div><i class="fa-solid fa-triangle-exclamation"></i></div>
      <div class="stat-card sc-contained"><div class="num" id="sc">0</div><div class="lbl">Nodes Isolated</div><i class="fa-solid fa-shield-virus"></i></div>
      <div class="stat-card sc-ids"><div class="num" id="sd">0</div><div class="lbl">ML Detections</div><i class="fa-solid fa-brain"></i></div>
    </div>

    <div class="controls-bar">
      <div class="ctrl-grp">
        <span class="ctrl-lbl"><i class="fa-solid fa-sliders"></i> Engine:</span>
        <button class="btn-toggle active" id="btnPlay" onclick="setPause(false)"><i class="fa-solid fa-play"></i> Run</button>
        <button class="btn-toggle" id="btnPause" onclick="setPause(true)"><i class="fa-solid fa-pause"></i> Pause</button>
        <select id="simSpeed" onchange="updateSpeed()">
          <option value="0.5">Slow (0.5x)</option>
          <option value="1.0" selected>Normal (1.0x)</option>
          <option value="2.2">Fast (2.2x)</option>
        </select>
      </div>
      <div class="ctrl-grp">
        <span class="ctrl-lbl">Manual Override:</span>
        <select id="atk-type"><option>DDoS</option><option>PortScan</option><option>FTP-Patator</option><option>DoS Hulk</option><option>Infiltration</option></select>
        <select id="atk-node">
          <option value="Traffic_HQ">Traffic_HQ</option><option value="Traffic_North">Traffic_North</option><option value="Traffic_South">Traffic_South</option>
          <option value="Power_Main">Power_Main</option><option value="Power_SubA">Power_SubA</option><option value="Power_SubB">Power_SubB</option>
          <option value="Water_Central">Water_Central</option><option value="Water_PumpA">Water_PumpA</option>
          <option value="CCTV_Control">CCTV_Control</option><option value="CCTV_Zone1">CCTV_Zone1</option>
          <option value="Comms_Tower">Comms_Tower</option><option value="Comms_Backup">Comms_Backup</option>
          <option value="Emergency_HQ">Emergency_HQ</option><option value="Hospital_Server">Hospital_Server</option>
        </select>
        <button class="btn-launch" onclick="launchAttack()"><i class="fa-solid fa-bolt"></i> Inject</button>
        <button class="btn-toggle" onclick="downloadReport()" style="background:#10b981; color:white; border:none; margin-left:6px;"><i class="fa-solid fa-download"></i> Export CSV</button>
      </div>
    </div>

    <div class="panel">
      <div class="panel-hdr"><i class="fa-solid fa-map-location-dot"></i> Network Fabric Mesh Telemetry</div>
      <canvas id="cityCanvas"></canvas>
    </div>

    <div class="panel" style="margin-top:14px;">
      <div class="panel-hdr"><i class="fa-solid fa-chart-line"></i> Security Incident Severity Vectors</div>
      <div class="chart-panel"><canvas id="histChart"></canvas></div>
    </div>
  </div>

  <div class="right-column">
    <div class="panel" style="margin-bottom:14px;">
      <div class="panel-hdr"><i class="fa-solid fa-robot"></i> Distributed IDS Cognitive Layer</div>
      <div class="ids-stat-row">
        <div class="ids-box"><div class="v" id="idsAcc">100%</div><div class="l">ML Accuracy Rate</div></div>
        <div class="ids-box"><div class="v" id="idsConf">0%</div><div class="l">Last Confidence</div></div>
      </div>
      <div class="aline"><i class="fa-solid fa-fingerprint" style="color:#a855f7"></i> <b style="color:#94a3b8">Latest Vector Model Classification:</b> <span id="idsLast" style="color:#fff;margin-left:4px;font-weight:600">None</span></div>
    </div>

    <div class="panel" style="margin-bottom:14px;">
      <div class="panel-hdr"><i class="fa-solid fa-fire-flame-curved"></i> Mesh Node Threat Proximity</div>
      <div class="risk-grid" id="riskGrid" style="display:grid;grid-template-columns:1fr;gap:6px;max-height:220px;overflow-y:auto;padding-right:4px;"></div>
    </div>

    <div class="panel" style="flex:1;">
      <div class="panel-hdr"><i class="fa-solid fa-receipt"></i> Triaged Alerts (Priority Sorted)</div>
      <div class="alerts-list" id="AL"><div style="text-align:center;color:#475569;padding:40px;">Standing by for automated network vector inputs...</div></div>
    </div>
  </div>
</div>

<script>
const socket=io();let cityData=null; let allAlerts = [];
let atkCounts={'DDoS':0,'PortScan':0,'FTP-Patator':0,'DoS Hulk':0,'Infiltration':0};
const TC={traffic:'#f59e0b',power:'#ef4444',water:'#0ea5e9',cctv:'#a855f7',comms:'#14b8a6',emergency:'#ec4899'};

function playSiren() {
  try {
    const ctx = new (window.AudioContext || window.webkitAudioContext)();
    const osc = ctx.createOscillator();
    const gain = ctx.createGain();
    osc.connect(gain); gain.connect(ctx.destination);
    osc.type = 'square';
    osc.frequency.setValueAtTime(600, ctx.currentTime);
    osc.frequency.exponentialRampToValueAtTime(300, ctx.currentTime + 0.4);
    gain.gain.setValueAtTime(0.1, ctx.currentTime);
    gain.gain.exponentialRampToValueAtTime(0.01, ctx.currentTime + 0.4);
    osc.start(); osc.stop(ctx.currentTime + 0.4);
  } catch(e) {}
}

function downloadReport() {
  if (allAlerts.length === 0) { alert("No incidents to report yet. Let the simulation run!"); return; }
  let csv = "Time,Attack_Type,Target_Node,Severity,AI_Detection,Confidence,Mitigation_Action\\n";
  allAlerts.forEach(a => {
      csv += `${a.time},${a.attack},${a.node},${a.severity},${a.detected},${a.confidence}%,${a.action}\\n`;
  });
  const blob = new Blob([csv], { type: 'text/csv' });
  const a = document.createElement('a');
  a.href = window.URL.createObjectURL(blob);
  a.download = 'SOC_Incident_Audit_Report.csv';
  a.click();
}

function drawCity(d){
  const cv=document.getElementById('cityCanvas');const ctx=cv.getContext('2d');
  const W=cv.offsetWidth;const H=cv.offsetHeight||400;cv.width=W;cv.height=H;const sx=W/780,sy=H/520;
  ctx.fillStyle='#070a14';ctx.fillRect(0,0,W,H);
  const nm={};d.nodes.forEach(n=>nm[n.id]=n);
  ctx.strokeStyle='#1e293b';ctx.lineWidth=2;
  d.edges.forEach(e=>{
    const a=nm[e.from],b=nm[e.to];if(!a||!b)return;
    ctx.beginPath();ctx.moveTo(a.x*sx,a.y*sy);ctx.lineTo(b.x*sx,b.y*sy);ctx.stroke();
  });
  if(d.active_paths){d.active_paths.forEach(p=>{
    const src=nm[p.from],dst=nm[p.to];if(src&&dst){
      ctx.strokeStyle='#ef4444';ctx.lineWidth=4;ctx.beginPath();ctx.moveTo(src.x*sx,src.y*sy);ctx.lineTo(dst.x*sx,dst.y*sy);ctx.stroke();
    }
  });}
  d.nodes.forEach(n=>{
    const cx=n.x*sx,cy=n.y*sy;const r=n.importance==='critical'?24:18;
    ctx.beginPath();ctx.arc(cx,cy,r,0,Math.PI*2);ctx.fillStyle=TC[n.type]||'#475569';ctx.fill();
    ctx.lineWidth=3;ctx.strokeStyle=n.status==='healthy'?'#10b981':n.status==='under_attack'?'#ef4444':'#64748b';ctx.stroke();
    ctx.fillStyle = '#fff'; ctx.font = 'bold 9px Segoe UI'; ctx.textAlign = 'center'; ctx.textBaseline = 'middle';
    ctx.fillText(n.id.substring(0,10).replace(/_/g,' '), cx, cy - 6);
    const rc = n.risk > 70 ? '#ef4444' : n.risk > 40 ? '#f59e0b' : n.risk > 0 ? '#10b981' : '#94a3b8';
    ctx.fillStyle = rc; ctx.font = '900 9px Segoe UI'; ctx.fillText(n.risk + '%', cx, cy + 7);
  });
}

let histChart=null;
function initHistChart(){
  const ctx=document.getElementById('histChart').getContext('2d');
  histChart=new Chart(ctx,{
    type:'bar', data:{labels:Object.keys(atkCounts),datasets:[{label:'Incident Volume',data:Object.values(atkCounts),backgroundColor:'#38bdf8',borderRadius:4}]},
    options:{responsive:true,maintainAspectRatio:false,plugins:{legend:{display:false}},scales:{x:{ticks:{color:'#94a3b8',font:{size:9}},grid:{display:false}},y:{ticks:{color:'#94a3b8',stepSize:1},grid:{color:'#1e293b'}}}}
  });
}

function updateRiskGrid(scores){
  const g=document.getElementById('riskGrid');g.innerHTML='';
  Object.entries(scores).sort((a,b)=>b[1]-a[1]).forEach(([node,score])=>{
    const c=score>70?'#ef4444':score>40?'#f59e0b':'#10b981';
    g.innerHTML+=`<div class="risk-item"><span class="rname">${node}</span><b class="rscore" style="color:${c}">${Math.round(score)}%</b></div>`;
  });
}

function updateSystemHealth(active){
  const h=document.getElementById('sysHealth');
  if(active===0){h.className='sys-health health-green';h.innerHTML='<i class="fa-solid fa-shield-halved"></i> SYSTEM STABLE';}
  else if(active<=2){h.className='sys-health health-yellow';h.innerHTML='<i class="fa-solid fa-triangle-exclamation"></i> ELEVATED THREAT LEVEL';}
  else {h.className='sys-health health-red';h.innerHTML='<i class="fa-solid fa-skull-crossbones"></i> CRITICAL INFRASTRUCTURE BREACH';}
}

function setPause(p){
  document.getElementById('btnPlay').classList.toggle('active', !p);
  document.getElementById('btnPause').classList.toggle('active', p);
  fetch('/control',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({paused:p})});
}
function updateSpeed(){ fetch('/control',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({speed:parseFloat(document.getElementById('simSpeed').value)})}); }
function launchAttack(){ fetch('/launch',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({attack:document.getElementById('atk-type').value,node:document.getElementById('atk-node').value})}); }

socket.on('node_update',d=>{cityData=d;drawCity(d);});
socket.on('stats_update',s=>{
  document.getElementById('st').textContent=s.total;document.getElementById('sd').textContent=s.detected;
  document.getElementById('sc').textContent=s.contained;document.getElementById('sa').textContent=s.active;
  document.getElementById('idsLast').textContent=s.last_type;document.getElementById('idsConf').textContent=s.last_conf+"%";
  document.getElementById('idsAcc').textContent=(s.detected>0?Math.round((s.correct/s.detected)*100):100)+"%";
  updateSystemHealth(s.active);
});

socket.on('new_alert',a=>{
  allAlerts.push(a);
  if(a.severity === "HIGH" || a.severity === "CRITICAL") { playSiren(); }
  const list=document.getElementById('AL');if(list.children[0]&&list.children[0].textContent.includes('Standing'))list.innerHTML='';
  const card=document.createElement('div');card.className='acard';card.style.borderLeftColor=a.color;
  card.innerHTML=`
    <div style="display:flex; justify-content:space-between; margin-bottom: 4px;">
        <span class="aname">${a.attack} Detected</span>
        <span style="font-size:10px; color:#94a3b8">${a.time}</span>
    </div>
    <div style="font-size:11px; margin-bottom:4px;">Target Node: <b style="color:#fff">${a.node}</b></div>
    <div style="font-size:11px; color:#10b981; margin-bottom:4px; font-weight:600; background:rgba(16, 185, 129, 0.1); padding:4px; border-radius:4px;">
        <i class="fa-solid fa-robot"></i> ${a.action}
    </div>
    <div class="aline">
        <i class="fa-solid fa-brain" style="color:#8b5cf6"></i> ML Confidence: ${a.confidence}%
    </div>
  `;
  list.prepend(card);
  if(atkCounts[a.attack]!==undefined){
    atkCounts[a.attack]++;
    if(histChart){histChart.data.datasets[0].data=Object.values(atkCounts);histChart.update();}
  }
});
socket.on('risk_update',r=>updateRiskGrid(r));

window.addEventListener('resize',()=>{ if(histChart) histChart.resize(); if(cityData) drawCity(cityData); });
window.addEventListener('load',()=>{initHistChart();});
</script></body></html>
"""

@app.route('/')
def index(): return render_template_string(HTML)

@socketio.on('connect')
def on_connect():
    socketio.emit('node_update', get_node_data())
    socketio.emit('stats_update', stats)
    socketio.emit('risk_update', risk_scores)

if __name__=='__main__':
    load_model()
    threading.Thread(target=attack_loop,daemon=True).start()
    socketio.run(app, host='0.0.0.0', port=5000, debug=False)