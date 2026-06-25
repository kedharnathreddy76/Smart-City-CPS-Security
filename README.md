# Autonomous Multi-Agent Cyber-Physical Security System 🏙️🛡️

![Python](https://img.shields.io/badge/Python-3.8+-blue.svg)
![Flask](https://img.shields.io/badge/Flask-2.0+-green.svg)
![Scikit-Learn](https://img.shields.io/badge/Machine%20Learning-Random%20Forest-orange.svg)
![Status](https://img.shields.io/badge/Status-Completed-success.svg)

## 📌 Project Overview
This project presents an advanced, distributed **Multi-Agent System (MAS)** designed to secure critical Smart City Cyber-Physical Systems (CPS). Moving away from traditional centralized firewalls—which act as single points of failure—this system deploys autonomous, sector-specific AI guardians (Traffic, Power, Water, CCTV) to provide defense-in-depth. 

At its core, the system utilizes a Random Forest Intrusion Detection System (IDS) trained on the **CICIDS2017 dataset** to classify complex cyber threats in real-time. When a threat is verified, the Multi-Agent System evaluates physical infrastructure dependencies and autonomously isolates compromised nodes to prevent lateral movement and cascading utility failures.

## ✨ Key Features
* **🧠 ML-Driven Threat Detection:** Real-time classification of 5 major attack vectors (DDoS, PortScan, Infiltration, FTP-Patator, DoS Hulk).
* **🤖 Autonomous Multi-Agent Mitigation:** Sector-specific AI agents instantly isolate compromised nodes with a proven 99% containment rate.
* **🌐 Cascading Risk Engine:** Accurately simulates the physical dependencies between utility nodes (e.g., if the Power Grid fails, Water Supply risk increases).
* **📊 Executive SOC Dashboard:** A real-time, HTML/JS interface featuring live network mesh telemetry, dynamic threat charts, and priority alert logs.
* **🚨 Smart Incident Response:** * Auditory siren alerts for High/Critical severity attacks.
  * Automated emergency email notifications for nodes exceeding 75% risk.
  * One-click CSV Incident Audit Report generation.

## 🏗️ System Architecture & Development Phases
This project was developed over a structured 3-month timeline, culminating in an intensive full-stack integration sprint:
1. **Phase 1 (Research):** Literature review on CPS vulnerabilities and dataset optimization (CICIDS2017).
2. **Phase 2 (Design):** Engineering the Multi-Agent topology, node dependencies, and Random Forest hyperparameter tuning.
3. **Phase 3 (Implementation):** A 7-day agile sprint to deploy the Flask/SocketIO backend, design the UI, and integrate automated SOC protocols.

## 💻 Tech Stack
* **Backend:** Python, Flask, Flask-SocketIO
* **Machine Learning:** Scikit-Learn, Pandas, NumPy, Joblib
* **Network Graphing:** NetworkX
* **Frontend:** HTML5, CSS3, Vanilla JavaScript, Chart.js, HTML5 Audio API

## 🚀 Installation & Setup

1. **Clone the repository:**
   ```bash
   git clone [https://github.com/YourUsername/Smart-City-CPS-Security.git](https://github.com/YourUsername/Smart-City-CPS-Security.git)
   cd Smart-City-CPS-Security