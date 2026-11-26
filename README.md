# 🛡️ Edge Device Anomaly Detector

<p align="center">
  <b>Real-Time IoT Network Security & Intelligent Anomaly Detection</b>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.x-blue?logo=python" />
  <img src="https://img.shields.io/badge/Flask-Web_Framework-black?logo=flask" />
  <img src="https://img.shields.io/badge/Scapy-Network_Analysis-green" />
  <img src="https://img.shields.io/badge/AI-Anomaly_Detection-purple" />
  <img src="https://img.shields.io/badge/Status-Development-orange" />
</p>

## 🚀 Overview

**Edge Device Anomaly Detector** is a lightweight cybersecurity solution designed to monitor IoT network traffic and system behaviour in real time.

The system captures network packets, extracts relevant traffic features, and uses machine learning and rule-based risk analysis to identify suspicious activities, potential attacks, and abnormal network behaviour.

It provides a web-based dashboard for monitoring network activity and visualizing security events.

## ✨ Key Features

- **Real-Time Packet Monitoring:** Capture and analyze live network traffic using Scapy.
- **AI-Based Detection:** Deep-learning-based prediction of network anomalies.
- **Risk Assessment:** Combine prediction results with FP-Growth association rules.
- **Interactive Dashboard:** Monitor network activity through a Flask web interface.
- **Live Updates:** Real-time dashboard communication using Flask-SocketIO.
- **Authentication:** User registration and login with password hashing.
- **Attack Simulation:** Test the detection workflow using attack simulation functionality.
- **Traffic Statistics:** Monitor packet counts, traffic volume, anomalies, and risk events.

##  Screenshots & Demo

<img width="1916" height="908" alt="Screenshot 2026-11-26 194613" src="https://github.com/user-attachments/assets/b8281470-0bdf-4a05-9eb9-44f71edb4a12" />

## 🏗️ System Architecture

```text
       IoT / Network Devices
                |
                v
       Network Packet Capture
              (Scapy)
                |
                v
        Feature Extraction
                |
                v
       Deep Learning Model
                |
                v
       Anomaly Prediction
                |
                v
      FP-Growth Risk Engine
                |
                v
       Risk Classification
                |
                v
        Flask Backend API
                |
                v
      Flask-SocketIO Updates
                |
                v
       Security Dashboard
```

## 🛠️ Technology Stack

| Technology | Purpose |
|---|---|
| Python | Core development |
| Flask | Backend web framework |
| Flask-SocketIO | Real-time communication |
| Scapy | Network packet capture |
| Deep Learning | Anomaly prediction |
| FP-Growth | Association rule mining |
| SQLite | User authentication database |
| HTML, CSS, JavaScript | Dashboard interface |
| Werkzeug | Password hashing |

## 📂 Project Structure

```text
Edge-Device-Anomaly-Detector/
│
├── Backend/
│   ├── live_data/
│   ├── Model/
│   ├── Association_engine/
│   └── database/
│
├── Frontend/
│   ├── template/
│   └── static/
│
├── Model_input.py
├── len_tcp.py
├── main.py
└── README.md
```

*Note: Backend subdirectories may contain additional files and modules.*

## ⚙️ Installation & Setup

### 1. Clone the repository

```bash
git clone https://github.com/vashihemang/Edge-Device-Anomaly-Detector.git
```

### 2. Navigate to the project

```bash
cd Edge-Device-Anomaly-Detector
```

### 3. Create a virtual environment

**Windows:**

```bash
python -m venv venv
venv\Scripts\activate
```

**Linux / macOS:**

```bash
python3 -m venv venv
source venv/bin/activate
```

### 4. Install dependencies

If a `requirements.txt` file is available:

```bash
pip install -r requirements.txt
```

Otherwise, install the core packages:

```bash
pip install flask flask-socketio scapy werkzeug
```

Install any additional dependencies required by the model and association-engine modules.

### 5. Run the application

```bash
python main.py
```

Open your browser:

```text
http://127.0.0.1:5000
```

## 🌐 Dynamic Network Interface Configuration

The packet-capture module uses Scapy to monitor network traffic.

First, identify your available network interfaces.

**Windows PowerShell:**

```powershell
Get-NetAdapter | Format-Table Name, InterfaceDescription, Status
```

**Linux:**

```bash
ip link show
```

**Python:**

```bash
python -c "from scapy.all import get_if_list; print('\n'.join(get_if_list()))"
```

Select the correct interface and configure the interface argument in `Model_input.py` before starting packet capture.

Example:

```python
start_sniffer(interface="YOUR_NETWORK_INTERFACE")
```

Replace `YOUR_NETWORK_INTERFACE` with the interface name returned by your system.


## 🔍 How It Works

1. **Packet Capture:** Scapy captures packets from the selected network interface.
2. **Feature Extraction:** Relevant network traffic characteristics are extracted.
3. **Model Prediction:** The deep-learning model evaluates the extracted features.
4. **Rule-Based Analysis:** The association engine evaluates patterns using FP-Growth.
5. **Risk Evaluation:** Prediction and rule results contribute to security risk assessment.
6. **Dashboard Visualization:** Flask and Socket.IO deliver monitoring information to the frontend.

## 🔮 Future Improvements

- Automated blocking of malicious network traffic.
- Support for additional IoT communication protocols.
- Advanced anomaly detection models.
- Email and notification-based security alerts.
- Cloud-based monitoring and centralized logging.
- Improved deployment support for Raspberry Pi and edge hardware.

## 🔐 Security & Usage Notice

This project is intended for educational, research, and authorized network-security monitoring.

- Only monitor networks you own or have permission to analyze.
- Packet capture may require administrator or root privileges.
- Secure authentication credentials and application secrets.
- Attack simulation should only be performed in controlled environments.

## ⭐ Support

If you find this project useful, consider giving it a ⭐ on GitHub!

---

<p align="center">
  <b>Building Smarter and Safer IoT Networks with AI 🔐</b>
</p>
