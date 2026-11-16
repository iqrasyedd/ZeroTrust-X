# ZeroTrust-X

**Adaptive Trust Recovery for Behavioral Anomaly Detection in MQTT-Based IoT Networks**

A local research prototype for simulated IoT devices. It validates MQTT telemetry, detects abnormal behaviour with Isolation Forest, updates device trust, enforces MQTT permissions through Mosquitto, and displays the results in a dark Streamlit dashboard.

## Included features

- Login restricted to four predefined operators (an additional feature; login is outside the supplied SRS scope).
- Live Monitor, History, Evaluation, and Simulator Control pages.
- Four trust states: Trusted, Restricted, Quarantined, and Probation.
- MQTT simulator with normal, spike, flooding, tampered, unauthorized, and recovery scenarios.
- Message validation, Isolation Forest anomaly detection, trust-score management, broker ACL enforcement, and SQLite storage.

## Requirements

- Windows 10/11
- Python 3.10 or newer
- Required Python packages from `requirements.txt`
- Eclipse Mosquitto 2.x, including the Dynamic Security plugin and `mosquitto_ctrl`

Python packages must be installed in the Python environment used to run the project. A virtual environment is optional; this project does not create one.

## First-time setup (Windows)

1. Install Python 3.10+ and select **Add Python to PATH**.
2. Install Eclipse Mosquitto 2.x and its Dynamic Security plugin.
3. Extract the ZIP into a normal folder.
4. Open Command Prompt in the `zerotrust-x` folder.
5. Install the project libraries into your existing Python environment:

   ```bash
   python -m pip install -r requirements.txt
   ```

6. Initialize local credentials, Mosquitto configuration, database, the four predefined operator accounts, and the machine-learning model:

   ```bash
   python scripts/init_project.py
   ```

7. Start the complete system from the project folder:

   ```bash
   python run_all.py
   ```

8. Open `http://localhost:8501` if the browser does not open automatically.

The one-time initialization is not an installer and does not create a virtual environment. It creates the local files required by this application. The four predefined operator accounts use fixed passwords stored in the private local file `data/operator_credentials.txt`. No password prompt, random password generation, or separate operator database is used. Keep this file private and do not upload it to GitHub.

## Running after setup

From the project folder, run `python run_all.py`.

To stop the system, press **Ctrl+C** in the same terminal.

## Operator access

The dashboard accepts only the four operator accounts listed in the private `data/operator_credentials.txt` file. The public README intentionally lists only the designated contact account:

- **Mishal Rana** — `CS-008`

The other predefined operator accounts are not listed here. To sign in, enter the assigned Operator ID and the matching password from the private local credentials file.

## Dashboard pages

| Page | Purpose |
|---|---|
| Dashboard | Device totals, trust-state cards, trust trend, status distribution, quick scenarios, device table |
| Live Monitor | Auto-refreshing device status, anomaly scores, and telemetry charts |
| History | Filterable state transitions, anomalies, and event log with CSV export |
| Evaluation | Accuracy, precision, recall, F1, false quarantine rate, quarantine time, recovery time, and re-quarantine success |
| Simulator Control | Select scenario, device count, random seed; start, stop, or return to normal |

## Project structure

```text
config.yaml                 Trust thresholds, timers, broker and ACL settings
requirements.txt            Python dependencies
run_all.py                  Starts Mosquitto, pipeline, and dashboard
dashboard/                  Streamlit login and dashboard pages
src/                        Simulator, validation, detection, trust, ACL, and database logic
scripts/                    One-time project initialization and broker setup
mosquitto/                  Mosquitto configuration location (generated locally)
data/                       Generated locally: credentials, model, database, and logs
tests/                      Automated tests for core logic
```

## Important local files and sharing

The `data/` folder is intentionally clean in this ZIP. It is generated on the target computer by `python scripts/init_project.py`.

Do not email or publicly share generated `data/` contents: they include broker passwords, operator credentials, database records, and runtime logs. The ZIP contains `data/operator_credentials.txt` for local use; do not commit or share that file publicly. The Mosquitto configuration is also generated locally because its plugin path can differ between computers.

## Tests

Run the core tests without starting Mosquitto:

```bash
python -m unittest discover tests -v
```

## Scope note

The supplied SRS lists dashboard login as out of scope. Login is included as an additional feature because it was separately requested. Update the SRS if login is to be treated as a formal project requirement.

This prototype uses simulated devices only; do not connect it to real or production IoT devices.
