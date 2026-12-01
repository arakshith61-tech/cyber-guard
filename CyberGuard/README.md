# CyberGuard

CyberGuard is a local Streamlit dashboard for defensive file and system activity monitoring. Events and analysis are stored in the local `cyberguard.db` SQLite database. Monitoring is read-only: process and socket data are observed but never changed, and network payloads and keyboard input are never collected.

## Windows setup

Open PowerShell in the project folder:

```powershell
cd C:\Users\Admin\Downloads\CyberGuard
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
streamlit run app.py
```

Open the local URL printed by Streamlit, normally `http://localhost:8501`.

If the virtual environment already exists, launch with:

```powershell
cd C:\Users\Admin\Downloads\CyberGuard
.\.venv\Scripts\python.exe -m streamlit run app.py
```

## Using the monitors

- Expand **Monitoring Controls** on the dashboard, enter an existing folder, and start or stop local monitoring. The file watcher follows subfolders and records file event metadata only; it does not open file contents.
- Process sampling displays visible process name, PID, CPU and memory. Repeated high resource use is an indicator for manual review; CyberGuard never terminates a process.
- Network sampling reads operating-system socket metadata only. Windows can restrict some connection rows unless the operating system grants access. CyberGuard does not capture packets or inspect message contents.
- Behavior monitoring compares aggregate file-event rates. It never reads keyboard input.
- Privacy Monitor reads Windows camera and microphone permission settings when asked. A permission setting does not reveal whether a device is currently in use; the check does not activate or record from either device.
- The safe file exercise creates, edits, renames and removes only its own uniquely named temporary files inside `demo_environment\test_files`. Its records are labeled `SIMULATION`.
- Historical events from the earlier database are retained and labeled `HISTORICAL`; their original source cannot be recovered. Risk scoring uses recent signals so old records do not look like current activity.

## Live Demo Lab

Use **START LIVE DEMONSTRATION** on the dashboard to run a guided session. It creates four ordinary sample files, reads and revises them, then performs a short burst of harmless edits and renames inside a unique folder under `demo_environment\test_files\live_sessions`. The existing watchdog file monitor observes the activity and saves each event with a demo session ID and `SIMULATION` source. The demo runs in a background worker, so the dashboard remains responsive.

The Live Demo Lab includes a live file explorer that reads only that session folder. It shows the actual files, types, sizes, creation and modification times (UTC), watcher status, and a continuously refreshed watcher timeline. It automatically previews the current file and latest before/after content comparison; manual file inspection is optional. Pressing Start runs the file activity, monitoring, AI, risk, and alert review stages automatically; no extra action is needed to generate the demonstration activity. Any alert shown is an actual watcher record from the session and is labeled as simulation activity.

The same local Isolation Forest, feature extractor, risk engine, and behavior-rate rule are applied to the session's observed rows. On a local Windows install, the report also includes read-only process and socket snapshots and privacy permission settings. Hosted mode disables those host-only checks so it does not inspect visitors' devices, and the report marks those modules unverified. The CSV download is available from the report. Reset removes only generated live-demo folders owned by that visitor and keeps reports and database records. Stop ends the current run but leaves its generated folder available for Reset.

The file explorer automatically previews the current file and the latest actual content change. Earlier files and comparisons remain available as optional inspection. The session runs start to finish automatically after the Start button; the two-second refresh updates only the Live Demo Lab fragment. The globe stays outside that fragment and keeps animating.

Simulation events remain saved and visible, but the main dashboard's live AI and risk indicators exclude them. The demo report calculates its own risk score from only that session, so a classroom demo does not look like a real live alert afterward.

AI excludes simulation rows from learned normal-training windows. Until enough clean historical windows exist, the report identifies use of the bundled reference baseline. A model result and a rapid-activity alert are review signals, not a malware verdict. Device permissions do not show current camera/microphone use; Windows can limit process and socket visibility. The filesystem watcher reports writes/renames/deletes, not reads, so read operations are counted separately from watcher events.

The Isolation Forest is trained from stored ordinary activity windows when enough clean windows exist. Until then it uses a bundled reference baseline, which is identified in the AI panel. An anomaly is a review signal, not a malware verdict.

## Public classroom deployment

This project is a Python/Streamlit application, not a static website. Netlify cannot run this application unchanged. Streamlit Community Cloud is the shortest compatible route because it runs `app.py` and installs the existing `requirements.txt`; it does not require a second frontend or a paid API.

1. Create a GitHub repository for this project. The included `.gitignore` excludes the local SQLite database, temporary demo files, virtual environment, and local secrets; check the staged files before making the repository public.
2. Push the project files, including `app.py`, the Python modules, `requirements.txt`, and `.streamlit/config.toml`.
3. Sign in at [Streamlit Community Cloud](https://share.streamlit.io/), choose **Create app**, select the repository and branch, and set the entry point to `app.py`.
4. In the app's advanced settings, set the Python version to 3.12 and add this TOML secret:

   ```toml
   CYBERGUARD_CLOUD_MODE = "true"
   ```

   Hosted mode assigns a random owner key to each Streamlit visitor session, filters demo history by that owner, and confines file reads and cleanup to that owner's generated session folder. It disables local-folder, process, socket, and privacy-permission monitoring so the website never inspects a visitor's device. Demo files are created on the hosted server, not on the visitor's computer.
5. Deploy and wait for Streamlit to report the app as running. It will provide a URL in the form `https://<chosen-name>.streamlit.app/`; test the live demo in two separate private browser sessions before sharing the link.

The public URL has not been created or verified from this workspace; deployment needs a GitHub repository and a connected Streamlit Community Cloud account. Community Cloud's app filesystem is not a durable archive. The SQLite database and generated files can reset when the app restarts. For records that must survive restarts, deploy to a host with persistent storage and set `CYBERGUARD_DATA_DIR` (or `CYBERGUARD_DB_PATH`) to that mounted directory. Keep `CYBERGUARD_CLOUD_MODE=true` on any public host.

## Run backend checks

```powershell
cd C:\Users\Admin\Downloads\CyberGuard
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```
