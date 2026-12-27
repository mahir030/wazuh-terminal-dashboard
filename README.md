# Wazuh Terminal Dashboard & Log Extractor (Phase 2)

A production-ready, secure, and live-updating terminal dashboard and robust log extraction utility written in Python. This tool communicates with separate Wazuh nodes to provide live security summaries, extract raw telemetry records at scale, and visualize nested JSON logs directly in your terminal.

---

## Features

- **Secure Dual-API Core**: Integrates safe, read-only connections with the Wazuh Manager API (Port 55000) and Wazuh Indexer API (Port 9200) via verified TLS configurations.
- **Live Terminal Dashboard**: Displays a visual panel of monitored agents, threat alert grids, and real-time security events using the `Rich` console framework.
- **High-Power Log Extractor**:
  - **Dynamic Indices Resolution**: Automatically detects and targets all backing indices for raw alerts, findings, and events.
  - **Resilient Pagination**: Implements stable `search_after` cursor sorting combined with document UUIDs for infinite dataset extraction.
  - **Atomic Safe Writing**: Writes records to local temporary files first, replacing the destination target only on a 100% successful extraction.
  - **Compound Deduplication**: Filters out duplicate log documents using a robust combination of index and document IDs.
  - **Enriched Metadata Block**: Embeds a single JSON metadata block on line 1 of every export describing runtime parameters and UTC collection times.
- **Independent Local Tree Viewer**: Renders any exported JSONL file as an interactive nested directory folder tree completely offline, with no Wazuh credentials or API connection required.
- **Automated Validation Tests**: Includes a mock-based unit testing suite to verify pagination boundaries, error limits, and index resolution offline.

---

## File Structure

Your repository is organized for production security and clean separation of concerns:

```text
wazuh-terminal/
├── certs/
│   ├── indexer-root-ca.pem
│   └── manager-ca.pem
├── wazuh_terminal/
│   ├── __init__.py
│   ├── client.py
│   ├── config.py
│   ├── dashboard.py
│   ├── errors.py
│   ├── extractor.py
│   ├── queries.py
│   └── render.py
├── tests/
│   ├── test_extractor.py
│   └── test_queries.py
├── .env
├── .gitignore
├── config.toml
├── main.py
└── requirements.txt
```

---

## Security Setup & Least Privilege

This client operates strictly on the principle of **least privilege** using a read-only role mapped in your Wazuh Dashboard.

### Step 1: Create the User
1. Log in to your **Wazuh Dashboard** as administrator.
2. Go to **Indexer management** > **Users and data access** > **Internal users**.
3. Create a user named `wazuh-terminal-user` and assign a secure password.

### Step 2: Configure the Custom Role
1. Navigate to **Indexer management** > **Roles** > **Create role**.
2. Name the role: `wazuh-terminal-readonly`.
3. In **Cluster permissions**, add:
   - `cluster_composite_ops_ro`
   - `cluster_monitor` (required for dashboard health checks)
4. Under **Index permissions**:
   - Set the **Index pattern** to exactly `*` (register it as a highlighted tag).
   - In **Allowed actions**, add:
     - `read`
     - `indices_monitor` (required for dynamic index discovery)

### Step 3: Map the User
1. Open your `wazuh-terminal-readonly` role.
2. Click the **Mapped users** tab and select **Manage mapping**.
3. Under the **Users** field (the bottom input box), add `wazuh-terminal-user`.
4. Click **Map** and save.

---

## Installation & Setup

### 1. Initialize Python Environment
Make sure you are running Python 3.12+ and manage packages with `uv` for speed:

```bash
# Initialize venv using Python 3.12
uv venv --python 3.12
source .venv/bin/activate
```

### 2. Configure Settings & Secrets
Extract the TLS certificate files from your Wazuh Node and save them under `certs/`.

Create a local `config.toml`:
```toml
[manager]
url = "https://localhost:55000"
username = "wazuh"
ca_file = "certs/manager-ca.pem"

[indexer]
url = "https://localhost:9200"
ca_file = "certs/indexer-root-ca.pem"
```

Create a local `.env`:
```env
# Wazuh API Credentials
WAZUH_MANAGER_API_PASSWORD="your-manager-password"
WAZUH_INDEXER_PASSWORD="your-wazuh-terminal-user-password"
```

### 3. Install Dependencies
```bash
uv pip install -r requirements.txt
```

---

## CLI Usage Guide

Execute various management and extraction tasks from the command-line interface:

### 1. Connection Status Check
Verify active connections, certificate trust, and database index availability:
```bash
python main.py status
```

### 2. Search Findings or Events
Retrieve paginated lists of alerts with search filters:
```bash
python main.py alerts --since 24h --limit 10
```

### 3. Deep Raw Log Extraction
Extract comprehensive log categories continuously using cursors. By default, extraction is unlimited:
```bash
# Extract ALL findings from the last 24 hours
python main.py extract --source findings --since 24h --output data.jsonl

# Extract raw events with custom constraints and append to file
python main.py extract --source raw_events --since 7d --limit 1000 --write-mode append
```

### 4. Interactive Log Tree Viewer (Offline)
Parse and visualize your local JSONL log database as an interactive folder directory tree without communicating with the Wazuh server:
```bash
python main.py view --file data.jsonl --limit 1
```

### 5. Launch Live Dashboard
Open the auto-refreshing terminal threat monitor (press `q` to exit):
```bash
python main.py dashboard --live
```

---

## Running Automated Tests

Run the automated test suite using `pytest` to guarantee pagination, deduplication, atomic writing, and validation constraints operate correctly offline:

```bash
# Install testing package
uv pip install pytest

# Run the tests
python -m pytest tests/
```

---

## Data Protection (.gitignore)

To prevent operational credentials, private passwords, temporary staging files, and massive exported security datasets from entering public version control, your `.gitignore` is configured with:

```text
# Local credentials
.env

# Configuration files
config.toml

# TLS Certs
certs/

# Phase 2 Extraction outputs
*.jsonl
*.tmp
```
