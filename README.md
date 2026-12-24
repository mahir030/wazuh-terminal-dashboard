# Wazuh Terminal Dashboard

A lightweight, secure, live-updating terminal dashboard written in Python to monitor Wazuh endpoints and aggregate security alerts. This application runs completely inside your CLI, making it perfect for remote development workflows via SSH.

## Features

- **Secure Dual-API Core**: Separate verified TLS connections to the Wazuh Manager API (Port 55000) and Wazuh Indexer API (Port 9200).
- **Endpoint Tracker**: Paginated view of registered servers, agents, and their real-time connection status.
- **Threat Analytics**: Real-time aggregation of active alerts, brute-force patterns, and severity statistics.
- **Live Interface**: Auto-refreshing terminal layout styled with the `Rich` framework, including safe pausing and timestamp checkpointing to prevent duplicate alerts.
- **Built-In Query Tests**: Complete offline query regression testing framework to verify syntax and pagination without hitting production servers.

---

## Prerequisites

- **Host System**: Linux (Ubuntu/Debian recommended) or macOS.
- **Runtime**: Python 3.12 or higher.
- **Package Manager**: [uv](https://github.com/astral-sh/uv) (Fast Rust-based Python package installer).
- **Infrastructure**: Access to a running Wazuh deployment (Manager & Indexer).

---

## Security Setup & Role Mapping

Your terminal client operates on the principle of **least privilege**. Rather than using admin credentials, you must configure a read-only API role in your Wazuh Dashboard.

### Step 1: Create the Internal User
1. Log in to your **Wazuh Dashboard** as administrator.
2. Navigate to **Indexer management** > **Users and data access** > **Internal users**.
3. Create a user named `wazuh-terminal-user` and assign a secure password.

### Step 2: Configure the Custom Role
1. Navigate to **Indexer management** > **Roles** > **Create role**.
2. Name the role: `wazuh-terminal-readonly`.
3. In **Cluster permissions**, add the following action groups:
   - `cluster_composite_ops_ro`
   - `cluster_monitor` (required for system health monitoring)
4. Under **Index permissions**:
   - Set the **Index pattern** to exactly `*` (ensure you press Enter to register it as a highlighted tag).
   - In **Allowed actions**, add:
     - `read`
     - `indices_monitor` (required to discover backing indices)

### Step 3: Map the User to the Role
1. Open your new `wazuh-terminal-readonly` role.
2. Select the **Mapped users** tab and click **Manage mapping**.
3. Under the **Users** field (the bottom input box, *not* Backend roles), add your user: `wazuh-terminal-user`.
4. Click **Map** and save changes.

---

## Workstation Setup

### 1. Install Dependencies and `uv`
Run the following commands to install Python 3.12, the `uv` tool, and initialize your workspace:

```bash
# Install uv package manager
curl -LsSf https://astral.sh/uv/install.sh | sh

# Initialize environment and install Python 3.12
uv venv --python 3.12
source .venv/bin/activate
```

### 2. File Structure
Ensure your local project repository is structured as follows:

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
│   └── render.py
├── .env
├── config.toml
├── main.py
└── test_queries.py
```

### 3. Extract TLS Certificates & Manager Password
To verify TLS authenticity, copy the certificates and secure credentials from your Wazuh Node:

```bash
# Create certs directory
mkdir -p certs

# Copy Manager API credentials and CA file
sudo cat /etc/wazuh-manager/export/credentials.env
sudo cp /etc/wazuh-manager/export/ca.pem certs/manager-ca.pem

# Copy Indexer Root CA file
sudo cp /etc/wazuh-indexer/certs/root-ca.pem certs/indexer-root-ca.pem

# Fix owner permissions for your current user
sudo chown -R $USER:$USER certs/
```

### 4. Configuration Settings

Create a `config.toml` file in the root directory:

```toml
[manager]
url = "https://localhost:55000"
username = "wazuh"
ca_file = "certs/manager-ca.pem"

[indexer]
url = "https://localhost:9200"
ca_file = "certs/indexer-root-ca.pem"
```

Create a `.env` file in the root directory to store passwords securely:

```env
# Credentials for Wazuh Manager API
WAZUH_MANAGER_API_PASSWORD="your-manager-password"

# Credentials for Wazuh Indexer API (your internal user password)
WAZUH_INDEXER_PASSWORD="your-wazuh-terminal-user-password"
```

### 5. Install Project Packages
Use `uv` to install the interface design (`rich`) and network client library (`requests`):

```bash
uv pip install requests rich python-dotenv pydantic-settings tomli pytest
```

---

## Usage Guide

Use the command line runner to access different sections of the Wazuh platform:

### 1. Verification and Status Check
Test the overall API connections and index metrics:
```bash
python main.py status
```

### 2. Monitor Endpoints
Retrieve a paginated, colored table listing all Wazuh agents and their system health:
```bash
python main.py agents --page 1 --limit 10
```

### 3. Threat Statistics
Query index alerts and print a severity frequency distribution:
```bash
python main.py stats --since 24h
```

### 4. Launch Live Terminal Dashboard
Launch the dynamic interactive console panel. Use the flag `--live` to initiate real-time socket refresh cycles (press `q` to exit):
```bash
python main.py dashboard --live
```

---

## Troubleshooting

- **Error: 403 index permission denied**: Run the manual testing command to check role authorization on indices:
  ```bash
  curl -u "wazuh-terminal-user" -k "https://localhost:9200/_cat/indices?format=json"
  ```
  Ensure both `read` and `indices_monitor` actions are saved on index pattern `*` for the `wazuh-terminal-user` mapping in the dashboard.
- **Connection Refused / Port Blocked**: If Wazuh is bound strictly to loopback interfaces, verify using:
  ```bash
  ss -tulpn | grep -E "55000|9200"
  ```
  If bound to local interfaces, ensure `config.toml` URLs use `localhost` instead of the public IP.
