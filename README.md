# Google Workspace Groups Governance & IAM Drift Detection

Read-only governance auditing and IAM drift detection toolkit for **Google Workspace / Cloud Identity Free**, built with **GAM7** and **Python**. It evaluates Google Groups security settings, detects nested groups and empty/orphan groups, validates multi-domain internal membership, and compares live group state against a version-controlled baseline policy.

## Architecture Overview

```mermaid
flowchart LR
    G["Google Groups<br/>(Settings + Members)"] --> GAM["GAM7 Read-Only Export<br/>(run_groups_audit.sh)"]
    GAM -->|"Local CSVs<br/>(gitignored)"| PY["Python Analyzer<br/>(audit_groups.py)"]
    BASE["Expected Baseline<br/>(expected_memberships.local.csv)"] --> PY
    PY --> RPT["Audit Findings &<br/>IAM Drift Report"]
```

## Key Capabilities

### 1. Security Posture Audit
* **Multi-domain internal awareness:** Collects all internal domains from optional `domains.csv` and exported group addresses to eliminate false-positive external-member alerts in multi-domain tenants.
* **Group access policy checks:** Inspects `allowExternalMembers`, `whoCanJoin`, `whoCanViewMembership`, `whoCanPostMessage`, and `whoCanDiscoverGroup` (applying stricter severity rules to security/role-prefixed groups such as `sec-`, `admin-`, `role-`).
* **External exposure detection:** Flags external `USER` accounts inside organization groups.
* **Nested group discovery:** Identifies `type=GROUP` members inside other groups to prevent hidden privilege escalation.
* **Hygiene checks:** Flags empty groups (`0` direct members) and groups with no assigned `OWNER`.

### 2. IAM Drift Detection
Compares live group membership and roles against a local baseline CSV (`policy/expected_memberships.local.csv`):
* **`DRIFT:MISSING`** — approved member is missing from the live group.
* **`DRIFT:UNEXPECTED`** — unauthorized live member is not listed in the baseline.
* **`DRIFT:ROLE`** — member role (`OWNER`/`MANAGER`/`MEMBER`) deviates from the approved baseline.

### 3. Hardened Security Group Configuration
Demonstrated on a temporary security group (`sec-demo-audit@example.com`):
* **External members:** `No` (`allowExternalMembers=false`).
* **Who can join:** `Only invited users`.
* **Conversations & posting:** restricted to owners, managers, and group members (`Entire Organization` and `External` disabled).
* **Member visibility:** restricted to owners, managers, and group members (`Entire Organization` and `External` disabled).
* **Member management:** restricted to owners and managers only.
* **Contact owners:** open internally (`Entire Organization`) without external access to allow internal access requests.

## Usage

1. Copy `policy/expected_memberships.example.csv` to `policy/expected_memberships.local.csv` and define your approved memberships (the `.local.csv` file is gitignored).
2. Run the audit pipeline:
   ```bash
   chmod +x scripts/run_groups_audit.sh
   ./scripts/run_groups_audit.sh
   ```

> All raw GAM7 exports (`raw_export/`) and real baseline files (`*.local.csv`) remain local and are excluded from version control via `.gitignore`.

## Verification & Evidence

### 1. Hardened Security Group Access Settings
![Demo Security Group Access Settings](docs/01-group-access-settings.jpeg)

### 2. Automated Audit & IAM Drift Output
Live read-only run across **2 internal domains** and **14 groups** (`14` membership records):
* **0 false-positive external members** across multi-domain tenant groups.
* **3 empty groups (`[LOW]`):** `abuse@test.example.com`, `postmaster@test.example.com`, and `sec-demo-nested@example.com`.
* **0 groups without OWNER.**
* **1 nested group (`[MED]`):** `sec-demo-audit@example.com` contains `sec-demo-nested@example.com` (`type=GROUP`).
* **1 high-severity policy finding (`[HIGH]`):** default-configured `sec-demo-nested@example.com` flagged for `whoCanPostMessage=ANYONE_CAN_POST`, while the hardened `sec-demo-audit@example.com` passed with 0 settings findings.
* **IAM Drift detected (1 managed group):**
  * `DRIFT:MISSING` — `approved.analyst@example.com` (expected `MEMBER`).
  * `DRIFT:UNEXPECTED` — `sec-demo-nested@example.com` (found `MEMBER`).
  * `DRIFT:ROLE` — `admin1@example.com` (expected `MEMBER`, found `OWNER`).

![GWS Groups Governance Audit Summary](docs/02-groups-audit-summary.jpeg)

## Repository Structure

```text
.
├── scripts/
│   ├── run_groups_audit.sh              # Local read-only GAM7 export wrapper
│   └── audit_groups.py                  # Multi-domain posture checks + IAM drift engine
├── policy/
│   └── expected_memberships.example.csv # Sanitized baseline policy template
├── docs/                                # Sanitized Admin Console & terminal screenshots
├── .gitignore                           # Excludes raw exports, local baselines & secrets
└── README.md
```

## Security & Privacy Notes
* All domains and identifiers in documentation, templates, and screenshots have been sanitized (`example.com`, `test.example.com`, `admin1`).
* Read-only audit design: existing tenant groups and legacy accounts remain untouched.
* Temporary demo groups (`sec-demo-audit@example.com`, `sec-demo-nested@example.com`) were removed after verification.
* Tested entirely on a **Cloud Identity Free** tenant without Drive storage or DNS changes.
