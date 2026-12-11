# Security Log Investigation – Authentication Attack Detection and Incident Analysis

An end-to-end defensive SOC investigation analyzing synthetic multi-source authentication logs (`web`, `mobile`, and `sso`) from the fictional **Vidyanta Portal** over **16–18 November 2026 (IST)**. This project normalizes heterogeneous logs, establishes authentication baselines, runs configurable attack detection rules, correlates hits against change management and helpdesk records, reconstructs a dual-timezone incident timeline, generates analytical visualizations, and produces a formal PDF incident report.

---

## Objectives

- **Data Normalization:** Unify three distinct timestamp formats (`UTC`, `+05:30`, and naive `IST`), extract client IPs from reverse-proxy headers (`X-Forwarded-For`) and port/bracket notations, standardize account IDs, and unify action/outcome/reason vocabularies while deduplicating log-shipper retries.
- **Baseline Profiling:** Measure normal authentication volume, failure rates, and network patterns across campus, residential, mobile, server, VPN, and hosting infrastructure.
- **Attack Detection:** Implement configurable, transparent rules for **Brute Force (`BF-1`)**, **Password Spraying (`SP-1` / `SP-2`)**, **Success After Failures (`SA-1`)**, and **Unusual Access & Post-Login Actions (`UA-1`)**.
- **Evidence vs. Assumptions:** Separate directly observed log evidence from analytical assumptions and unknowns, triaging false positives against approved maintenance and helpdesk tickets.
- **Incident Response:** Deliver prioritized containment, recovery, and logging-improvement recommendations.

---

## Tools and Technologies

- **Language:** Python 3.13
- **Data Analysis:** Pandas, NumPy, `ipaddress`
- **Visualization:** Matplotlib, Seaborn
- **Notebook Environment:** Jupyter Notebook (`nbconvert`, `ipykernel`)
- **PDF Reporting:** ReportLab
- **Output Formats:** CSV, PNG (300 DPI), PDF, IPYNB

---

## Dataset Information

Located in `data/`:

| File | Description |
|---|---|
| `auth-events.csv` / `authentication-log-sample.csv` | 4,071 raw authentication events (`2,291` web, `1,624` mobile, `156` SSO) across 16–18 Nov 2026 IST; `4,021` unique events after removing `50` exact duplicates. |
| `accounts.csv` | Directory of `1,525` fictional accounts (`1,480` students, `40` faculty, `3` admins, `2` service accounts) with role, programme/department, and MFA status (`mfa_enabled` on 3 admins and 4 faculty only). |
| `ip-context.csv` | Network context mapping for `12` RFC-reserved documentation CIDR blocks (`campus`, `campus-nat`, `residential`, `mobile`, `server`, `proxy`, `vpn`, `hosting`). |
| `change-calendar.csv` | Approved IT changes (`CHG-1142`, `CHG-1150`, `CHG-1151`) used to filter operational false positives. |
| `helpdesk-tickets.csv` | User-reported tickets (`HD-3301`, `HD-3307`, `HD-3312`, `HD-3320`) used to corroborate incidents. |
| `warm-up-sample.csv` | 12-row warm-up practice log sample. |

---

## Detection Methodology

1. **Normalization & Enrichment:** Convert all timestamps to UTC (retaining IST side-by-side), preserve 1-based source CSV line numbers (`row`), map `web`/`mobile`/`sso` vocabularies into one schema, and join IP network context and account MFA metadata.
2. **Baseline Comparison:** Overall non-success login rate across all `2,590` login attempts is `23.01%`; excluding the 6 malicious attack IPs reveals a normal baseline failure rate of **`8.21%`** across `2,168` non-attack logins.
3. **Configurable Detection Rules:**
   - **BF-1 (Brute Force – `T1110.001`):** `>= 10` failed/blocked logins targeting one account from one IP within `10 min`.
   - **SP-1 (Password Spraying per IP – `T1110.003`):** `>= 10` distinct failing accounts from one IP within `30 min` with `>= 90%` failure rate (excludes campus Wi-Fi NAT exam rush, which had `10.6%–20.3%` failure rates).
   - **SP-2 (Distributed Spraying by Network – `T1110.003`):** `>= 20` distinct failing accounts across `vpn`/`hosting` IPs within `60 min` with `>= 90%` failure rate.
   - **SA-1 (Success After Failures – `T1078`):** Successful login from an IP that had `BF-1`/`SP-1` failures within the prior `2 hours`.
   - **UA-1 (Unusual Access & High-Risk Actions – `T1098`):** Successful logins from `vpn`, `hosting`, or outside-India ranges, plus `profile_update`, `report_export`, `api_token_create`, and `api_call` events.

---

## Project Structure

```text
security-log-investigation/
│
├── data/
│   ├── authentication-log-sample.csv
│   ├── auth-events.csv
│   ├── accounts.csv
│   ├── ip-context.csv
│   ├── change-calendar.csv
│   ├── helpdesk-tickets.csv
│   └── warm-up-sample.csv
│
├── notebooks/
│   └── security_log_investigation.ipynb
│
├── reports/
│   └── incident_report.pdf
│
├── outputs/
│   ├── cleaned_authentication_logs.csv
│   ├── suspicious_events.csv
│   ├── incident_timeline.csv
│   └── investigation_findings.csv
│
├── screenshots/
│   ├── 01_login_outcomes.png
│   ├── 02_failed_attempts_by_ip.png
│   ├── 03_failed_attempts_by_username.png
│   ├── 04_auth_activity_over_time.png
│   └── 05_suspicious_activity_summary.png
│
├── requirements.txt
└── README.md
```

---

## Installation Instructions

1. Clone or download this repository and open a terminal in `security-log-investigation/`.
2. (Recommended) Create and activate a Python virtual environment:
   ```bash
   python -m venv .venv
   # Windows PowerShell:
   .venv\Scripts\Activate.ps1
   # macOS/Linux:
   source .venv/bin/activate
   ```
3. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```

---

## Execution Instructions

Run the entire investigation notebook from top to bottom (generates all CSV outputs, PNG charts, and the PDF report):

```bash
python -m jupyter nbconvert --to notebook --execute --inplace notebooks/security_log_investigation.ipynb
```

Or launch Jupyter interactively:

```bash
jupyter notebook notebooks/security_log_investigation.ipynb
```

---

## Key Findings

- **FND-01 – Brute Force Blocked (`fac-214`, Medium Severity):** Hosting IP `198.51.100.177` sent `183` automated login attempts (`python-requests/2.32.3`) against `fac-214` (16 Nov 23:40–17 Nov 00:34 IST, rows `1017–1225`). Account lockout (`5 failures / 15m`) prevented compromise (`0` successes; corroborated by `HD-3301`).
- **FND-02 – Distributed VPN Password Spraying (High Severity):** Five commercial VPN exit nodes (`203.0.113.15`, `.23`, `.41`, `.58`, `.66`) executed `239` attempts across `238` distinct accounts (`98.33%` failure rate, including `31` non-existent accounts) on 17 Nov 02:05–04:10 IST (rows `1244–1498`), rotating IPs after `203.0.113.15` hit the web rate limit (row `1275`).
- **FND-03 – Critical Compromise & Persistent API Exfiltration (`fac-227`, Critical Severity):** Attacker logged in via VPN `203.0.113.58` (rows `1397`, `1408`), exported `all-students-contact` (`1,478` records, row `1413`, `HD-3320`), and created a non-expiring API token (`sync-tool`, row `1423`). Even after IT (`adm-01`) reset `fac-227`'s password on 18 Nov at 11:05 IST (row `3278`), the unrevoked token allowed the attacker to re-exfiltrate all `1,478` student records via `curl/8.11.1` from `198.51.100.150` at 21:47–21:51 IST (rows `3929–3948`).
- **FND-04 – Account Takeover & Phone Modification (`stu-1188`, High Severity):** Compromised via VPN `203.0.113.23` (row `1302`), followed by an unauthorized `profile_update` (`field=phone`, row `1306`, `HD-3307`).
- **FND-05 – Likely Compromise (`stu-2207`, High Severity):** Successful login from spraying VPN `203.0.113.41` (row `1366`) using the same Firefox 115 user-agent seen on `fac-227`; post-login read activity is unknown.
- **FND-06 – Unverified Outlier (`stu-1366`, Low Severity/Confidence):** Foreign residential mobile login (`203.0.113.200`, row `3747`) 18 min after an Indian residential login with no high-risk actions; requires out-of-band user confirmation.
- **FND-07 – Confirmed False Positives:** `svc-lms` lockouts (`192.0.2.5`, rows `2614–2640`) matched planned rotation `CHG-1150`; 17 Nov 09:00 IST campus NAT failures matched the exam rush (`HD-3312`); `adm-02`'s `1,478`-row export (row `294`) matched `CHG-1142`; the 18 Nov 01:11–01:40 IST gap matched `CHG-1151`.

---

## Screenshots

### 1. Login Outcomes (Overall & by Source)
![Login Outcomes](screenshots/01_login_outcomes.png)

### 2. Top Source IPs by Failed/Blocked Attempts
![Failed Attempts by IP](screenshots/02_failed_attempts_by_ip.png)

### 3. Top Targeted Accounts by Failed/Blocked Attempts
![Failed Attempts by Username](screenshots/03_failed_attempts_by_username.png)

### 4. Authentication Activity Over Time (IST)
![Authentication Activity Over Time](screenshots/04_auth_activity_over_time.png)

### 5. Suspicious Activity & Triage Summary
![Suspicious Activity Summary](screenshots/05_suspicious_activity_summary.png)

---

## Disclaimer

All authentication logs, account IDs, helpdesk tickets, change records, and IP addresses in this project are **100% fictional and synthetic**, created strictly for authorized offline defensive cybersecurity training and portfolio demonstration. IP addresses belong exclusively to RFC-reserved documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`). No real systems, users, or networks were scanned or accessed.
