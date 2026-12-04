# NETRECON

<p align="center">
  <img src="netrecon-banner.png" width="100%" alt="NETRECON Banner">
</p>

### Advanced Port Scanner & Network Reconnaissance Tool

NETRECON is a Pyth  on-based desktop application built to support basic
network reconnaissance and port-scanning activities. It provides a
graphical interface for entering a target, selecting a port range,
configuring scan settings, reviewing discovered services and subdomains,
and exporting scan results.

> **Use responsibly:** Run NETRECON only against systems you own or have
> explicit permission to assess. The tool is intended for authorized
> security testing and learning.

## Features

-   **Port scanning:** Scan a target across a configurable port range.
-   **Configurable scan settings:** Set the connection timeout and
    number of worker threads.
-   **Service identification:** Display service information for
    discovered open ports.
-   **Subdomain checks:** Check a user-provided list of common
    subdomains.
-   **Risk labels and filtering:** View scan results with risk labels
    and filter the displayed results.
-   **Scan history:** Keep a visible record of previous scans in the
    application.
-   **Report export:** Export scan results using the application's
    report feature.
-   **Desktop interface:** Use the PyQt5 graphical interface to start
    scans, stop scans, clear results, and review findings.

## Technology Stack

-   Python
-   PyQt5
-   Python socket and threading libraries
-   Requests
-   Matplotlib
-   OpenPyXL
-   ReportLab

The exact dependencies required may vary depending on which modules are
enabled in your copy of the project.

## Getting Started

### 1. Clone the repository

``` bash
git clone https://github.com/rupeshreddy29/NETRECON.git
cd NETRECON
```

### 2. (Recommended) Create a virtual environment

Windows:

``` bash
python -m venv .venv
.venv\Scripts\activate
```
## 🏗️ Project Workflow

```mermaid
flowchart TD
    A[Enter Target Domain / IP] --> B[Subdomain Enumeration]
    B --> C[Port Scanning]
    C --> D[Service Detection]
    D --> E[Version Detection]
    E --> F[Risk Assessment]
    F --> G[Dashboard & Scan History]
    G --> H[Generate Reports]


### 3. Install dependencies

``` bash
python -m pip install --upgrade pip
python -m pip install PyQt5 requests matplotlib openpyxl reportlab
```

### 4. Run the application

If your project entry-point file is `main.py`:

``` bash
python main.py
```

If your copy uses `netrecon.py` as the entry point instead:

``` bash
python netrecon.py
```

Run the command from the project directory where the selected Python
file is located.

## How to Use

1.  Launch NETRECON.
2.  Enter a target domain or IP address that you are authorized to test.
3.  Enter the port range to scan (for example, `1-1024`).
4.  Adjust the timeout and thread count if needed.
5.  Enter the subdomains you want to check, separated by commas.
6.  Start the scan and review the results table.
7.  Use the risk filter and scan history to review findings.
8.  Export the results when the scan is complete.

## Project Structure

A typical layout may look like this. Your local project may contain
additional modules and assets.

``` text
NETRECON/
├── main.py             # Application entry point (if used)
├── netrecon.py         # Alternative application entry point (if used)
├── requirements.txt    # Python dependencies (if included)
├── README.md
└── .gitignore
```

## Troubleshooting

**ModuleNotFoundError**

Install the missing package in the same Python environment used to run
the application. For example:

``` bash
python -m pip install requests
```

**The application does not launch**

-   Confirm that Python is installed and available in the terminal.
-   Activate your virtual environment, if you created one.
-   Install the required dependencies.
-   Run the command from the directory containing the Python entry-point
    file.

## Limitations

-   Scan results depend on network connectivity, target configuration,
    firewall rules, and timeout settings.
-   A detected open port or service label is an observation, not proof
    that a system is vulnerable.
-   Subdomain checks are limited to the names supplied in the
    application.
-   NETRECON does not replace a full professional vulnerability
    assessment.

## Responsible Use

Only scan networks, hosts, and domains for which you have clear
authorization. You are responsible for complying with applicable laws,
policies, and rules of engagement.

## Author

**Rupesh Reddy**\
GitHub: [@rupeshreddy29](https://github.com/rupeshreddy29)\
LinkedIn: [Rupesh
Reddy](https://www.linkedin.com/in/rupeshreddy-avula-a88a82324/)

------------------------------------------------------------------------

If you find an issue or want to suggest an improvement, please open an
issue in this repository.
