:red_square: VulnAutomate v1.0 - The Multi-Tool Web Vulnerability Scanner

Evolution:

It is quite a fuss for a pentester to perform binge-tool-scanning (running security scanning tools one after the other) sans automation. Unless you are a pro at automating stuff, it is a herculean task to perform binge-scan for each and every engagement. The ultimate goal of this program is to solve this problem through automation; viz. running multiple scanning tools to discover vulnerabilities, effectively judge false-positives, collectively correlate results and saves precious time; all these under one roof.

Enter VulnAutomate.

Features

Dockerized for stable execution across environments (built on Kali Linux).

Executes a multitude of security scanning tools, does other custom coded checks and prints the results spontaneously.

Some of the tools include nmap, dnsrecon, wafw00f, uniscan, sslyze, fierce, lbd, theharvester, amass, nikto etc., executing under one entity.

Saves a lot of time, indeed a lot time!.

Checks for same vulnerabilities with multiple tools to help you zero-in on false positives effectively.

Extremely light-weight and not process intensive.

Legends to help you understand which tests may take longer time, so you can Ctrl+C to skip if needed.

Critical, high, medium, low and informational classification of vulnerabilities.

Vulnerability definitions guide you what the vulnerability actually is and the threat it can pose.

Remediation tells you how to plug/fix the found vulnerability.

FYI:

Program is stable and currently supports 70 vulnerability tests.

Vulnerability Checks

:heavy_check_mark: DNS/HTTP Load Balancers & Web Application Firewalls.

:heavy_check_mark: Checks for Joomla, WordPress and Drupal

:heavy_check_mark: SSL related Vulnerabilities (HEARTBLEED, FREAK, POODLE, CCS Injection, LOGJAM, OCSP Stapling).

:heavy_check_mark: Commonly Opened Ports.

:heavy_check_mark: DNS Zone Transfers using multiple tools (Fierce, DNSWalk, DNSRecon, DNSEnum).

:heavy_check_mark: Sub-Domains Brute Forcing (DNSMap, amass, nikto)

:heavy_check_mark: Open Directory/File Brute Forcing.

:heavy_check_mark: Shallow XSS, SQLi and BSQLi Banners.

:heavy_check_mark: Slow-Loris DoS Attack, LFI (Local File Inclusion), RFI (Remote File Inclusion) & RCE (Remote Code Execution).

& more coming up...

Requirements

Docker

Python 3 (for local/pip installation)

Installation (Recommended: Using Docker)

Build the Docker Image: Run this command from the directory containing Dockerfile and vulnautomate.py.

sudo docker build -t vulnautomate_project .



Run the Scan: Use a volume mount (-v) to persist your reports on the host machine. This command runs the scan and saves all reports to a local reports/ folder.

sudo docker run -it --rm -v "$(pwd)/reports:/app/reports" vulnautomate_project example.com



Optional: Local Installation (Non-Docker)

You can still install the Python module locally using pip. This will create a link for vulnautomate in your PATH, assuming all Kali tools (nmap, dnsrecon, etc.) are already installed.

# Example Local Installation Steps (assuming project files are copied to /opt/vulnautomate)
cd /opt/vulnautomate
sudo python3 -m pip install .



Usage Arguments

These arguments are passed after the image name when running the Docker container (e.g., vulnautomate_project example.com [ARGUMENT]).

[target] (Required): The domain or IP address to scan.

Example: vulnautomate_project **example.com**

--recursive: Scans the main domain, finds subdomains, and scans those subdomains as well.

Example: example.com **--recursive**

--skip [tool]: Skips a specific tool from the scan by its name (e.g., dmitry, nmap).

Example: example.com **--skip dmitry**

--nospinner: Disables the visual loading animation that runs during scanning.

Example: example.com **--nospinner**
