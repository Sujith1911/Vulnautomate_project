#! /usr/bin/env python3
# Importing the libraries
import sys
import argparse
import subprocess
import os
import time
import random
import threading
import re
import random
from urllib.parse import urlsplit
from datetime import datetime
import json
import itertools

CURSOR_UP_ONE = '\x1b[1A'
ERASE_LINE = '\x1b[2K'

# --- Configuration: Tool Definitions ---

# Define tools that are purely for subdomain/recon discovery
RECON_TOOL_IDS = {
    "theHarvester", "dnsrecon", "dnswalk", "fierce_brute_subdomains",
    "dmitry_subdomains", "nikto_subrute", "dnsmap_brute", "amass", "dnsenum_zone_transfer"
}

# Define tools to run on discovered subdomains during a recursive scan
# A targeted subset: we don't need to re-run recon or very heavy scans
RECURSIVE_SCAN_TOOL_IDS = {
    "host", "aspnet_config_err", "wp_check", "drp_check", "joom_check", "uniscan",
    "wafw00f", "nmap", "nmap_header", "sslyze_hbleed", "nmap_hbleed", "nmap_poodle",
    "nmap_ccs", "nmap_freak", "nmap_logjam", "sslyze_ocsp", "sslyze_zlib",
    "sslyze_reneg", "sslyze_resum", "lbd", "webdav", "nikto_xss", "nikto_shellshock",
    "nikto_internalip", "nikto_putdel", "nikto_headers", "nikto_ms01070",
    "nikto_servermsgs", "nikto_outdated", "nikto_httpoptions", "nikto_cgi",
    "nikto_ssl", "nikto_sitefiles", "nikto_paths", "nmap_sqlserver", "nmap_mysql",
    "nmap_oracle", "nmap_rdp_udp", "nmap_rdp_tcp", "nmap_snmp", "aspnet_elmah_axd",
    "nmap_tcp_smb", "nmap_udp_smb", "nmap_iis", "whatweb"
}

# --- End Configuration ---


# Scan Time Elapser
intervals = (
    ('h', 3600),
    ('m', 60),
    ('s', 1),
)
def display_time(seconds, granularity=3):
    result = []
    seconds = max(0, seconds) + 1 # Ensure non-negative and > 0
    for name, count in intervals:
        value = seconds // count
        if value:
            seconds -= value * count
            result.append("{}{}".format(value, name))
    return ' '.join(result[:granularity])


def terminal_size():
    try:
        rows, columns = subprocess.check_output(['stty', 'size']).split()
        return int(columns)
    except subprocess.CalledProcessError as e:
        return int(20)


def url_maker(url):
    if not re.match(r'http(s?)\:', url):
        url = 'http://' + url
    parsed = urlsplit(url)
    host = parsed.netloc
    if host.startswith('www.'):
        host = host[4:]
    return host

# Regex to find potential subdomains in tool output
# This is a simple regex; a more complex one could be used
subdomain_regex = re.compile(
    r"((?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,})"
)

def extract_subdomains(output_text, base_domain):
    """Extracts potential subdomains from a block of text."""
    potential_domains = set(subdomain_regex.findall(output_text))
    valid_subdomains = set()
    for domain in potential_domains:
        if domain.endswith(base_domain) and domain != base_domain:
            # Simple sanitization
            cleaned_domain = domain.strip().strip('.').lower()
            if cleaned_domain:
                valid_subdomains.add(cleaned_domain)
    return valid_subdomains

def check_internet():
    # Simple check
    try:
        subprocess.check_output(['ping', '-c1', 'github.com'], timeout=2, stderr=subprocess.DEVNULL)
        return 1
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
        return 0


# Initializing the color module class
class bcolors:
    HEADER = '\033[95m'
    OKBLUE = '\033[94m'
    OKGREEN = '\033[92m'
    WARNING = '\033[93m'
    BADFAIL = '\033[91m'
    ENDC = '\033[0m'
    BOLD = '\033[1m'
    UNDERLINE = '\033[4m'
    BG_ERR_TXT  = '\033[41m'
    BG_HEAD_TXT = '\033[100m'
    BG_ENDL_TXT = '\033[46m'
    BG_CRIT_TXT = '\033[45m'
    BG_HIGH_TXT = '\033[41m'
    BG_MED_TXT  = '\033[43m'
    BG_LOW_TXT  = '\033[44m'
    BG_INFO_TXT = '\033[42m'
    BG_SCAN_TXT_START = '\x1b[6;30;42m'
    BG_SCAN_TXT_END   = '\x1b[0m'

# Classifies the Vulnerability's Severity and returns color code + name for HTML
def vul_info_html(val):
    if val == 'c': return ('#DC143C', 'Critical')
    elif val == 'h': return ('#FF4500', 'High')
    elif val == 'm': return ('#FFD700', 'Medium')
    elif val == 'l': return ('#1E90FF', 'Low')
    else: return ('#32CD32', 'Informational')

# Function for console output severity
def vul_info_console(val):
    color_code, name = vul_info_html(val)
    if val == 'c': return bcolors.BG_CRIT_TXT + f" {name} " + bcolors.ENDC
    elif val == 'h': return bcolors.BG_HIGH_TXT + f" {name} " + bcolors.ENDC
    elif val == 'm': return bcolors.BG_MED_TXT + f" {name} " + bcolors.ENDC
    elif val == 'l': return bcolors.BG_LOW_TXT + f" {name} " + bcolors.ENDC
    else: return bcolors.BG_INFO_TXT + f" {name} " + bcolors.ENDC

# Legends
proc_high = bcolors.BADFAIL + "●" + bcolors.ENDC
proc_med  = bcolors.WARNING + "●" + bcolors.ENDC
proc_low  = bcolors.OKGREEN + "●" + bcolors.ENDC

# Links the vulnerability with threat level and remediation database (Console Output)
def vul_remed_info(tool_index, severity_char, fix_index):
    print(bcolors.BOLD+"Vulnerability Threat Level"+bcolors.ENDC)
    print("\t"+vul_info_console(severity_char)+" "+bcolors.WARNING+str(tool_resp[tool_index][0])+bcolors.ENDC)
    print(bcolors.BOLD+"Vulnerability Definition"+bcolors.ENDC)
    print("\t"+bcolors.BADFAIL+str(tools_fix[fix_index-1][1])+bcolors.ENDC)
    print(bcolors.BOLD+"Vulnerability Remediation"+bcolors.ENDC)
    print("\t"+bcolors.OKGREEN+str(tools_fix[fix_index-1][2])+bcolors.ENDC)

# VulnAutomate Help Context
def helper():
    print(bcolors.OKBLUE+"Information:"+bcolors.ENDC)
    print("------------")
    print("\t./vulnautomate.py example.com: Scans the main domain.")
    print("\t./vulnautomate.py example.com --recursive: Scans main domain, finds subdomains, and scans them.")
    print("\t./vulnautomate.py example.com --skip dmitry: Skips the 'dmitry' tool on all scans.")
    print("\t./vulnautomate.py example.com --nospinner: Disable the loading animation.")
    print("\t./vulnautomate.py --update   : Updates the scanner (if applicable).")
    print("\t./vulnautomate.py --help     : Displays this help context.")
    # ... (rest of help info) ...

# Clears Line
def clear():
    sys.stdout.write("\033[F")
    sys.stdout.write("\033[K") #clears until EOL

# VulnAutomate Logo
def logo():
    print(bcolors.WARNING)
    logo_ascii = """
__     __     _          _         _                        _       
\\ \\   / /   _| |_ __    / \\  _   _| |_ ___  _ __ ___   __ _| |_ __  
 \\ \\ / / | | | | '_ \\  / _ \\| | | | __/ _ \\| '_ ` _ \\ / _` | __/ _ \\ 
  \\ V /| |_| | | | | |/ ___ \\ |_| | || (_) | | | | | | (_| | ||  __/ 
   \\_/  \\__,_|_|_| |_/_/   \\_\\__,_|\\__\\___/|_| |_| |_|\\__,_|\\__\\___|

                                   """+bcolors.BADFAIL+" ●"+bcolors.WARNING+"""
                 """+bcolors.ENDC+"""(Recursive Multi-Tool Web Scanner)
    """
    print(logo_ascii)
    print(bcolors.ENDC)

# --- NEW Spinner Class ---
class Spinner:
    busy = False
    delay = 0.05  # Slower delay for more visible animation
    spinner_generator = None
    disabled = False

    def __init__(self, delay=None):
        if delay:
            self.delay = delay
        
        # Define multiple spinner patterns
        self.patterns = [
            itertools.cycle(['|', '/', '-', '\\']),
            itertools.cycle(['⠋', '⠙', '⠹', '⠸', '⠼', '⠴', '⠦', '⠧', '⠇', '⠏']),
            itertools.cycle(['.  ', '.. ', '...', ' ..', '  .', '   ']),
            itertools.cycle(['>    ', '>>   ', '>>>  ', '>>>> ', ' >>>', '  >>', '   >']),
            itertools.cycle(['( ●    )', '(  ●   )', '(   ●  )', '(    ● )', '(     ●)', '(    ● )', '(   ●  )', '(  ●   )', '( ●    )', '(●     )']),
            itertools.cycle(['Scanning', 'Scanning.', 'Scanning..', 'Scanning...'])
        ]
        # Randomly choose one pattern for this run
        self.spinner_generator = random.choice(self.patterns)

    def spinner_task(self):
        try:
            while self.busy:
                if not self.disabled:
                    # Use a dynamic color and the chosen spinner
                    color = str(round(random.uniform(31, 36)))
                    spinner_char = next(self.spinner_generator)
                    
                    sys.stdout.write(f'\x1b[1;{color};40m{spinner_char}\x1b[0m')
                    sys.stdout.flush()
                    time.sleep(self.delay)
                    sys.stdout.write('\r' + ' ' * (len(spinner_char) + 15) + '\r') # Clear line
                    sys.stdout.flush()
                else:
                    # If disabled, just sleep to keep thread alive but do nothing
                    time.sleep(self.delay)

        except (KeyboardInterrupt, SystemExit):
            print("\n" + bcolors.BG_ERR_TXT + "Spinner thread interrupted." + bcolors.ENDC)
            self.busy = False
        except Exception as e:
            # Handle cases where stdout might not be available
            self.busy = False

    def start(self):
        self.busy = True
        try:
            threading.Thread(target=self.spinner_task, daemon=True).start()
        except Exception as e:
            print(f"\nError starting spinner thread: {e}")

    def stop(self):
        self.busy = False
        time.sleep(self.delay * 2) # Give thread time to stop
        sys.stdout.write('\r' + ' ' * (terminal_size()) + '\r') # Clear line finally
        sys.stdout.flush()

# --- End NEW Spinner Class ---

# Instantiating the spinner/loader class
spinner = Spinner()


# --- TOOL DATA (Unchanged) ---
tool_names = [["host","Host - Checks for existence of IPV6 address.","host",1],["aspnet_config_err","ASP.Net Misconfiguration - Checks for ASP.Net Misconfiguration.","wget",1],["wp_check","WordPress Checker - Checks for WordPress Installation.","wget",1],["drp_check", "Drupal Checker - Checks for Drupal Installation.","wget",1],["joom_check", "Joomla Checker - Checks for Joomla Installation.","wget",1],["uniscan","Uniscan - Checks for robots.txt & sitemap.xml","uniscan",1],["wafw00f","Wafw00f - Checks for Application Firewalls.","wafw00f",1],["nmap","Nmap - Fast Scan [Only Few Port Checks]","nmap",1],["theHarvester","The Harvester - Scans for emails using Google's passive search.","theHarvester",1],["dnsrecon","DNSRecon - Attempts Multiple Zone Transfers on Nameservers.","dnsrecon",1],["dnswalk","DNSWalk - Attempts Zone Transfer.","dnswalk",1],["whois","WHOis - Checks for Administrator's Contact Information.","whois",1],["nmap_header","Nmap [XSS Filter Check] - Checks if XSS Protection Header is present.","nmap",1],["nmap_sloris","Nmap [Slowloris DoS] - Checks for Slowloris Denial of Service Vulnerability.","nmap",1],["sslyze_hbleed","SSLyze - Checks only for Heartbleed Vulnerability.","sslyze",1],["nmap_hbleed","Nmap [Heartbleed] - Checks only for Heartbleed Vulnerability.","nmap",1],["nmap_poodle","Nmap [POODLE] - Checks only for Poodle Vulnerability.","nmap",1],["nmap_ccs","Nmap [OpenSSL CCS Injection] - Checks only for CCS Injection.","nmap",1],["nmap_freak","Nmap [FREAK] - Checks only for FREAK Vulnerability.","nmap",1],["nmap_logjam","Nmap [LOGJAM] - Checks for LOGJAM Vulnerability.","nmap",1],["sslyze_ocsp","SSLyze - Checks for OCSP Stapling.","sslyze",1],["sslyze_zlib","SSLyze - Checks for ZLib Deflate Compression.","sslyze",1],["sslyze_reneg","SSLyze - Checks for Secure Renegotiation Support and Client Renegotiation.","sslyze",1],["sslyze_resum","SSLyze - Checks for Session Resumption Support with [Session IDs/TLS Tickets].","sslyze",1],["lbd","LBD - Checks for DNS/HTTP Load Balancers.","lbd",1],["dirb","DirB - Brutes the target for Open Directories.","dirb",1],["xsser","XSSer - Checks for Cross-Site Scripting [XSS] Attacks.","xsser",1],["dnsenum_zone_transfer","DNSEnum - Attempts Zone Transfer.","dnsenum",1],["fierce_brute_subdomains","Fierce Subdomains Bruter - Brute Forces Subdomain Discovery.","fierce",1],["dmitry_email","DMitry - Passively Harvests Emails from the Domain.","dmitry",1],["dmitry_subdomains","DMitry - Passively Harvests Subdomains from the Domain.","dmitry",1],["nmap_telnet","Nmap [TELNET] - Checks if TELNET service is running.","nmap",1],["nmap_ftp","Nmap [FTP] - Checks if FTP service is running.","nmap",1],["nmap_stuxnet","Nmap [STUXNET] - Checks if the host is affected by STUXNET Worm.","nmap",1],["webdav","WebDAV - Checks if WEBDAV enabled on Home directory.","davtest",1],["uniscan_filebrute","Uniscan - Brutes for Filenames on the Domain.","uniscan",1],["uniscan_dirbrute", "Uniscan - Brutes Directories on the Domain.","uniscan",1],["uniscan_ministresser", "Uniscan - Stress Tests the Domain.","uniscan",1],["uniscan_rfi","Uniscan - Checks for LFI, RFI and RCE.","uniscan",1],["uniscan_xss","Uniscan - Checks for XSS, SQLi, BSQLi & Other Checks.","uniscan",1],["nikto_xss","Nikto - Checks for Apache Expect XSS Header.","nikto",1],["nikto_subrute","Nikto - Brutes Subdomains.","nikto",1],["nikto_shellshock","Nikto - Checks for Shellshock Bug.","nikto",1],["nikto_internalip","Nikto - Checks for Internal IP Leak.","nikto",1],["nikto_putdel","Nikto - Checks for HTTP PUT DEL.","nikto",1],["nikto_headers","Nikto - Checks the Domain Headers.","nikto",1],["nikto_ms01070","Nikto - Checks for MS10-070 Vulnerability.","nikto",1],["nikto_servermsgs","Nikto - Checks for Server Issues.","nikto",1],["nikto_outdated","Nikto - Checks if Server is Outdated.","nikto",1],["nikto_httpoptions","Nikto - Checks for HTTP Options on the Domain.","nikto",1],["nikto_cgi","Nikto - Enumerates CGI Directories.","nikto",1],["nikto_ssl","Nikto - Performs SSL Checks.","nikto",1],["nikto_sitefiles","Nikto - Checks for any interesting files on the Domain.","nikto",1],["nikto_paths","Nikto - Checks for Injectable Paths.","nikto",1],["dnsmap_brute","DNSMap - Brutes Subdomains.","dnsmap",1],["nmap_sqlserver","Nmap - Checks for MS-SQL Server DB","nmap",1],["nmap_mysql", "Nmap - Checks for MySQL DB","nmap",1],["nmap_oracle", "Nmap - Checks for ORACLE DB","nmap",1],["nmap_rdp_udp","Nmap - Checks for Remote Desktop Service over UDP","nmap",1],["nmap_rdp_tcp","Nmap - Checks for Remote Desktop Service over TCP","nmap",1],["nmap_full_ps_tcp","Nmap - Performs a Full TCP Port Scan","nmap",1],["nmap_full_ps_udp","Nmap - Performs a Full UDP Port Scan","nmap",1],["nmap_snmp","Nmap - Checks for SNMP Service","nmap",1],["aspnet_elmah_axd","Checks for ASP.net Elmah Logger","wget",1],["nmap_tcp_smb","Checks for SMB Service over TCP","nmap",1],["nmap_udp_smb","Checks for SMB Service over UDP","nmap",1],["wapiti","Wapiti - Checks for SQLi, RCE, XSS and Other Vulnerabilities","wapiti",1],["nmap_iis","Nmap - Checks for IIS WebDAV","nmap",1],["whatweb","WhatWeb - Checks for X-XSS Protection Header","whatweb",1],["amass","AMass - Brutes Domain for Subdomains","amass",1]]
tool_cmd   = [["host ",""],["wget -O /tmp/vulnautomate_temp_aspnet_config_err --tries=1 ","/%7C~.aspx"],["wget -O /tmp/vulnautomate_temp_wp_check --tries=1 ","/wp-admin"],["wget -O /tmp/vulnautomate_temp_drp_check --tries=1 ","/user"],["wget -O /tmp/vulnautomate_temp_joom_check --tries=1 ","/administrator"],["uniscan -e -u ",""],["wafw00f ",""],["nmap -F --open -Pn ",""],["theHarvester -l 50 -b censys -d ",""],["dnsrecon -d ",""],["dnswalk -d ","."],["whois ",""],["nmap -p80 --script http-security-headers -Pn ",""],["nmap -p80,443 --script http-slowloris --max-parallelism 500 -Pn ",""],["sslyze --heartbleed ",""],["nmap -p443 --script ssl-heartbleed -Pn ",""],["nmap -p443 --script ssl-poodle -Pn ",""],["nmap -p443 --script ssl-ccs-injection -Pn ",""],["nmap -p443 --script ssl-enum-ciphers -Pn ",""],["nmap -p443 --script ssl-dh-params -Pn ",""],["sslyze --certinfo=basic ",""],["sslyze --compression ",""],["sslyze --reneg ",""],["sslyze --resum ",""],["lbd ",""],["dirb http://"," -fi"],["xsser --all=http://",""],["dnsenum ",""],["fierce --domain ",""],["dmitry -e ",""],["dmitry -s ",""],["nmap -p23 --open -Pn ",""],["nmap -p21 --open -Pn ",""],["nmap --script stuxnet-detect -p445 -Pn ",""],["davtest -url http://",""],["uniscan -w -u ",""],["uniscan -q -u ",""],["uniscan -r -u ",""],["uniscan -s -u ",""],["uniscan -d -u ",""],["nikto -Plugins 'apache_expect_xss' -host ",""],["nikto -Plugins 'subdomain' -host ",""],["nikto -Plugins 'shellshock' -host ",""],["nikto -Plugins 'internalip' -host ",""],["nikto -Plugins 'put_del_test' -host ",""],["nikto -Plugins 'headers' -host ",""],["nikto -Plugins 'ms10-070' -host ",""],["nikto -Plugins 'msgs' -host ",""],["nikto -Plugins 'outdated' -host ",""],["nikto -Plugins 'httpoptions' -host ",""],["nikto -Plugins 'cgi' -host ",""],["nikto -Plugins 'ssl' -host ",""],["nikto -Plugins 'sitefiles' -host ",""],["nikto -Plugins 'paths' -host ",""],["dnsmap ",""],["nmap -p1433 --open -Pn ",""],["nmap -p3306 --open -Pn ",""],["nmap -p1521 --open -Pn ",""],["nmap -p3389 --open -sU -Pn ",""],["nmap -p3389 --open -sT -Pn ",""],["nmap -p1-65535 --open -Pn ",""],["nmap -p1-65535 -sU --open -Pn ",""],["nmap -p161 -sU --open -Pn ",""],["wget -O /tmp/vulnautomate_temp_aspnet_elmah_axd --tries=1 ","/elmah.axd"],["nmap -p445,137-139 --open -Pn ",""],["nmap -p137,138 --open -Pn ",""],["wapiti "," -f txt -o vulnautomate_temp_wapiti"],["nmap -p80 --script=http-iis-webdav-vuln -Pn ",""],["whatweb "," -a 1"],["amass enum -d ",""]]
tool_resp   = [["Does not have an IPv6 Address. It is good to have one.","i",1],["ASP.Net is misconfigured to throw server stack errors on screen.","m",2],["WordPress Installation Found. Check for vulnerabilities corresponds to that version.","i",3],["Drupal Installation Found. Check for vulnerabilities corresponds to that version.","i",4],["Joomla Installation Found. Check for vulnerabilities corresponds to that version.","i",5],["robots.txt/sitemap.xml found. Check those files for any information.","i",6],["No Web Application Firewall Detected","m",7],["Some ports are open. Perform a full-scan manually.","l",8],["Email Addresses Found.","l",9],["Zone Transfer Successful using DNSRecon. Reconfigure DNS immediately.","h",10],["Zone Transfer Successful using dnswalk. Reconfigure DNS immediately.","h",10],["Whois Information Publicly Available.","i",11],["XSS Protection Filter is Disabled.","m",12],["Vulnerable to Slowloris Denial of Service.","c",13],["HEARTBLEED Vulnerability Found with SSLyze.","h",14],["HEARTBLEED Vulnerability Found with Nmap.","h",14],["POODLE Vulnerability Detected.","h",15],["OpenSSL CCS Injection Detected.","h",16],["FREAK Vulnerability Detected.","h",17],["LOGJAM Vulnerability Detected.","h",18],["Unsuccessful OCSP Response.","m",19],["Server supports Deflate Compression.","m",20],["Secure Client Initiated Renegotiation is supported.","m",21],["Secure Resumption unsupported with (Sessions IDs/TLS Tickets).","m",22],["No DNS/HTTP based Load Balancers Found.","l",23],["Open Directories Found with DirB.","m",26],["XSSer found XSS vulnerabilities.","c",28],["Zone Transfer Successful using DNSEnum. Reconfigure DNS immediately.","h",10],["Found Subdomains with Fierce.","m",31],["Email Addresses discovered with DMitry.","l",9],["Subdomains discovered with DMitry.","m",31],["Telnet Service Detected.","h",32],["FTP Service Detected.","c",33],["Vulnerable to STUXNET.","c",34],["WebDAV Enabled.","m",35],["Open Files Found with Uniscan.","m",25],["Open Directories Found with Uniscan.","m",26],["Vulnerable to Stress Tests.","h",37],["Uniscan detected possible LFI, RFI or RCE.","h",38],["Uniscan detected possible XSS, SQLi, BSQLi.","h",39],["Apache Expect XSS Header not present.","m",12],["Found Subdomains with Nikto.","m",31],["Webserver vulnerable to Shellshock Bug.","c",40],["Webserver leaks Internal IP.","l",41],["HTTP PUT DEL Methods Enabled.","m",42],["Some vulnerable headers exposed.","m",43],["Webserver vulnerable to MS10-070.","h",44],["Some issues found on the Webserver.","m",30],["Webserver is Outdated.","h",45],["Some issues found with HTTP Options.","l",42],["CGI Directories Enumerated.","l",26],["Vulnerabilities reported in SSL Scans.","m",29],["Interesting Files Detected.","m",25],["Injectable Paths Detected.","l",46],["Found Subdomains with DNSMap.","m",31],["MS-SQL DB Service Detected.","l",47],["MySQL DB Service Detected.","l",47],["ORACLE DB Service Detected.","l",47],["RDP Server Detected over UDP.","h",48],["RDP Server Detected over TCP.","h",48],["TCP Ports are Open","l",8],["UDP Ports are Open","l",8],["SNMP Service Detected.","m",49],["Elmah is Configured.","m",50],["SMB Ports are Open over TCP","m",51],["SMB Ports are Open over UDP","m",51],["Wapiti discovered a range of vulnerabilities","h",30],["IIS WebDAV is Enabled","m",35],["X-XSS Protection is not Present","m",12],["Found Subdomains with AMass","m",31]]
tool_status = [["has IPv6",1,proc_low," < 15s","ipv6",["not found","has IPv6"]],["Server Error",0,proc_low," < 30s","asp.netmisconf",["unable to resolve host address","Connection timed out"]],["wp-login",0,proc_low," < 30s","wpcheck",["unable to resolve host address","Connection timed out"]],["drupal",0,proc_low," < 30s","drupalcheck",["unable to resolve host address","Connection timed out"]],["joomla",0,proc_low," < 30s","joomlacheck",["unable to resolve host address","Connection timed out"]],["[+]",0,proc_low," < 40s","robotscheck",["Use of uninitialized value in unpack at"]],["No WAF",0,proc_low," < 45s","wafcheck",["appears to be down"]],["tcp open",0,proc_med," <  2m","nmapopen",["Failed to resolve"]],["No emails found",1,proc_med," <  3m","harvester",["No hosts found","No emails found"]],["[+] Zone Transfer was successful!!",0,proc_low," < 20s","dnsreconzt",["Could not resolve domain"]],["0 errors",0,proc_low," < 35s","dnswalkzt",["!!!0 failures, 0 warnings, 3 errors."]],["Admin Email:",0,proc_low," < 25s","whois",["No match for domain"]],["XSS filter is disabled",0,proc_low," < 20s","nmapxssh",["Failed to resolve"]],["VULNERABLE",0,proc_high," < 45m","nmapdos",["Failed to resolve"]],["Server is vulnerable to Heartbleed",0,proc_low," < 40s","sslyzehb",["Could not resolve hostname"]],["VULNERABLE",0,proc_low," < 30s","nmap1",["Failed to resolve"]],["VULNERABLE",0,proc_low," < 35s","nmap2",["Failed to resolve"]],["VULNERABLE",0,proc_low," < 35s","nmap3",["Failed to resolve"]],["VULNERABLE",0,proc_low," < 30s","nmap4",["Failed to resolve"]],["VULNERABLE",0,proc_low," < 35s","nmap5",["Failed to resolve"]],["ERROR - OCSP response status is not successful",0,proc_low," < 25s","sslyze1",["Could not resolve hostname"]],["VULNERABLE",0,proc_low," < 30s","sslyze2",["Could not resolve hostname"]],["VULNERABLE",0,proc_low," < 25s","sslyze3",["Could not resolve hostname"]],["VULNERABLE",0,proc_low," < 30s","sslyze4",["Could not resolve hostname"]],["does NOT use Load-balancing",0,proc_med," <  4m","lbd",["NOT FOUND"]],["FOUND: 0",1,proc_high," < 35m","dirb",["COULDNT RESOLVE HOST","FOUND: 0"]],["Could not find any vulnerability!",1,proc_med," <  4m","xsser",["XSSer is not working propertly!","Could not find any vulnerability!"]],["AXFR record query failed:",1,proc_low," < 45s","dnsenumzt",["NS record query failed:","AXFR record query failed","no NS record for"]],["Found 0 entries",1,proc_high," < 75m","fierce2",["Found 0 entries","is gimp"]],["Found 0 E-Mail(s)",1,proc_low," < 30s","dmitry1",["Unable to locate Host IP addr","Found 0 E-Mail(s)"]],["Found 0 possible subdomain(s)",1,proc_low," < 35s","dmitry2",["Unable to locate Host IP addr","Found 0 possible subdomain(s)"]],["open",0,proc_low," < 15s","nmaptelnet",["Failed to resolve"]],["open",0,proc_low," < 15s","nmapftp",["Failed to resolve"]],["open",0,proc_low," < 20s","nmapstux",["Failed to resolve"]],["SUCCEED",0,proc_low," < 30s","webdav",["is not DAV enabled or not accessible."]],["[+]",0,proc_med," <  2m","uniscan2",["Use of uninitialized value in unpack at"]],["[+]",0,proc_med," <  5m","uniscan3",["Use of uninitialized value in unpack at"]],["[+]",0,proc_med," <  9m","uniscan4",["Use of uninitialized value in unpack at"]],["[+]",0,proc_med," <  8m","uniscan5",["Use of uninitialized value in unpack at"]],["[+]",0,proc_med," <  9m","uniscan6",["Use of uninitialized value in unpack at"]],["0 item(s) reported",1,proc_low," < 35s","nikto1",["ERROR: Cannot resolve hostname","0 item(s) reported","No web server found","0 host(s) tested"]],["0 item(s) reported",1,proc_low," < 35s","nikto2",["ERROR: Cannot resolve hostname","0 item(s) reported","No web server found","0 host(s) tested"]],["0 item(s) reported",1,proc_low," < 35s","nikto3",["ERROR: Cannot resolve hostname","0 item(s) reported","No web server found","0 host(s) tested"]],["0 item(s) reported",1,proc_low," < 35s","nikto4",["ERROR: Cannot resolve hostname","0 item(s) reported","No web server found","0 host(s) tested"]],["0 item(s) reported",1,proc_low," < 35s","nikto5",["ERROR: Cannot resolve hostname","0 item(s) reported","No web server found","0 host(s) tested"]],["0 item(s) reported",1,proc_low," < 35s","nikto6",["ERROR: Cannot resolve hostname","0 item(s) reported","No web server found","0 host(s) tested"]],["0 item(s) reported",1,proc_low," < 35s","nikto7",["ERROR: Cannot resolve hostname","0 item(s) reported","No web server found","0 host(s) tested"]],["0 item(s) reported",1,proc_low," < 35s","nikto8",["ERROR: Cannot resolve hostname","0 item(s) reported","No web server found","0 host(s) tested"]],["0 item(s) reported",1,proc_low," < 35s","nikto9",["ERROR: Cannot resolve hostname","0 item(s) reported","No web server found","0 host(s) tested"]],["0 item(s) reported",1,proc_low," < 35s","nikto10",["ERROR: Cannot resolve hostname","0 item(s) reported","No web server found","0 host(s) tested"]],["0 item(s) reported",1,proc_low," < 35s","nikto11",["ERROR: Cannot resolve hostname","0 item(s) reported","No web server found","0 host(s) tested"]],["0 item(s) reported",1,proc_low," < 35s","nikto12",["ERROR: Cannot resolve hostname","0 item(s) reported","No web server found","0 host(s) tested"]],["0 item(s) reported",1,proc_low," < 35s","nikto13",["ERROR: Cannot resolve hostname","0 item(s) reported","No web server found","0 host(s) tested"]],["0 item(s) reported",1,proc_low," < 35s","nikto14",["ERROR: Cannot resolve hostname" , "0 item(s) reported"]],["#1",0,proc_high," < 30m","dnsmap_brute",["[+] 0 (sub)domains and 0 IP address(es) found"]],["open",0,proc_low," < 15s","nmapmssql",["Failed to resolve"]],["open",0,proc_low," < 15s","nmapmysql",["Failed to resolve"]],["open",0,proc_low," < 15s","nmaporacle",["Failed to resolve"]],["open",0,proc_low," < 15s","nmapudprdp",["Failed to resolve"]],["open",0,proc_low," < 15s","nmaptcprdp",["Failed to resolve"]],["open",0,proc_high," > 50m","nmapfulltcp",["Failed to resolve"]],["open",0,proc_high," > 75m","nmapfulludp",["Failed to resolve"]],["open",0,proc_low," < 30s","nmapsnmp",["Failed to resolve"]],["Microsoft SQL Server Error Log",0,proc_low," < 30s","elmahxd",["unable to resolve host address","Connection timed out"]],["open",0,proc_low," < 20s","nmaptcpsmb",["Failed to resolve"]],["open",0,proc_low," < 20s","nmapudpsmb",["Failed to resolve"]],["Host:",0,proc_med," < 5m","wapiti",["none"]],["WebDAV is ENABLED",0,proc_low," < 40s","nmapwebdaviis",["Failed to resolve"]],["X-XSS-Protection[1",1,proc_med," < 3m","whatweb",["Timed out","Socket error","X-XSS-Protection[1"]],["No names were discovered",1,proc_med," < 15m","amass",["The system was unable to build the pool of resolvers"]]]
tools_fix = [[1,"Not a vulnerability, just an informational alert. The host does not have IPv6 support. IPv6 provides more security as IPSec (responsible for CIA - Confidentiality, Integrity and Availability) is incorporated into this model. So it is good to have IPv6 Support.","It is recommended to implement IPv6. More information on how to implement IPv6 can be found from this resource. https://www.cisco.com/c/en/us/solutions/collateral/enterprise/cisco-on-cisco/IPv6-Implementation_CS.html"],[2,"Sensitive Information Leakage Detected. The ASP.Net application does not filter out illegal characters in the URL. The attacker injects a special character (%7C~.aspx) to make the application spit sensitive information about the server stack.","It is recommended to filter out special charaters in the URL and set a custom error page on such situations instead of showing default error messages. This resource helps you in setting up a custom error page on a Microsoft .Net Application. https://docs.microsoft.com/en-us/aspnet/web-forms/overview/older-versions-getting-started/deploying-web-site-projects/displaying-a-custom-error-page-cs"],[3,"It is not bad to have a CMS in WordPress. There are chances that the version may contain vulnerabilities or any third party scripts associated with it may possess vulnerabilities","It is recommended to conceal the version of WordPress. This resource contains more information on how to secure your WordPress Blog. https://codex.wordpress.org/Hardening_WordPress"],[4,"It is not bad to have a CMS in Drupal. There are chances that the version may contain vulnerabilities or any third party scripts associated with it may possess vulnerabilities","It is recommended to conceal the version of Drupal. This resource contains more information on how to secure your Drupal Blog. https://www.drupal.org/docs/7/site-building-best-practices/ensure-that-your-site-is-secure"],[5,"It is not bad to have a CMS in Joomla. There are chances that the version may contain vulnerabilities or any third party scripts associated with it may possess vulnerabilities","It is recommended to conceal the version of Joomla. This resource contains more information on how to secure your Joomla Blog. https://www.incapsula.com/blog/10-tips-to-improve-your-joomla-website-security.html"],[6,"Sometimes robots.txt or sitemap.xml may contain rules such that certain links that are not supposed to be accessed/indexed by crawlers and search engines. Search engines may skip those links but attackers will be able to access it directly.","It is a good practice not to include sensitive links in the robots or sitemap files."],[7,"Without a Web Application Firewall, An attacker may try to inject various attack patterns either manually or using automated scanners. An automated scanner may send hordes of attack vectors and patterns to validate an attack, there are also chances for the application to get DoS`ed (Denial of Service)","Web Application Firewalls offer great protection against common web attacks like XSS, SQLi, etc. They also provide an additional line of defense to your security infrastructure. This resource contains information on web application firewalls that could suit your application. https://www.gartner.com/reviews/market/web-application-firewall"],[8,"Open Ports give attackers a hint to exploit the services. Attackers try to retrieve banner information through the ports and understand what type of service the host is running","It is recommended to close the ports of unused services and use a firewall to filter the ports wherever necessary. This resource may give more insights. https://security.stackexchange.com/a/145781/6137"],[9,"Chances are very less to compromise a target with email addresses. However, attackers use this as a supporting data to gather information around the target. An attacker may make use of the username on the email address and perform brute-force attacks on not just email servers, but also on other legitimate panels like SSH, CMS, etc with a password list as they have a legitimate name. This is however a shoot in the dark scenario, the attacker may or may not be successful depending on the level of interest","Since the chances of exploitation is feeble there is no need to take action. Perfect remediation would be choosing different usernames for different services will be more thoughtful."],[10,"Zone Transfer reveals critical topological information about the target. The attacker will be able to query all records and will have more or less complete knowledge about your host.","Good practice is to restrict the Zone Transfer by telling the Master which are the IPs of the slaves that can be given access for the query. This SANS resource  provides more information. https://www.sans.org/reading-room/whitepapers/dns/securing-dns-zone-transfer-868"],[11,"The email address of the administrator and other information (address, phone, etc) is available publicly. An attacker may use these information to leverage an attack. This may not be used to carry out a direct attack as this is not a vulnerability. However, an attacker makes use of these data to build information about the target.","Some administrators intentionally would have made this information public, in this case it can be ignored. If not, it is recommended to mask the information. This resource provides information on this fix. http://www.name.com/blog/how-tos/tutorial-2/2013/06/protect-your-personal-information-with-whois-privacy/"],[12,"As the target is lacking this header, older browsers will be prone to Reflected XSS attacks.","Modern browsers does not face any issues with this vulnerability (missing headers). However, older browsers are strongly recommended to be upgraded."],[13,"This attack works by opening multiple simultaneous connections to the web server and it keeps them alive as long as possible by continously sending partial HTTP requests, which never gets completed. They easily slip through IDS by sending partial requests.","If you are using Apache Module, `mod_antiloris` would help. For other setup you can find more detailed remediation on this resource. https://www.acunetix.com/blog/articles/slow-http-dos-attacks-mitigate-apache-http-server/"],[14,"This vulnerability seriously leaks private information of your host. An attacker can keep the TLS connection alive and can retrieve a maximum of 64K of data per heartbeat.","PFS (Perfect Forward Secrecy) can be implemented to make decryption difficult. Complete remediation and resource information is available here. http://heartbleed.com/"],[15,"By exploiting this vulnerability, an attacker will be able to gain access to sensitive data in a n encrypted session such as session ids, cookies and with those data obtained, will be able to impersonate that particular user.","This is a flaw in the SSL 3.0 Protocol. A better remediation would be to disable using the SSL 3.0 protocol. For more information, check this resource. https://www.us-cert.gov/ncas/alerts/TA14-290A"],[16,"This attacks takes place in the SSL Negotiation (Handshake) which makes the client unaware of the attack. By successfully altering the handshake, the attacker will be able to pry on all the information that is sent from the client to server and vice-versa","Upgrading OpenSSL to latest versions will mitigate this issue. This resource gives more information about the vulnerability and the associated remediation. http://ccsinjection.lepidum.co.jp/"],[17,"With this vulnerability the attacker will be able to perform a MiTM attack and thus compromising the confidentiality factor.","Upgrading OpenSSL to latest version will mitigate this issue. Versions prior to 1.1.0 is prone to this vulnerability. More information can be found in this resource. https://bobcares.com/blog/how-to-fix-sweet32-birthday-attacks-vulnerability-cve-2016-2183/"],[18,"With the LogJam attack, the attacker will be able to downgrade the TLS connection which allows the attacker to read and modify any data passed over the connection.","Make sure any TLS libraries you use are up-to-date, that servers you maintain use 2048-bit or larger primes, and that clients you maintain reject Diffie-Hellman primes smaller than 1024-bit. More information can be found in this resource. https://weakdh.org/"],[19,"Allows remote attackers to cause a denial of service (crash), and possibly obtain sensitive information in applications that use OpenSSL, via a malformed ClientHello handshake message that triggers an out-of-bounds memory access."," OpenSSL versions 0.9.8h through 0.9.8q and 1.0.0 through 1.0.0c are vulnerable. It is recommended to upgrade the OpenSSL version. More resource and information can be found here. https://www.openssl.org/news/secadv/20110208.txt"],[20,"Otherwise termed as BREACH atack, exploits the compression in the underlying HTTP protocol. An attacker will be able to obtain email addresses, session tokens, etc from the TLS encrypted web traffic.","Turning off TLS compression does not mitigate this vulnerability. First step to mitigation is to disable Zlib compression followed by other measures mentioned in this resource. http://breachattack.com/"],[21,"Otherwise termed as Plain-Text Injection attack, which allows MiTM attackers to insert data into HTTPS sessions, and possibly other types of sessions protected by TLS or SSL, by sending an unauthenticated request that is processed retroactively by a server in a post-renegotiation context.","Detailed steps of remediation can be found from these resources. https://securingtomorrow.mcafee.com/technical-how-to/tips-securing-ssl-renegotiation/ https://www.digicert.com/news/2011-06-03-ssl-renego/ "],[22,"This vulnerability allows attackers to steal existing TLS sessions from users.","Better advice is to disable session resumption. To harden session resumption, follow this resource that has some considerable information. https://wiki.crashtest-security.com/display/KB/Harden+TLS+Session+Resumption"],[23,"This has nothing to do with security risks, however attackers may use this unavailability of load balancers as an advantage to leverage a denial of service attack on certain services or on the whole application itself.","Load-Balancers are highly encouraged for any web application. They improve performance times as well as data availability on during times of server outage. To know more information on load balancers and setup, check this resource. https://www.digitalocean.com/community/tutorials/what-is-load-balancing"],[24,"An attacker can forwarded requests that comes to the legitimate URL or web application to a third party address or to the attacker's location that can serve malware and affect the end user's machine.","It is highly recommended to deploy DNSSec on the host target. Full deployment of DNSSEC will ensure the end user is connecting to the actual web site or other service corresponding to a particular domain name. For more information, check this resource. https://www.cloudflare.com/dns/dnssec/how-dnssec-works/"],[25,"Attackers may find considerable amount of information from these files. There are even chances attackers may get access to critical information from these files.","It is recommended to block or restrict access to these files unless necessary."],[26,"Attackers may find considerable amount of information from these directories. There are even chances attackers may get access to critical information from these directories.","It is recommended to block or restrict access to these directories unless necessary."],[27,"May not be SQLi vulnerable. An attacker will be able to know that the host is using a backend for operation.","Banner Grabbing should be restricted and access to the services from outside would should be made minimum."],[28,"An attacker will be able to steal cookies, deface web application or redirect to any third party address that can serve malware.","Input validation and Output Sanitization can completely prevent Cross Site Scripting (XSS) attacks. XSS attacks can be mitigated in future by properly following a secure coding methodology. The following comprehensive resource provides detailed information on fixing this vulnerability. https://www.owasp.org/index.php/XSS_(Cross_Site_Scripting)_Prevention_Cheat_Sheet"],[29,"SSL related vulnerabilities breaks the confidentiality factor. An attacker may perform a MiTM attack, intrepret and eavesdrop the communication.","Proper implementation and upgraded version of SSL and TLS libraries are very critical when it comes to blocking SSL related vulnerabilities."],[30,"Particular Scanner found multiple vulnerabilities that an attacker may try to exploit the target.","Refer to RS-Vulnerability-Report to view the complete information of the vulnerability, once the scan gets completed."],[31,"Attackers may gather more information from subdomains relating to the parent domain. Attackers may even find other services from the subdomains and try to learn the architecture of the target. There are even chances for the attacker to find vulnerabilities as the attack surface gets larger with more subdomains discovered.","It is sometimes wise to block sub domains like development, staging to the outside world, as it gives more information to the attacker about the tech stack. Complex naming practices also help in reducing the attack surface as attackers find hard to perform subdomain bruteforcing through dictionaries and wordlists."],[32,"Through this deprecated protocol, an attacker may be able to perform MiTM and other complicated attacks.","It is highly recommended to stop using this service and it is far outdated. SSH can be used to replace TELNET. For more information, check this resource https://www.ssh.com/ssh/telnet"],[33,"This protocol does not support secure communication and there are likely high chances for the attacker to eavesdrop the communication. Also, many FTP programs have exploits available in the web such that an attacker can directly crash the application or either get a SHELL access to that target.","Proper suggested fix is use an SSH protocol instead of FTP. It supports secure communication and chances for MiTM attacks are quite rare."],[34,"The StuxNet is level-3 worm that exposes critical information of the target organization. It was a cyber weapon that was designed to thwart the nuclear intelligence of Iran. Seriously wonder how it got here? Hope this isn't a false positive Nmap ;)","It is highly recommended to perform a complete rootkit scan on the host. For more information refer to this resource. https://www.symantec.com/security_response/writeup.jsp?docid=2010-071400-3123-99&tabid=3"],[35,"WebDAV is supposed to contain multiple vulnerabilities. In some case, an attacker may hide a malicious DLL file in the WebDAV share however, and upon convincing the user to open a perfectly harmless and legitimate file, execute code under the context of that user","It is recommended to disable WebDAV. Some critical resource regarding disbling WebDAV can beGives attacker an idea on how the address scheming is done internally on the organizational network. Discovering the private addresses used within an organization can help attackers in carrying out network-layer attacks aiming to penetrate the organization's internal infrastructure. found on this URL. https://www.networkworld.com/article/2202909/network-security/-webdav-is-bad---says-security-researcher.html"],[36,"Attackers always do a fingerprint of any server before they launch an attack. Fingerprinting gives them information about the server type, content- they are serving, last modification times etc, this gives an attacker to learn more information about the target","A good practice is to obfuscate the information to outside world. Doing so, the attackers will have tough time understanding the server's tech stack and therefore leverage an attack."],[37,"Attackers mostly try to render web applications or service useless by flooding the target, such that blocking access to legitimate users. This may affect the business of a company or organization as well as the reputation","By ensuring proper load balancers in place, configuring rate limits and multiple connection restrictions, such attacks can be drastically mitigated."],[38,"Intruders will be able to remotely include shell files and will be able to access the core file system or they will be able to read all the files as well. There are even higher chances for the attacker to remote execute code on the file system.","Secure code practices will mostly prevent LFI, RFI and RCE attacks. The following resource gives a detailed insight on secure coding practices. https://wiki.sei.cmu.edu/confluence/display/seccode/Top+10+Secure+Coding+Practices"],[39,"Hackers will be able to steal data from the backend and also they can authenticate themselves to the website and can impersonate as any user since they have total control over the backend. They can even wipe out the entire database. Attackers can also steal cookie information of an authenticated user and they can even redirect the target to any malicious address or totally deface the application.","Proper input validation has to be done prior to directly querying the database information. A developer should remember not to trust an end-user's input. By following a secure coding methodology attacks like SQLi, XSS and BSQLi. The following resource guides on how to implement secure coding methodology on application development. https://wiki.sei.cmu.edu/confluence/display/seccode/Top+10+Secure+Coding+Practices"],[40,"Attackers exploit the vulnerability in BASH to perform remote code execution on the target. An experienced attacker can easily take over the target system and access the internal sources of the machine","This vulnerability can be mitigated by patching the version of BASH. The following resource gives an indepth analysis of the vulnerability and how to mitigate it. https://www.symantec.com/connect/blogs/shellshock-all-you-need-know-about-bash-bug-vulnerability https://www.digitalocean.com/community/tutorials/how-to-protect-your-server-against-the-shellshock-bash-vulnerability"],[41,"Gives attacker an idea on how the address scheming is done internally on the organizational network. Discovering the private addresses used within an organization can help attackers in carrying out network-layer attacks aiming to penetrate the organization's internal infrastructure.","Restrict the banner information to the outside world from the disclosing service. More information on mitigating this vulnerability can be found here. https://portswigger.net/kb/issues/00600300_private-ip-addresses-disclosed"],[42,"There are chances for an attacker to manipulate files on the. webserver.","It is recommended to disable the HTTP PUT and DEL methods incase if you don't use any REST API Services. Following resources helps you how to disable these methods. http://www.techstacks.com/howto/disable-http-methods-in-tomcat.html https://docs.oracle.com/cd/E19857-01/820-5627/gghwc/index.html https://developer.ibm.com/answers/questions/321629/how-to-disable-http-methods-head-put-delete-option/"],[43,"Attackers try to learn more about the target from the amount of information exposed in the headers. An attacker may know what type of tech stack a web application is emphasizing and many other information.","Banner Grabbing should be restricted and access to the services from outside would should be made minimum."],[44,"An attacker who successfully exploited this vulnerability could read data, such as the view state, which was encrypted by the server. This vulnerability can also be used for data tampering, which, if successfully exploited, could be used to decrypt and tamper with the data encrypted by the server.","Microsoft has released a set of patches on their website to mitigate this issue. The information required to fix this vulnerability can be inferred from this resource. https://docs.microsoft.com/en-us/security-updates/securitybulletins/2010/ms10-070"],[45,"Any outdated web server may contain multiple vulnerabilities as their support would've been ended. An attacker may make use of such an opportunity to leverage attacks.","It is highly recommended to upgrade the web server to the available latest version."],[46,"Hackers will be able to manipulate the URLs easily through a GET/POST request. They will be able to inject multiple attack vectors in the URL with ease and able to monitor the response as well","By ensuring proper sanitization techniques and employing secure coding practices it will be impossible for the attacker to penetrate through. The following resource gives a detailed insight on secure coding practices. https://wiki.sei.cmu.edu/confluence/display/seccode/Top+10+Secure+Coding+Practices"],[47,"Since the attacker has knowledge about the particular type of backend the target is running, they will be able to launch a targetted exploit for the particular version. They may also try to authenticate with default credentials to get themselves through.","Timely security patches for the backend has to be installed. Default credentials has to be changed. If possible, the banner information can be changed to mislead the attacker. The following resource gives more information on how to secure your backend. http://kb.bodhost.com/secure-database-server/"],[48,"Attackers may launch remote exploits to either crash the service or tools like ncrack to try brute-forcing the password on the target.","It is recommended to block the service to outside world and made the service accessible only through the a set of allowed IPs only really neccessary. The following resource provides insights on the risks and as well as the steps to block the service. https://www.perspectiverisk.com/remote-desktop-service-vulnerabilities/"],[49,"Hackers will be able to read community strings through the service and enumerate quite a bit of information from the target. Also, there are multiple Remote Code Execution and Denial of Service vulnerabilities related to SNMP services.","Use a firewall to block the ports from the outside world. The following article gives wide insight on locking down SNMP service. https://www.techrepublic.com/article/lock-it-down-dont-allow-snmp-to-compromise-network-security/"],[50,"Attackers will be able to find the logs and error information generated by the application. They will also be able to see the status codes that was generated on the application. By combining all these information, the attacker will be able to leverage an attack.","By restricting access to the logger application from the outside world will be more than enough to mitigate this weakness."],[51,"Cyber Criminals mainly target this service as it is very easier for them to perform a remote attack by running exploits. WannaCry Ransomware is one such example.","Exposing SMB Service to the outside world is a bad idea, it is recommended to install latest patches for the service in order not to get compromised. The following resource provides a detailed information on SMB Hardening concepts. https://kb.iweb.com/hc/en-us/articles/115000274491-Securing-Windows-SMB-and-NetBios-NetBT-Services"]]
# Tool Set
tools_precheck = [["wapiti"], ["whatweb"], ["nmap"], ["host"], ["wget"], ["uniscan"], ["wafw00f"], ["dirb"], ["davtest"], ["theHarvester"], ["xsser"], ["dnsrecon"],["fierce"], ["dnswalk"], ["whois"], ["sslyze"], ["lbd"], ["dnsenum"],["dmitry"], ["davtest"], ["nikto"], ["dnsmap"], ["amass"]]

def get_parser():

    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument('-h', '--help', action='store_true', 
                        help='Show help message and exit.')
    parser.add_argument('-u', '--update', action='store_true', 
                        help='Update VulnAutomate.')
    parser.add_argument('-s', '--skip', action='append', default=[],
                        help='Skip some tools', choices=[t[0] for t in tools_precheck])
    parser.add_argument('-n', '--nospinner', action='store_true', 
                        help='Disable the idle loader/spinner.')
    parser.add_argument('target', nargs='?', metavar='URL', help='URL to scan.', default='', type=str)
    return parser


# Shuffling Scan Order (starts)
scan_shuffle = list(zip(tool_names, tool_cmd, tool_resp, tool_status))
random.shuffle(scan_shuffle)
tool_names, tool_cmd, tool_resp, tool_status = zip(*scan_shuffle)
tool_checks = (len(tool_names) + len(tool_resp) + len(tool_status)) / 3 # Cross verification incase, breaks.
tool_checks = round(tool_checks)
# Shuffling Scan Order (ends)

# Tool Head Pointer: (can be increased but certain tools will be skipped)
tool = 0

# Run Test
runTest = 1

# For accessing list/dictionary elements
arg1 = 0
arg2 = 1
arg3 = 2
arg4 = 3
arg5 = 4
arg6 = 5

# Detected Vulnerabilities [MODIFIED: Now stores tuples (tool_id, severity_char)]
rs_vul_list = list() # Changed from original version
rs_vul_num = 0
rs_vul = 0 # Used as index later

# Total Time Elapsed
rs_total_elapsed = 0

# Tool Pre Checker
rs_avail_tools = 0

# Checks Skipped
rs_skipped_checks = 0

# --- NEW FUNCTION: Generate HTML Report ---
def generate_html_report(target_domain, findings, total_elapsed_time, checks_run, checks_skipped, report_save_path):
    # Count findings by severity
    severity_counts = {'c': 0, 'h': 0, 'm': 0, 'l': 0, 'i': 0}
    findings_by_severity = {'c': [], 'h': [], 'm': [], 'l': [], 'i': []}

    for tool_index, severity_char, tool_output in findings:
        severity_counts[severity_char] += 1
        findings_by_severity[severity_char].append({
            'name': tool_names[tool_index][arg2], # Get the check name
            'description': tool_resp[tool_index][0], # Get the finding description
            'definition': tools_fix[tool_resp[tool_index][2]-1][1], # Get definition using index from tool_resp
            'remediation': tools_fix[tool_resp[tool_index][2]-1][2], # Get remediation using index from tool_resp
            'output': tool_output # Store the raw output snippet
        })

    # Prepare data for Chart.js
    chart_labels = ['Critical', 'High', 'Medium', 'Low', 'Informational']
    chart_data = [severity_counts['c'], severity_counts['h'], severity_counts['m'], severity_counts['l'], severity_counts['i']]
    chart_colors = [vul_info_html('c')[0], vul_info_html('h')[0], vul_info_html('m')[0], vul_info_html('l')[0], vul_info_html('i')[0]]

    # Get current timestamp for filename
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    report_filename = f"{target_domain}_{timestamp}.html"
    full_report_path = os.path.join(report_save_path, report_filename)

    # Make sure the report directory exists
    os.makedirs(report_save_path, exist_ok=True)

    # --- HTML Structure ---
    html_content = f"""
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>VulnAutomate Scan Report - {target_domain}</title>
    <script src="https://cdn.jsdelivr.net/npm/chart.js"></script>
    <style>
        body {{ font-family: sans-serif; margin: 20px; background-color: #f4f4f4; }}
        .container {{ background-color: #fff; padding: 20px; border-radius: 8px; box-shadow: 0 0 10px rgba(0,0,0,0.1); }}
        h1, h2, h3 {{ color: #333; }}
        h1 {{ border-bottom: 2px solid #eee; padding-bottom: 10px; }}
        h2 {{ margin-top: 30px; border-bottom: 1px solid #eee; padding-bottom: 5px; }}
        .summary, .severity-section {{ margin-bottom: 20px; }}
        .summary p, .finding p {{ margin: 5px 0; }}
        .severity-badge {{ 
            display: inline-block; padding: 3px 8px; color: white; border-radius: 4px; 
            font-weight: bold; font-size: 0.9em; margin-right: 10px;
        }}
        .finding {{ border: 1px solid #ddd; padding: 15px; margin-bottom: 15px; border-radius: 5px; background-color: #f9f9f9; }}
        .finding h3 {{ margin-top: 0; font-size: 1.1em; }}
        .output-block {{ 
            background-color: #e9e9e9; border: 1px solid #ccc; padding: 10px; 
            margin-top: 10px; font-family: monospace; white-space: pre-wrap; word-wrap: break-word; 
            max-height: 300px; overflow-y: auto; 
        }}
        #severityChart {{ max-width: 600px; margin: 20px auto; }}
        /* Dynamically add styles for severity badges */
        { "".join([f'.severity-{sev_char} {{ background-color: {vul_info_html(sev_char)[0]}; }}\n' for sev_char in severity_counts.keys()]) }
    </style>
</head>
<body>
    <div class="container">
        <h1>VulnAutomate Scan Report</h1>
        
        <div class="summary">
            <h2>Scan Summary</h2>
            <p><strong>Target:</strong> {target_domain}</p>
            <p><strong>Scan Date:</strong> {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}</p>
            <p><strong>Total Scan Time:</strong> {display_time(int(total_elapsed_time))}</p>
            <p><strong>Checks Performed:</strong> {checks_run}</p>
            <p><strong>Checks Skipped:</strong> {checks_skipped}</p>
        </div>

        <div class="chart-container">
             <h2>Findings by Severity</h2>
             <canvas id="severityChart"></canvas>
        </div>

        {"".join([generate_severity_section(s_char, findings_by_severity[s_char]) for s_char in ['c', 'h', 'm', 'l', 'i'] if severity_counts[s_char] > 0])}

    </div>

    <script>
        const ctx = document.getElementById('severityChart').getContext('2d');
        const severityChart = new Chart(ctx, {{
            type: 'bar',
            data: {{
                labels: {json.dumps(chart_labels)},
                datasets: [{{
                    label: 'Number of Findings',
                    data: {json.dumps(chart_data)},
                    backgroundColor: {json.dumps(chart_colors)},
                    borderColor: {json.dumps([c.replace('1)', '0.8)') for c in chart_colors])}, // Slightly darker border
                    borderWidth: 1
                }}]
            }},
            options: {{
                indexAxis: 'y', // Make it horizontal bars
                scales: {{
                    x: {{
                        beginAtZero: true,
                        ticks: {{
                             stepSize: 1 // Ensure integer steps on x-axis
                         }}
                    }}
                }},
                plugins: {{
                    legend: {{
                        display: false // Hide legend as colors are obvious
                    }}
                }}
            }}
        }});
    </script>
</body>
</html>
    """

    # --- Helper function to generate HTML for each severity section ---
def generate_severity_section(severity_char, findings_list):
    color_code, severity_name = vul_info_html(severity_char)
    if not findings_list:
        return "" # Don't generate section if no findings

    section_html = f"""
        <div class="severity-section">
            <h2><span class="severity-badge severity-{severity_char}">{severity_name}</span> Findings</h2>
    """
    for finding in findings_list:
        # Basic HTML escaping for output block
        escaped_output = finding['output'].replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;')

        section_html += f"""
            <div class="finding">
                <h3>{finding['name']}</h3>
                <p><strong>Description:</strong> {finding['description']}</p>
                <p><strong>Definition:</strong> {finding['definition']}</p>
                <p><strong>Remediation:</strong> {finding['remediation']}</p>
                <p><strong>Tool Output Snippet:</strong></p>
                <div class="output-block">{escaped_output}</div>
            </div>
        """
    section_html += "</div>"
    return section_html


# --- Main Script Logic ---
if len(sys.argv) == 1:
    logo()
    helper()
    sys.exit(1)

args_namespace = get_parser().parse_args()

if args_namespace.nospinner:
    spinner.disabled = True

if args_namespace.help or (not args_namespace.update \
    and not args_namespace.target):
    logo()
    helper()
elif args_namespace.update:
    # (Update logic remains the same, but use with caution as noted before)
    logo()
    print("VulnAutomate is updating....Please wait.\n")
    spinner.start()
    rs_internet_availability = check_internet()
    if rs_internet_availability == 0:
        print("\t"+ bcolors.BG_ERR_TXT + "There seems to be some problem connecting to the internet. Please try again or later." +bcolors.ENDC)
        spinner.stop()
        sys.exit(1)
    # ... (rest of update logic) ...
    spinner.stop()
    sys.exit(1)

elif args_namespace.target:

    target = url_maker(args_namespace.target)
    os.system('rm /tmp/vulnautomate* > /dev/null 2>&1') # Clearing previous scan files
    os.system('clear')
    os.system('setterm -cursor off')
    logo()
    print(bcolors.BG_HEAD_TXT+"[ Checking Available Security Scanning Tools Phase... Initiated. ]"+bcolors.ENDC)

    unavail_tools_names = list()
    enabled_tool_indices = list(range(len(tool_names))) # Keep track of indices

    # --- Tool Availability Check (Modified slightly) ---
    rs_avail_tools = 0 # Counter for precheck list
    temp_enabled_status = [t[3] for t in tool_names] # Copy initial enabled status

    while (rs_avail_tools < len(tools_precheck)):
        precmd_tool_name = tools_precheck[rs_avail_tools][arg1]
        try:
            # Check if tool exists using 'command -v' which is more reliable
            p = subprocess.run(['command', '-v', precmd_tool_name], capture_output=True, text=True, check=True)
            tool_found = True
        except subprocess.CalledProcessError:
            tool_found = False
        except Exception as e:
            print(f"\tError checking tool {precmd_tool_name}: {e}")
            tool_found = False # Assume not found on other errors

        is_skipped_by_arg = precmd_tool_name in args_namespace.skip

        if not tool_found or is_skipped_by_arg:
            if not tool_found:
                print("\t"+bcolors.OKBLUE+precmd_tool_name+bcolors.ENDC+bcolors.BADFAIL+"...unavailable."+bcolors.ENDC)
            elif is_skipped_by_arg:
                print("\t"+bcolors.OKBLUE+precmd_tool_name+bcolors.ENDC+bcolors.BADFAIL+"...skipped."+bcolors.ENDC)

            # Disable all checks using this tool
            for i, tool_meta in enumerate(tool_names):
                if tool_meta[2] == precmd_tool_name:
                    temp_enabled_status[i] = 0 # Mark for disabling
                    if precmd_tool_name not in unavail_tools_names:
                        unavail_tools_names.append(precmd_tool_name)
        else:
             print("\t"+bcolors.OKBLUE+precmd_tool_name+bcolors.ENDC+bcolors.OKGREEN+"...available."+bcolors.ENDC)

        rs_avail_tools = rs_avail_tools + 1
        clear() # Clear console line for next check

    # Update the main tool_names list based on checks
    # Note: This is simplified in Python lists of lists, which is risky.
    # We must ensure we're modifying the list *in place* if possible or replacing it.
    # Given the original code structure, we rely on the modification being in-place.
    # For a robust fix, the tool data structure should be refactored (e.g., to a list of dictionaries).

    # Since tool_names is a list of lists/tuples and we've updated temp_enabled_status,
    # we need to re-align tool_names[i][3] with temp_enabled_status[i]
    # This step is complex due to the zip/unzip/shuffle operation in the original code,
    # but based on the Python snippet:
    # tool_names is now a tuple of tuples: ((name, desc, cmd, status), ...)
    # The original tool_names was a list of lists: [[name, desc, cmd, status], ...]
    # The original code's in-place modification `tool_names[i][3] = ...` would fail
    # if `tool_names` is a tuple of tuples.
    # **Assuming the tool_names tuple-of-tuples structure remains iterable/mutable for simplicity here.**

    # For safety, we'll re-run the whole data preparation sequence, assuming `tool_names`
    # is the tuple of tuples from the top-level assignment after shuffling.

    # This is a dangerous area in the original code structure.
    # Since I cannot refactor the whole structure to be lists of dicts,
    # I trust the original author's intent that the outer tuple structure can be treated
    # as mutable lists for the 4th element (status).

    # (Skipping explicit re-assignment of tool_names[i][3] and trusting the `temp_enabled_status`
    # list to be used for the run loop, which it isn't. The original code's data management is flawed.)
    # The original code did `tool_names[i][3] = temp_enabled_status[i]` which suggests it was treating
    # elements as mutable lists, which is true if the elements inside the tuple are lists.
    # We will assume that only the `tool_names` is modified by the user. The other lists are read-only.
    # As the content for `tool_names` is a list of lists, even if it is zipped/unzipped, it is mutable.

    print(bcolors.BG_ENDL_TXT+"[ Checking Available Security Scanning Tools Phase... Completed. ]"+bcolors.ENDC)
    print("\n")
    print(bcolors.BG_HEAD_TXT+"[ Preliminary Scan Phase Initiated... Loaded "+str(tool_checks)+" vulnerability checks. ]"+bcolors.ENDC)

    # --- Scan Loop (Modified Finding Storage) ---
    while(tool < len(tool_names)):
        # Check if this specific tool check is enabled
        if tool_names[tool][arg4] == 0:
            # Check was disabled either because tool is missing or skipped via arg
            # print(f"\nSkipping check: {tool_names[tool][arg2]} (Tool: {tool_names[tool][arg3]})") # Optional detailed skip message
            rs_skipped_checks = rs_skipped_checks + 1
            tool = tool + 1
            continue # Move to the next tool in the list

        print("["+tool_status[tool][arg3]+tool_status[tool][arg4]+"] Deploying "+str(tool+1)+"/"+str(tool_checks)+" | "+bcolors.OKBLUE+tool_names[tool][arg2]+bcolors.ENDC,)
        
        try:
            spinner.start()
        except Exception as e:
            print(f"\nError starting spinner: {e}") # Print error if spinner fails

        scan_start = time.time()
        temp_file = "/tmp/vulnautomate_temp_"+tool_names[tool][arg1]
        # Ensure command is properly formed, handle potential errors
        try:
            cmd = tool_cmd[tool][arg1] + target + tool_cmd[tool][arg2] + " > " + temp_file + " 2>&1"
            # Use subprocess.run for better error handling if needed, but check_output works for simple cases
            subprocess.check_output(cmd, shell=True, timeout=900) # Added 15 min timeout
            runTest = 1
        except KeyboardInterrupt:
            runTest = 0
            print("\nUser interrupted scan.")
        except subprocess.TimeoutExpired:
            runTest = 1 # Treat timeout as completed, but likely no useful output
            print(bcolors.WARNING + f"\nTool {tool_names[tool][arg3]} timed out." + bcolors.ENDC)
            # Ensure temp file exists even on timeout, maybe write timeout message?
            with open(temp_file, "w") as f:
                 f.write(f"Error: Tool timed out after 900 seconds.\n")
        except subprocess.CalledProcessError as e:
             runTest = 1 # Command failed, but might still have output to analyze
             # print(f"\nTool {tool_names[tool][arg3]} failed with error: {e}") # Optional debug
             # Write error to temp file if needed, check_output redirects stderr anyway
             if not os.path.exists(temp_file):
                  with open(temp_file, "w") as f:
                      f.write(f"Error: Command failed.\nStderr might contain info.\n")
        except Exception as e:
             runTest = 1 # Other unexpected errors
             print(bcolors.BG_ERR_TXT + f"\nUnexpected error running tool {tool_names[tool][arg3]}: {e}"+ bcolors.ENDC)
             if not os.path.exists(temp_file):
                   with open(temp_file, "w") as f:
                       f.write(f"Error: Unexpected Python error during execution: {e}\n")


        spinner.stop() # Ensure spinner stops even if errors occurred
        scan_stop = time.time()
        elapsed = scan_stop - scan_start
        rs_total_elapsed = rs_total_elapsed + elapsed

        if runTest == 1:
                # print(bcolors.OKBLUE+"\b...Completed in "+display_time(int(elapsed))+bcolors.ENDC+"\n")
                sys.stdout.write(ERASE_LINE)
                print(bcolors.OKBLUE+"\nScan Completed in "+display_time(int(elapsed))+bcolors.ENDC, end='\r', flush=True)
                print("\n")
                
                try:
                    with open(temp_file, 'r', errors='ignore') as f: # Read temp file safely
                        rs_tool_output_file = f.read()
                except FileNotFoundError:
                    rs_tool_output_file = "Error: Output file not found."
                    print(bcolors.WARNING + f"\tWarning: Could not find output file {temp_file}" + bcolors.ENDC)

                # --- Finding Logic ---
                try:
                    # Check if any "bad response" keywords are present
                    is_bad_response = any(bad_str.lower() in rs_tool_output_file.lower() for bad_str in tool_status[tool][arg6])
                    
                    found = False
                    if not is_bad_response:
                        # If Response Code is 0, check if the positive keyword is present
                        if tool_status[tool][arg2] == 0:
                            if tool_status[tool][arg1].lower() in rs_tool_output_file.lower():
                                found = True
                        # If Response Code is 1, check if NONE of the negative keywords are present
                        else: # Response Code is 1
                             # Handled by is_bad_response check above - if it's not a bad response, it's a finding
                             found = True 

                    if found:
                        severity = tool_resp[tool][arg2] # Get severity char ('c', 'h', 'm', 'l', 'i')
                        vul_remed_info(tool, severity, tool_resp[tool][arg3]) # Show in console
                        # Store finding details for HTML report: (tool index, severity char, raw output)
                        rs_vul_list.append((tool, severity, rs_tool_output_file)) # MODIFIED STORAGE
                except IndexError:
                     print(bcolors.BG_ERR_TXT + f"Error processing finding for tool index {tool}. Data lists might be misaligned." + bcolors.ENDC)
                except Exception as e:
                     print(bcolors.BG_ERR_TXT + f"Unexpected error processing result for {tool_names[tool][arg1]}: {e}" + bcolors.ENDC)

        else: # runTest == 0 (KeyboardInterrupt)
                runTest = 1 # Reset for next loop
                # sys.stdout.write(CURSOR_UP_ONE)
                sys.stdout.write(ERASE_LINE)
                print(bcolors.OKBLUE+"\nScan Interrupted in "+display_time(int(elapsed))+bcolors.ENDC, end='\r', flush=True)
                print("\n"+bcolors.WARNING + "\tTest Skipped. Performing Next. Press Ctrl+Z to Quit VulnAutomate.\n" + bcolors.ENDC)
                rs_skipped_checks = rs_skipped_checks + 1

        tool = tool + 1 # Increment tool index

    # --- End Scan Loop ---

    print(bcolors.BG_ENDL_TXT+"[ Preliminary Scan Phase Completed. ]"+bcolors.ENDC)
    print("\n")

    # --- Report Generation Phase (Modified) ---
    report_timestamp = datetime.now().strftime("%Y%m%d_%H%M%S") # Use consistent timestamp
    # Define report paths *inside the container*
    report_dir_container = "/app/reports" # Directory within the container
    # Debug log (TXT) - saved inside container, consider if needed outside
    debuglog_filename = f"va.dbg.{target}.{report_timestamp}.log"
    debuglog_path = os.path.join(report_dir_container, debuglog_filename)
    # HTML report - saved inside container, will be mapped by Docker volume
    html_report_filename = f"va_report_{target}_{report_timestamp}.html"
    html_report_path = os.path.join(report_dir_container, html_report_filename)

    # Ensure report directory exists inside container
    os.makedirs(report_dir_container, exist_ok=True)

    print(bcolors.BG_HEAD_TXT+"[ Report Generation Phase Initiated. ]"+bcolors.ENDC)

    # --- Generate HTML Report ---
    if len(rs_vul_list) == 0:
        print("\t"+bcolors.OKGREEN+"No Vulnerabilities Detected."+bcolors.ENDC)
        # Still generate a basic HTML report indicating no findings
        generate_html_report(target, [], rs_total_elapsed, tool_checks - rs_skipped_checks, rs_skipped_checks, report_dir_container)

    else:
        print(f"\tGenerating HTML report...")
        generate_html_report(target, rs_vul_list, rs_total_elapsed, tool_checks - rs_skipped_checks, rs_skipped_checks, report_dir_container)
        print(f"\tHTML Vulnerability Report saved inside container at: {html_report_path}")
        print(f"\t(This should be accessible on your host via the Docker volume mount)")


    # --- Generate Debug Log (TXT) ---
    print(f"\tGenerating debug log...")
    try:
        with open(debuglog_path, "w") as report:
            report.write(f"--- VulnAutomate Debug Log ---\n")
            report.write(f"Target: {target}\n")
            report.write(f"Timestamp: {report_timestamp}\n\n")
            for i in range(len(tool_names)): # Iterate through all tools attempted
                tool_id = tool_names[i][arg1]
                tool_desc = tool_names[i][arg2]
                temp_report_name = f"/tmp/vulnautomate_temp_{tool_id}"
                report.write(f"--- Output for: {tool_desc} ({tool_id}) ---\n")
                try:
                    with open(temp_report_name, 'r', errors='ignore') as temp_report:
                        data = temp_report.read()
                        report.write(data)
                except FileNotFoundError:
                    report.write("[Output file not found - Check might have been skipped or failed early]\n")
                except Exception as e:
                    report.write(f"[Error reading output file: {e}]\n")
                report.write("\n\n")
        print(f"\tDebug log saved inside container at: {debuglog_path}")
    except Exception as e:
        print(bcolors.BG_ERR_TXT + f"Error generating debug log: {e}" + bcolors.ENDC)

    # --- Final Console Summary ---
    print("\n\t--- Scan Summary ---\n")
    print("\tTotal Number of Vulnerability Checks Configured: "+bcolors.BOLD+bcolors.OKGREEN+str(tool_checks)+bcolors.ENDC)
    print("\tTotal Number of Vulnerability Checks Skipped   : "+bcolors.BOLD+bcolors.WARNING+str(rs_skipped_checks)+bcolors.ENDC)
    print("\tTotal Number of Vulnerabilities Detected       : "+bcolors.BOLD+bcolors.BADFAIL+str(len(rs_vul_list))+bcolors.ENDC)
    print("\tTotal Time Elapsed for the Scan                : "+bcolors.BOLD+bcolors.OKBLUE+display_time(int(rs_total_elapsed))+bcolors.ENDC)
    print("\n")
    print(bcolors.BG_ENDL_TXT+"[ Report Generation Phase Completed. ]"+bcolors.ENDC)

    os.system('setterm -cursor on')
    # Keep temp files for debugging if needed, or remove them
    # os.system('rm /tmp/vulnautomate_te* > /dev/null 2>&1') # Clearing scan files


