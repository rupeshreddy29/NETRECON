import sys
import socket
import time
import json
from datetime import datetime
import ssl
import matplotlib.pyplot as plt
import requests
import urllib3
import geoip2.database
import folium
import webbrowser
import os

urllib3.disable_warnings(
    urllib3.exceptions.InsecureRequestWarning
)

from PyQt5.QtWidgets import (
    QApplication, QWidget, QVBoxLayout, QHBoxLayout,
    QPushButton, QLineEdit, QLabel, QTableWidget,
    QTableWidgetItem, QComboBox, QProgressBar, QFrame
)


from PyQt5.QtGui import QFont
from PyQt5.QtCore import QThread, pyqtSignal, Qt
from concurrent.futures import ThreadPoolExecutor, as_completed
from PyQt5.QtWidgets import QFileDialog
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet
from PyQt5.QtGui import QColor, QBrush
from PyQt5.QtWidgets import QMessageBox, QComboBox
from openpyxl import Workbook
from openpyxl.styles import PatternFill
from PyQt5.QtWidgets import QSplashScreen
from PyQt5.QtGui import QPixmap
from PyQt5.QtCore import QTimer
from PyQt5.QtWidgets import QTextEdit
from PyQt5.QtWidgets import QDialog

# 🔹 Subdomain Wordlist
SUBDOMAINS = [
    "www", "mail", "ftp", "localhost", "webmail",
    "smtp", "admin", "api", "dev", "test",
    "portal", "vpn", "blog", "ns1", "ns2"
]
def get_geoip(ip):
    try:
        reader = geoip2.database.Reader(
            "geoip/GeoLite2-City.mmdb"
        )

        response = reader.city(ip)

        return {
            "country": response.country.name or "Unknown",
            "city": response.city.name or "Unknown",
            "latitude": response.location.latitude,
            "longitude": response.location.longitude
        }

    except:
        return {
            "country": "Unknown",
            "city": "Unknown",
            "latitude": None,
            "longitude": None
        }
def create_geo_map(results):
    try:
        m = folium.Map(
            location=[20, 0],
            zoom_start=2
        )

        added = set()

        for r in results:

            lat = r.get("latitude")
            lon = r.get("longitude")

            if lat is None or lon is None:
                continue

            key = f"{lat}_{lon}"

            if key in added:
                continue

            added.add(key)

            popup = (
                f"Domain: {r.get('domain')}<br>"
                f"Country: {r.get('country')}<br>"
                f"City: {r.get('city')}<br>"
                f"Risk: {r.get('risk')}"
            )

            color = "green"

            if r.get("risk") == "Medium":
                color = "orange"

            elif r.get("risk") == "High":
                color = "red"

            folium.Marker(
                [lat, lon],
                popup=popup,
                icon=folium.Icon(color=color)
            ).add_to(m)

        map_file = "netrecon_map.html"

        m.save(map_file)

        webbrowser.open(
            "file://" + os.path.realpath(map_file)
        )

    except Exception as e:
        print("Map Error:", e)

class AboutDialog(QDialog):
    def __init__(self):
        super().__init__()

        self.setWindowTitle("About NETRECON")
        self.resize(750, 650)

        self.setStyleSheet("""
            QDialog {
                background-color: #0d1117;
            }

            QLabel {
                color: white;
                font-size: 12px;
            }

            #title {
                color: #00ffaa;
                font-size: 28px;
                font-weight: bold;
            }

            #subtitle {
                color: #8b949e;
                font-size: 14px;
            }

            # card style
            #card {
                background-color: #161b22;
                border: 1px solid #30363d;
                border-radius: 15px;
                padding: 20px;
                margin-top: 10px;
            }
        """)

        layout = QVBoxLayout()

        # Title
        title = QLabel("⚡ NETRECON")
        title.setStyleSheet("""
            color: #00ffcc;
            font-size: 28px;
            font-weight: bold;
        """)

        version = QLabel("Version 1.0")
        version.setStyleSheet("color:#888;font-size:14px;")

        desc = QLabel("""
        Advanced Port Scanner & Reconnaissance Platform

        NETRECON is a cybersecurity tool developed for
        network discovery, service fingerprinting,
        version detection, GeoIP intelligence,
        risk analysis, vulnerability reporting,
        and security assessment.
        """)

        feature_card = QTextEdit()
        feature_card.setReadOnly(True)
        feature_card.setObjectName("card")
        feature_card.setHtml("""
        <h2 style='color:#bb86fc;'>FEATURES</h2>

        <ul>
        <li>🌐 Port Scanning</li>
        <li>🔍 Service Detection</li>
        <li>📦 Version Detection</li>
        <li>🗺 GeoIP Location Mapping</li>
        <li>🚨 CVE Detection</li>
        <li>⚠ Risk Scoring</li>
        <li>📊 Dashboard Analytics</li>
        <li>📁 Scan History</li>
        <li>📄 PDF / Excel Reports</li>
        <li>🎨 Dark Theme Interface</li>
        </ul>
        """)

        feature_card.setObjectName("card")
        feature_card.setMaximumHeight(250)

        developer_card = QTextEdit()
        developer_card.setReadOnly(True)
        developer_card.setMaximumHeight(180)
        developer_card.setObjectName("card")
        developer_card.setHtml("""
        <h2 style='color:#ff6b6b;'>DEVELOPER</h2>

        <p><b>Rupesh Reddy</b></p>

        <h2 style='color:#4dabf7;'>TECH STACK</h2>

        <ul>
        <li>Python</li>
        <li>PyQt5</li>
        <li>GeoLite2</li>
        <li>Folium</li>
        <li>OpenPyXL</li>
        <li>ReportLab</li>
        </ul>
        """)

        
        developer_card.setObjectName("card")
        developer_card.setMaximumHeight(180)

        close_btn = QPushButton("Close")
        close_btn.clicked.connect(self.close)
        layout.addWidget(title)
        layout.addWidget(version)
        layout.addSpacing(10)
        layout.addWidget(desc)
        layout.addSpacing(20)
        layout.addWidget(feature_card)
        layout.addWidget(developer_card)
        layout.addStretch()
        layout.addWidget(close_btn)

        self.setLayout(layout)
        

# 🔹 Worker Thread
class ScanWorker(QThread):
    result_signal = pyqtSignal(int, str)
    progress_signal = pyqtSignal(int)
    count_signal = pyqtSignal(int)
    os_signal = pyqtSignal(str)
    finished_signal = pyqtSignal()
    subdomain_signal = pyqtSignal(str)
    
    def lookup_cve(self, version):

        version = version.lower()

        cve_db = {

            "apache/2.4.49":
                "CVE-2021-41773",

            "apache/2.4.50":
                "CVE-2021-42013",

            "nginx/1.18":
                "CVE-2021-23017",

            "openssh_7":
                "CVE-2018-15473",

            "vsftpd 2.3.4":
                "CVE-2011-2523"
        }

        for sig, cve in cve_db.items():

            if sig in version:
                return cve

        return "None"

    def get_service_version(self, host, port):
        try:
            if port in [80, 8080]:
                import requests

                r = requests.get(
                    f"http://{host}",
                    timeout=5,
                    allow_redirects=True
                )

                server = r.headers.get("Server", "Unknown")
                return server

            elif port == 443:
                import requests

                r = requests.get(
                    f"https://{host}",
                    timeout=5,
                    verify=False
                )

                server = r.headers.get("Server", "Unknown")
                return server

            elif port == 21:
                import socket

                s = socket.socket()
                s.settimeout(5)
                s.connect((host, port))

                banner = s.recv(1024).decode(
                    errors="ignore"
                )

                s.close()

                return banner.strip()

            elif port == 22:
                import socket

                s = socket.socket()
                s.settimeout(5)
                s.connect((host, port))

                banner = s.recv(1024).decode(
                    errors="ignore"
                )

                s.close()

                return banner.strip()

        except:
            pass

        return "Unknown"


    def __init__(self, ip, domain, ports):
        super().__init__()
        self.ip = ip
        self.domain = domain   # 🔥 NEW (IMPORTANT)
        self.ports = list(ports)
        self.running = True

    def stop(self):
        self.running = False

    def run(self):
        total = len(self.ports)
        completed = 0

        # OS detection
        os_result = self.detect_os()
        self.os_signal.emit(os_result)
        
        self.subdomain_signal.emit("=== MAIN DOMAIN ===")
        self.subdomain_signal.emit(f"Target: {self.domain}")
        self.subdomain_signal.emit("")
        self.subdomain_signal.emit("=== SUBDOMAINS ===")


        # 🔥 STEP 1: MAIN DOMAIN SCAN FIRST
        def scan_single(port):
            if not self.running:
                return None

            try:
                socket.create_connection((self.ip, port), timeout=1.5).close()

                service = self.detect_service(port, self.ip, self.domain)
                service = f"[MAIN] {self.domain} → {service}"

                return (port, service)

            except Exception as e:
                return None
            
        with ThreadPoolExecutor(max_workers=200) as executor:
            futures = {executor.submit(scan_single, port): port for port in self.ports}

            for future in as_completed(futures):
                if not self.running:
                    break

                result = future.result()

                if result:
                    port, service = result
                    self.result_signal.emit(port, service)

                completed += 1
                percent = int((completed / total) * 100)
                self.progress_signal.emit(percent)
                self.count_signal.emit(completed)
    
        # 🔥 DIRECTORY SCAN
        dirs = self.scan_directories(self.domain)

        for d in dirs:
            self.subdomain_signal.emit(f"[DIR] Found: {d}")
        
        sensitive = self.check_sensitive_files(self.domain)

        for item in sensitive:
            self.subdomain_signal.emit(
                f"[WARNING] Sensitive file exposed: {item}"
            )
        

        subdomains = self.scan_subdomains()
        total_subs = len(subdomains)
        completed_subs = 0

        for sub, sub_ip in subdomains:  
            self.subdomain_signal.emit(sub)

            for port in [80, 443]:
                if not self.running:
                    break

                try:
                    socket.create_connection((sub_ip, port), timeout=1).close()
                    service = self.detect_service(port, sub_ip, sub)
                    service = f"[SUB] {sub} → {service}"
                    self.result_signal.emit(port, service)
                except:
                    pass

            completed_subs += 1

            # calculate % for subdomain scan
            percent = int((completed_subs / total_subs) * 100)

            self.progress_signal.emit(percent)
            self.count_signal.emit(completed_subs)
        self.finished_signal.emit()   


    def detect_service(self, port, target_ip=None, hostname=None):
        common_ports = {
            21: "FTP", 22: "SSH", 23: "Telnet",
            25: "SMTP", 53: "DNS", 80: "HTTP",
            110: "POP3", 139: "NetBIOS", 143: "IMAP",
            443: "HTTPS (TLS)", 445: "SMB", 3389: "RDP"
        }

        ip = target_ip if target_ip else self.ip
        service = common_ports.get(port, "Unknown")

        try:
            # HTTPS handling
            if port == 443:
                context = ssl.create_default_context()

                with socket.create_connection((ip, port), timeout=2) as sock:
                    host = hostname if hostname else ip
                    with context.wrap_socket(sock, server_hostname=host) as ssock:
                        cert = ssock.getpeercert()

                subject = dict(x[0] for x in cert['subject'])
                cn = subject.get('commonName', '')

                result = f"HTTPS | CN={cn}"
                # 🔥 SSL CERTIFICATE ANALYSIS
                try:
                    issuer = dict(x[0] for x in cert['issuer'])
                    issuer_name = issuer.get('organizationName', 'Unknown')

                    expire_date = cert.get('notAfter', 'Unknown')

                    result += f" | Issuer: {issuer_name}"
                    result += f" | Expires: {expire_date}"

                except:
                    pass

            else:
                with socket.socket() as s:
                    s.settimeout(1.5)
                    s.connect((ip, port))
                    result = service
                    if port == 80:
                        try:
                            with socket.create_connection((ip, port), timeout=2) as s:
                                request = (
                                    f"GET / HTTP/1.1\r\n"
                                    f"Host: {hostname}\r\n"
                                    "User-Agent: Mozilla/5.0\r\n"
                                    "Connection: close\r\n\r\n"
                                )
                                s.send(request.encode())

                                response = b""
                                while True:
                                    chunk = s.recv(4096)
                                    if not chunk:
                                        break
                                    response += chunk

                                response_text = response.decode(errors="ignore").lower()
                                # 🔥 LOGIN PANEL DETECTION
                                if (
                                    "<input" in response_text
                                    and
                                    "password" in response_text
                                ):
                                    result += " | Login Form Found"

                                

                                # 🔥 REDIRECT CHECK FIRST
                                response = requests.get(f"http://{hostname}", allow_redirects=False, timeout=3)

                                if response.status_code in [301, 302]:
                                    if "https://" in response.headers.get("Location", ""):
                                        result = "HTTP → Redirects to HTTPS"
                                # 🔥 HEADER CHECK
                                security_issues = []


                                if not result:
                                    result = "HTTP"

                                if security_issues:
                                    result += " | " + " | ".join(security_issues)

                        except:
                            result = "HTTP"
                    banner = ""
                    try:
                        banner = s.recv(4096).decode(errors="ignore")
                    except:
                        pass

                
                banner = ""

                if port == 22:
                    result += " | Secure Shell Service"

                if banner:
                    lines = banner.split("\n")

                    for line in lines:
                        if "Server:" in line:
                            result += f" | {line.strip()}"
                    if "server:" in banner.lower():
                        result += " | Server exposed"        

                    if "<title>" in banner.lower():
                        try:
                            start = banner.lower().index("<title>") + 7
                            end = banner.lower().index("</title>")
                            title = banner[start:end].strip()
                            result += f" | Title: {title}"
                        except:
                            pass

            if "redirects to https" in result.lower():
                version = self.get_service_version(
                    hostname if hostname else ip,
                    port
                )
                cve = self.lookup_cve(version)

                service_text, level, msg = self.analyze_risk(port, result)

                return f"{service_text}|||{level}|||{msg}|||{version}|||{cve}"
            
            # 🔥 SECURITY HEADER CHECK
            security_issues = set()

            # Only check for web services
            headers_text = ""

            try:
                with socket.create_connection((ip, port), timeout=2) as s:
                    request = (
                        f"GET / HTTP/1.1\r\n"
                        f"Host: {hostname}\r\n"
                        "User-Agent: Mozilla/5.0\r\n"
                        "Accept: */*\r\n"
                        "Connection: close\r\n\r\n"
                    )
                    s.send(request.encode())

                    headers_data = b""

                    while True:
                        try:
                            chunk = s.recv(4096)
                            if not chunk:
                                break
                            headers_data += chunk
                        except:
                            break

                    headers_text = headers_data.decode(errors="ignore").lower()
            except:
                pass

            security_issues = []

            try:
                scheme = "https" if port == 443 else "http"

                response = requests.get(
                    f"{scheme}://{hostname}",
                    timeout=5,
                    allow_redirects=True,
                    verify=False
                )

                headers = {k.lower(): v for k, v in response.headers.items()}

                if "x-frame-options" not in headers:
                    security_issues.append("Missing X-Frame-Options")

                if "content-security-policy" not in headers:
                    security_issues.append("Missing CSP")

                if port == 443 and "strict-transport-security" not in headers:
                    security_issues.append("Missing HSTS")

            except Exception:
                pass

            if security_issues:
                result += " | " + " | ".join(security_issues)

            # 🔥 TECHNOLOGY DETECTION
            if banner:
                banner_lower = banner.lower()

                if "nginx" in banner_lower:
                    result += " | Nginx"

                if "apache" in banner_lower:
                    result += " | Apache"

                if "iis" in banner_lower:
                    result += " | IIS"

                if "cloudflare" in banner_lower:
                    result += " | Cloudflare"

                if "php" in banner_lower:
                    result += " | PHP"

                if "asp.net" in banner_lower:
                    result += " | ASP.NET"

                if "wordpress" in banner_lower:
                    result += " | WordPress"

            # 🔥 NOW APPLY RISK ANALYSIS (THIS WAS MISSING)
            version = self.get_service_version(
                hostname if hostname else ip,
                port
            )

            cve = self.lookup_cve(version)

            service_text, level, msg = self.analyze_risk(port, result)

            return f"{service_text}|||{level}|||{msg}|||{version}|||{cve}"
        except:
            version = self.get_service_version(
                hostname if hostname else ip,
                port
            )

            cve = self.lookup_cve(version)

            service_text, level, msg = self.analyze_risk(port, result)

            return f"{service_text}|||{level}|||{msg}|||{version}|||{cve}"    
    

    def detect_os(self):
        try:
            # Try connecting to common port
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(1.5)
                s.connect((self.ip, 80))

                ttl = s.getsockopt(socket.IPPROTO_IP, socket.IP_TTL)

            # 🔥 TTL-based fingerprinting
            if ttl <= 64:
                return "Linux/Unix (likely)"
            elif ttl <= 128:
                return "Windows (likely)"
            elif ttl <= 255:
                return "Network Device / Router"
        except:
            pass

        return "Unknown"
    def scan_subdomains(self):
        found = set()

        # 🔥 STEP 1: Detect wildcard DNS
        try:
            fake_domain = f"random123456.{self.domain}"
            wildcard_ip = socket.gethostbyname(fake_domain)
        except:
            wildcard_ip = None

        # 🔥 STEP 2: Scan real subdomains
        # 🔥 Combine sources
        wordlist_subs = [f"{s}.{self.domain}" for s in SUBDOMAINS]
        crt_subs = self.get_subdomains_from_crtsh()

        all_subs = set(wordlist_subs + crt_subs)

        for domain in all_subs:
            if not self.running:
                break

            try:
                ip = socket.gethostbyname(domain)
                

                # ❌ FILTER FAKE SUBDOMAINS
                if wildcard_ip and ip == wildcard_ip:
                    continue

                try:
                    socket.create_connection((ip, 80), timeout=1).close()
                    found.add((domain, ip))
                except:
                    try:
                        socket.create_connection((ip, 443), timeout=1).close()
                        found.add((domain, ip))
                    except:
                        pass

            except:
                pass

        return list(found)
    
    
    def analyze_risk(self, port, service):
        level = "Unknown"
        msg = ""

        s = service.lower()

        # 🔥 HIGH RISK
        if "telnet" in s or port == 23:
            level = "High"
            msg = "Telnet is insecure (no encryption)"

        elif "rdp" in s or port == 3389:
            level = "High"
            msg = "RDP exposed to internet"

        elif "smb" in s or port == 445:
            level = "High"
            msg = "SMB vulnerable to exploits"

        # 🔥 MEDIUM RISK
        elif "ftp" in s or port == 21:
            level = "Medium"
            msg = "FTP may allow anonymous login"

        elif "smtp" in s or port == 25:
            level = "Medium"
            msg = "SMTP may allow spoofing"

        elif "pop3" in s or port == 110:
            level = "Medium"
            msg = "POP3 sends data in plaintext"

        elif "imap" in s or port == 143:
            level = "Medium"
            msg = "IMAP not encrypted"

        # 🔥 WEB ANALYSIS (SMART PART)
        
        elif "redirects to https" in s:
            level = "Safe"
            msg = "Proper HTTPS redirection"

        elif port == 80:
            if "redirects to https" in s:
                level = "Safe"
                msg = "Proper HTTPS redirection"

            elif "missing" in s:
                level = "Medium"
                msg = "HTTP + Missing security headers"

            else:
                level = "Low"
                msg = "No HTTPS redirection"

        elif port == 443:

            if "missing hsts" in s:
                level = "Low"
                msg = "HTTPS without HSTS"

            elif "missing" in s:
                level = "Medium"
                msg = "HTTPS missing security headers"

            else:
                level = "Safe"
                msg = "Secure HTTPS"
        elif port == 53:
            level = "Safe"
            msg = "DNS Service"

        elif "ssh" in s or port == 22:
            level = "Safe"
            msg = "Secure remote access (SSH)"
        
        elif "redirects to https" in s:
            level = "Safe"
            msg = "Proper HTTPS redirection"
        
        return service, level, msg 

    def get_subdomains_from_crtsh(self):
        subs = set()

        try:
            url = f"https://crt.sh/?q=%25.{self.domain}&output=json"
            res = requests.get(url, timeout=5)

            if res.status_code == 200:
                data = res.json()

                for entry in data:
                    name = entry.get("name_value", "")
                    for sub in name.split("\n"):
                        if self.domain in sub:
                            subs.add(sub.strip())

        except:
            pass


        return list(subs)[:50]
    
    def scan_directories(self, domain):
        found = []

        paths = [
            "admin",
            "login",
            "dashboard",
            "api",
            "backup",
            "config",
            ".git",
            ".env",
            "phpinfo.php",
            "backup.zip",
            "database.sql",
            "config.php",
            "test"
        ]

        for path in paths:
            if not self.running:
                break

            try:
                with socket.socket() as s:
                    s.settimeout(1)
                    ip = socket.gethostbyname(domain)
                    s.connect((ip, 80))

                    request = f"GET /{path} HTTP/1.1\r\nHost: {domain}\r\nConnection: close\r\n\r\n"
                    s.send(request.encode())

                    response = s.recv(4096).decode(errors="ignore")

                    if "200 OK" in response:

                        if path in [
                            ".env",
                            ".git",
                            "backup.zip",
                            "database.sql",
                            "config.php"
                        ]:
                            found.append(f"[CRITICAL] /{path}")

                        else:
                            found.append(f"/{path}")
            except:
                pass

        return found 
    def check_sensitive_files(self, hostname):
        findings = []
        dangerous_paths = [
            ".env",
            ".git/config",
            "backup.zip",
            "database.sql",
            "config.php"
        ]

        for path in dangerous_paths:
            try:
                url = f"http://{hostname}/{path}"
                r = requests.get(url, timeout=2)

                if path == ".env":
                    if "DB_PASSWORD" in r.text or "APP_KEY" in r.text:
                        findings.append(path)

                elif path == ".git/config":
                    if (
                        "[core]" in r.text
                        and
                        "repositoryformatversion" in r.text
                    ):
                        findings.append(path)

                elif path.endswith(".sql"):
                    if "CREATE TABLE" in r.text.upper():
                        findings.append(path)

                elif path.endswith(".zip"):
                    if "application/zip" in r.headers.get("Content-Type",""):
                        findings.append(path)

            except:
                pass

        return findings
    
class LoginWindow(QWidget):
    def __init__(self):
        super().__init__()

        self.setWindowTitle("NETRECON LOGIN")
        self.setGeometry(400, 200, 300, 200)

        layout = QVBoxLayout()

        self.user_input = QLineEdit()
        self.user_input.setPlaceholderText("Username")

        self.pass_input = QLineEdit()
        self.pass_input.setPlaceholderText("Password")
        self.pass_input.setEchoMode(QLineEdit.Password)

        self.login_btn = QPushButton("Login")

        layout.addWidget(self.user_input)
        layout.addWidget(self.pass_input)
        layout.addWidget(self.login_btn)

        self.setLayout(layout)

        self.login_btn.clicked.connect(self.login)

    def login(self):
        username = self.user_input.text()
        password = self.pass_input.text()

        # 🔐 simple auth (you can upgrade later)
        if username == "admin" and password == "admin":
            self.main = NetReconGUI()
            self.main.show()
            self.close()
        else:
            QMessageBox.warning(self, "Error", "Invalid credentials")
       

class DashboardDialog(QDialog):
    def __init__(self, stats, parent=None):
        super().__init__(parent)

        self.setWindowTitle("NETRECON Dashboard")
        self.resize(600, 500)

        layout = QVBoxLayout(self)

        dashboard = QTextEdit()
        dashboard.setReadOnly(True)

        dashboard.setText(stats)

        layout.addWidget(dashboard)

# 🔹 GUI
class NetReconGUI(QWidget):
    def __init__(self):
        super().__init__()

        self.setWindowTitle("NETRECON v1.0 - Advanced Port Scanner")
        self.setGeometry(200, 200, 900, 550)
        self.setStyleSheet(self.dark_theme())
        self.scan_results = []
        self.history = []
        
        self.risk_counts = {
            "High": 0,
            "Medium": 0,
            "Low": 0,
            "Safe": 0
        }

        self.risk_scores = {
            "Safe": 0,
            "Low": 1,
            "Medium": 3,
            "High": 7,
            "Unknown": 0
        }

        main_layout = QHBoxLayout()

        # Sidebar
        sidebar = QVBoxLayout()

        sidebar = QVBoxLayout()

        # 🔥 LOGO / BANNER
        logo = QLabel("⚡ NETRECON ⚡")
        logo.setAlignment(Qt.AlignCenter)
        logo.setStyleSheet("font-size:18px; font-weight:bold; color:#00FFA6;")

        sidebar.addWidget(logo)

        self.scan_btn = QPushButton("Start Scan")
        sidebar.addWidget(self.scan_btn)

        self.stop_btn = QPushButton("Stop Scan")
        sidebar.addWidget(self.stop_btn)

        self.export_btn = QPushButton("Export Report")
        sidebar.addWidget(self.export_btn)

        self.map_btn = QPushButton("Geo Map")
        self.map_btn.clicked.connect(self.show_map)
        sidebar.addWidget(self.map_btn)
        
        self.info_btn = QPushButton("Project Info")
        self.info_btn.clicked.connect(self.show_project_info)
        sidebar.addWidget(self.info_btn)
        sidebar.addStretch()
       
        content = QVBoxLayout()

        self.target_input = QLineEdit()
        self.target_input.setPlaceholderText("Enter IP or Domain")
        content.addWidget(self.target_input)

        self.scan_mode = QComboBox()
        self.scan_mode.addItems(["Quick Scan", "Full Scan", "Stealth Scan"])
        content.addWidget(self.scan_mode)

        # 🔥 HISTORY HEADING
        self.history_label = QLabel("📜 Scan History")
        self.history_label.setStyleSheet("""
            font-size: 13px;
            font-weight: bold;
            color: #00FFA6;
            padding-top: 5px;
        """)
        content.addWidget(self.history_label)

        self.history_dropdown = QComboBox()
        self.history_dropdown.setPlaceholderText("Select Previous Scan")
        self.history_dropdown.currentIndexChanged.connect(self.load_history)
        content.addWidget(self.history_dropdown)

        # 🔥 LOAD HISTORY FROM FILE ON START
        try:
            with open("scan_history.json", "r") as f:
                self.history = json.load(f)

            for item in self.history:
                self.history_dropdown.addItem(item["target"])

        except:
            self.history = []

        self.status_label = QLabel("Ready")
        content.addWidget(self.status_label)

        self.os_label = QLabel("OS: Detecting...")
        content.addWidget(self.os_label)

        self.subdomain_label = QTextEdit()
        self.subdomain_label.setReadOnly(True)
        self.subdomain_label.setMaximumHeight(180)
        self.subdomain_label.setText("Subdomains:\n")
        content.addWidget(self.subdomain_label)

        # ✅ Progress % label
        self.progress_label = QLabel("0%")
        content.addWidget(self.progress_label)

        self.summary_label = QLabel("")
        self.risk_score_label = QLabel("Risk Score: 0")
        self.risk_score_label.setAlignment(Qt.AlignCenter)
        content.addWidget(self.risk_score_label)
        self.summary_label.setStyleSheet("font-size: 14px; font-weight: bold;")
        self.summary_label.setAlignment(Qt.AlignCenter)
        content.addWidget(self.summary_label)
        
        
        # ✅ Progress bar
        self.progress = QProgressBar()
        self.progress.setValue(0)
        content.addWidget(self.progress)
        
        filter_layout = QHBoxLayout()

        self.filter_all = QPushButton("All")
        self.filter_high = QPushButton("High")
        self.filter_medium = QPushButton("Medium")
        self.filter_low = QPushButton("Low")
        self.filter_safe = QPushButton("Safe")

        filter_layout.addWidget(self.filter_all)
        filter_layout.addWidget(self.filter_high)
        filter_layout.addWidget(self.filter_medium)
        filter_layout.addWidget(self.filter_low)
        filter_layout.addWidget(self.filter_safe)

        content.addLayout(filter_layout)

        # ✅ Scan counter
        self.scan_count_label = QLabel("Scanned: 0")
        content.addWidget(self.scan_count_label)

        # ✅ Timestamp
    

        # Table
        self.table = QTableWidget()
        self.table.setColumnCount(10)

        self.table.setColumnCount(10)

        self.table.setHorizontalHeaderLabels([
            "Type",
            "Domain",
            "Country",
            "City",
            "Port",
            "Status",
            "Service",
            "Version",
            "CVE",
            "Risk"
        ])
        self.table.setSortingEnabled(True)
        self.table.cellClicked.connect(self.show_details)
        content.addWidget(self.table)

        main_layout.addLayout(sidebar, 1)
        main_layout.addLayout(content, 4)
        main_layout.setContentsMargins(10, 10, 10, 10)
        main_layout.setSpacing(10)

        self.setLayout(main_layout)

        self.scan_btn.clicked.connect(self.start_scan)
        self.stop_btn.clicked.connect(self.stop_scan)
        self.export_btn.clicked.connect(self.export_report)
        self.map_btn = QPushButton("Geo Map")
        self.map_btn.clicked.connect(self.show_map)

        self.dashboard_btn = QPushButton("Show Dashboard")
        sidebar.addWidget(self.dashboard_btn)

        self.dashboard_btn.clicked.connect(self.show_dashboard)

        # 🔥 CONNECT FILTER BUTTONS
        self.filter_all.clicked.connect(lambda: self.filter_results("All"))
        self.filter_high.clicked.connect(lambda: self.filter_results("High"))
        self.filter_medium.clicked.connect(lambda: self.filter_results("Medium"))
        self.filter_low.clicked.connect(lambda: self.filter_results("Low"))
        self.filter_safe.clicked.connect(lambda: self.filter_results("Safe"))
    
    def show_map(self):

        if not self.scan_results:
            QMessageBox.warning(
                self,
                "NETRECON",
                "No scan results available."
            )
            return

        create_geo_map(self.scan_results)
    def show_project_info(self):
        dialog = AboutDialog()
        dialog.exec_()

    def dark_theme(self):
        return """
        QWidget {
            background-color: #0d1117;
            color: #e6edf3;
            font-family: Segoe UI;
            font-size: 13px;
        }

        QLineEdit {
            background-color: #161b22;
            border: 1px solid #30363d;
            padding: 6px;
            border-radius: 4px;
            color: #e6edf3;
        }

        QPushButton {
            background-color: #238636;
            color: white;
            padding: 8px;
            border-radius: 6px;
            font-weight: bold;
        }

        QPushButton:hover {
            background-color: #2ea043;
        }

        QPushButton:pressed {
            background-color: #1f6f3d;
        }

        QTableWidget {
            background-color: #161b22;
            gridline-color: #30363d;
            border: 1px solid #30363d;
        }

        QHeaderView::section {
            background-color: #21262d;
            color: #e6edf3;
            padding: 5px;
            border: none;
            font-weight: bold;
        }

        QProgressBar {
            border: 1px solid #30363d;
            border-radius: 5px;
            text-align: center;
        }

        QProgressBar::chunk {
            background-color: #2ea043;
            width: 20px;
        }
        """
    
    def start_scan(self):
        target = self.target_input.text()

        try:
            ip = socket.gethostbyname(target)
        except:
            self.status_label.setText("Invalid target")
            return

        mode = self.scan_mode.currentText()

        if mode == "Quick Scan":
            ports = [21, 22, 23, 25, 53, 80, 110, 139, 143, 443, 445, 3389]
        elif mode == "Full Scan":
            ports = range(1, 65536)
        else:
            ports = range(1, 1025)

        self.status_label.setText(f"Scanning {ip} ({mode})...")
        self.table.setRowCount(0)
        self.progress.setValue(0)
        self.scan_results = []
        self.os_label.setText("OS: Detecting...")
        self.subdomain_label.clear()
        self.risk_counts = {"High":0, "Medium":0, "Low":0, "Safe":0}
        self.summary_label.setText("High: 0 | Medium: 0 | Low: 0 | Safe: 0")
        

        self.worker = ScanWorker(ip, target, ports)

        self.worker.result_signal.connect(self.add_result)
        self.worker.progress_signal.connect(self.update_progress)
        self.worker.count_signal.connect(self.update_count)
        self.worker.os_signal.connect(self.update_os)
        self.worker.finished_signal.connect(self.scan_finished)
        self.worker.subdomain_signal.connect(self.update_subdomains)
        


        self.worker.start()

    def stop_scan(self):
        if hasattr(self, "worker"):
            self.worker.stop()
            self.status_label.setText("Scan Stopped")

    def update_progress(self, value):
        self.progress.setValue(value)
        self.progress_label.setText(f"{value}%")

    def update_count(self, count):
        self.scan_count_label.setText(f"Scanned: {count}")

    def add_result(self, port, service):
        self.table.setSortingEnabled(False)

        row = self.table.rowCount()
        self.table.insertRow(row)

        # Detect type
        if service.startswith("[MAIN]"):
            scan_type = "MAIN"
        else:
            scan_type = "SUB"

        # Extract clean data
        prefix, rest = service.split("] ", 1)
        domain, data = rest.split(" → ", 1)
        try:
            ip = socket.gethostbyname(domain)
            geo = get_geoip(ip)

            country = geo["country"]
            city = geo["city"]
            latitude = geo["latitude"]
            longitude = geo["longitude"]

        except:
            country = "Unknown"
            city = "Unknown"
            latitude = None
            longitude = None

        parts = data.split("|||")

        service_text = parts[0].strip()

        version = "Unknown"
        cve = "None"
        
        if len(parts) > 4:
            cve = parts[4].strip()

        if len(parts) > 3:
            version = parts[3].strip()

        level = "Unknown"
        msg = ""

        if len(parts) > 1 and parts[1].strip():
            level = parts[1].strip()

        if len(parts) > 2:
            msg = parts[2].strip()

        # 🔥SAFETY FIX
        if level not in ["High", "Medium", "Low", "Safe"]:
            if "https" in service_text.lower():
                level = "Safe"
            elif "http" in service_text.lower():
                level = "Low"

        # Update risk counts
        if level in self.risk_counts:
            self.risk_counts[level] += 1

        # Update summary
        self.summary_label.setText(
            f"<span style='color:#FF4C4C'>High: {self.risk_counts['High']}</span> | "
            f"<span style='color:#FFA500'>Medium: {self.risk_counts['Medium']}</span> | "
            f"<span style='color:#FFD700'>Low: {self.risk_counts['Low']}</span> | "
            f"<span style='color:#00FF7F'>Safe: {self.risk_counts['Safe']}</span>"
        )
        

        # 🎨 Color logic
        if level == "High":
            bg = QColor(255, 0, 0)
            fg = QColor(255, 255, 255)
        elif level == "Medium":
            bg = QColor(255, 165, 0)
            fg = QColor(0, 0, 0)
        elif level == "Low":
            bg = QColor(255, 215, 0)
            fg = QColor(0, 0, 0)
        elif level == "Safe":
            bg = QColor(0, 200, 0)
            fg = QColor(0, 0, 0)
        else:
            bg = QColor(50, 50, 50)
            fg = QColor(255, 255, 255)

        # Fill table
        self.table.setItem(row, 0, QTableWidgetItem(scan_type))
        self.table.setItem(row, 1, QTableWidgetItem(domain))
        self.table.setItem(row, 2, QTableWidgetItem(country))
        self.table.setItem(row, 3, QTableWidgetItem(city))
        self.table.setItem(row, 4, QTableWidgetItem(str(port)))
        self.table.setItem(row, 5, QTableWidgetItem("Open"))
        self.table.setItem(row, 6, QTableWidgetItem(service_text))
        self.table.setItem(row, 7, QTableWidgetItem(version))
        self.table.setItem(row, 8, QTableWidgetItem(cve))
        self.table.setItem(row, 9, QTableWidgetItem(level))

        # Apply color
        for col in range(self.table.columnCount()):
            item = self.table.item(row, col)
            item.setBackground(bg)
            item.setForeground(QBrush(fg))

        # Store result (VERY IMPORTANT)
        self.scan_results.append({
            "type": scan_type,
            "domain": domain,
            "port": port,
            "status": "open",
            "service": service_text,
            "version": version,
            "cve": cve,
            "risk": level,
            "country": country,
            "city": city,
            "latitude": latitude,
            "longitude": longitude,
            "message": msg
        })
        score = self.calculate_risk_score()
        self.risk_score_label.setText(f"Risk Score: {score}")
        self.table.scrollToBottom()

        self.table.setSortingEnabled(True)
    
    def apply_row_color(self, row, risk_level):

        if risk_level == "High":
            bg = QColor(255, 0, 0)
            fg = QColor(255, 255, 255)

        elif risk_level == "Medium":
            bg = QColor(255, 165, 0)
            fg = QColor(0, 0, 0)

        elif risk_level == "Low":
            bg = QColor(255, 215, 0)
            fg = QColor(0, 0, 0)

        elif risk_level == "Safe":
            bg = QColor(0, 200, 0)
            fg = QColor(0, 0, 0)

        else:
            bg = QColor(50, 50, 50)
            fg = QColor(255, 255, 255)

        for col in range(self.table.columnCount()):
            item = self.table.item(row, col)

            if item:
                item.setBackground(bg)
                item.setForeground(QBrush(fg))
    
    def filter_results(self, level):
        self.table.setRowCount(0)

        for r in self.scan_results:
            if level != "All" and r.get("risk", "Unknown") != level:
                continue
            print(r)
            row = self.table.rowCount()
            self.table.insertRow(row)

            self.table.setItem(row, 0, QTableWidgetItem(r["type"]))
            self.table.setItem(row, 1, QTableWidgetItem(r["domain"]))
            self.table.setItem(row, 2, QTableWidgetItem(r.get("country","Unknown")))
            self.table.setItem(row, 3, QTableWidgetItem(r.get("city","Unknown")))
            self.table.setItem(row, 4, QTableWidgetItem(str(r["port"])))
            self.table.setItem(row, 5, QTableWidgetItem(r["status"]))
            self.table.setItem(row, 6, QTableWidgetItem(r["service"]))
            self.table.setItem(row, 7, QTableWidgetItem(r.get("version","Unknown")))
            self.table.setItem(row, 8, QTableWidgetItem(r.get("cve","None")))
            self.table.setItem(row, 9, QTableWidgetItem(r.get("risk","Unknown")))

            risk_level = r["risk"]

            if risk_level == "High":
                bg = QColor(255, 0, 0)
                fg = QColor(255, 255, 255)
            elif risk_level == "Medium":
                bg = QColor(255, 165, 0)
                fg = QColor(0, 0, 0)
            elif risk_level == "Low":
                bg = QColor(255, 215, 0)
                fg = QColor(0, 0, 0)
            elif risk_level == "Safe":
                bg = QColor(0, 200, 0)
                fg = QColor(0, 0, 0)
            else:
                bg = QColor(50, 50, 50)
                fg = QColor(255, 255, 255)

            for col in range(self.table.columnCount()):
                item = self.table.item(row, col)
                item.setBackground(bg)
                item.setForeground(QBrush(fg))
            

    def update_os(self, os_name):
        self.os_label.setText(f"OS: {os_name}")

    def update_subdomains(self, sub):

        if "SUBDOMAIN" in sub:
            self.status_label.setText("Scanning Subdomains...")
        else:
            self.status_label.setText("Scanning Main Target...")

        self.subdomain_label.append(sub)

        scrollbar = self.subdomain_label.verticalScrollBar()
        scrollbar.setValue(scrollbar.maximum())
    
    def scan_finished(self):
        self.status_label.setText("Scan Completed")

        # Save current scan to history
        self.history.append({
            "target": self.target_input.text(),
            "results": self.scan_results.copy()
        })
        import json

        with open("scan_history.json", "w") as f:
            json.dump(self.history, f, indent=4)

        # Add to dropdown
        self.history_dropdown.addItem(self.target_input.text())
    def export_report(self):
        if not self.scan_results:
            self.status_label.setText("No data to export")
            return

        filename, _ = QFileDialog.getSaveFileName(
            self,
            "Save Report",
            f"scan_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt",
            "PDF Files (*.pdf);;Excel Files (*.xlsx);;Text Files (*.txt);;JSON Files (*.json)"
        )

        if not filename.lower().endswith((".pdf", ".txt", ".json")):
            filename += ".pdf"

        data = {
            "target": self.target_input.text(),
            "os": self.os_label.text(),
            "results": self.scan_results
        }

        try:
            if filename.endswith(".pdf"):
                doc = SimpleDocTemplate(filename)
                elements = []

                styles = getSampleStyleSheet()

                # Title
                elements.append(Paragraph("NETRECON SCAN REPORT", styles['Title']))
                elements.append(Spacer(1, 10))
                # ✅ Timestamp
                
                elements.append(Paragraph(
                    f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
                    styles['Normal']
                ))
                elements.append(Spacer(1, 10))

                # Target info
                elements.append(Paragraph(f"Target: {data['target']}", styles['Normal']))
                elements.append(Paragraph(f"{data['os']}", styles['Normal']))
                elements.append(Paragraph(f"Total Open Ports: {len(data['results'])}", styles['Normal']))
                elements.append(
                    Paragraph(
                        f"Risk Score: {self.calculate_risk_score()}",
                        styles['Heading2']
                    )
                )
                elements.append(Spacer(1, 10))

                # Table Data
                table_data = [["Type", "Domain", "Port", "Status", "Service", "Version", "CVE", "Risk"]]

                for r in data["results"]:
                    table_data.append([
                        r.get("type",""),
                        r.get("domain",""),
                        str(r["port"]),
                        r["status"],
                        r["service"],
                        r.get("version","Unknown"),
                        r.get("cve","None"),
                        r.get("risk","Unknown")
                    ])

                table = Table(
                    table_data,
                    colWidths=[
                        40,
                        90,
                        35,
                        45,
                        200,
                        80,
                        80,
                        50
                    ]
                )

                style = [
                    ('BACKGROUND', (0, 0), (-1, 0), colors.darkgreen),
                    ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
                    ('GRID', (0, 0), (-1, -1), 1, colors.grey),
                    ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
                ]

                # 🔥 Row coloring based on risk
                for i, r in enumerate(data["results"], start=1):
                    risk = r.get("risk", "")

                    if risk == "High":
                        bg = colors.red
                    elif risk == "Medium":
                        bg = colors.orange
                    elif risk == "Low":
                        bg = colors.yellow
                    elif risk == "Safe":
                        bg = colors.lightgreen
                    else:
                        continue

                    style.append(('BACKGROUND', (0, i), (-1, i), bg))

                table.setStyle(TableStyle(style))

                elements.append(table)

                doc.build(elements)
            
            elif filename.endswith(".xlsx"):
                wb = Workbook()
                ws = wb.active
                ws.title = "Scan Report"

                # 🔥 TITLE
                ws.merge_cells('A1:F1')
                ws['A1'] = "NETRECON SCAN REPORT"

                # 🔥 HEADER STYLE
                header_fill = PatternFill(start_color="00FFA6", end_color="00FFA6", fill_type="solid")

                headers = [
                    "Type",
                    "Domain",
                    "Country",
                    "City",
                    "Port",
                    "Status",
                    "Service",
                    "Version",
                    "CVE",
                    "Risk"
                ]
                self.table.horizontalHeader().setStretchLastSection(True)
                self.table.resizeColumnsToContents()
                ws.append([])  # empty row
                ws.append(headers)

                for col in range(1, 7):
                    cell = ws.cell(row=3, column=col)
                    cell.fill = header_fill

                # 🔥 RISK COLORS
                colors_map = {
                    "High": PatternFill(start_color="FF4C4C", end_color="FF4C4C", fill_type="solid"),
                    "Medium": PatternFill(start_color="FFA500", end_color="FFA500", fill_type="solid"),
                    "Low": PatternFill(start_color="FFD700", end_color="FFD700", fill_type="solid"),
                    "Safe": PatternFill(start_color="00FF7F", end_color="00FF7F", fill_type="solid"),
                }

                # 🔥 DATA
                for r in data["results"]:
                    row_data = [
                        r.get("type", ""),
                        r.get("domain", ""),
                        str(r.get("port", "")),
                    r.get("status", ""),
                    r.get("service", ""),
                    r.get("risk", ""),
                    r.get("version","Unknown"),
                    r.get("cve","None"),
                    r.get("risk","Unknown")
                ]

                ws.append(row_data)

                risk = r.get("risk", "Unknown")
                fill = colors_map.get(risk)

                if fill:
                    for cell in ws[ws.max_row]:
                        cell.fill = fill

                # 🔥 AUTO COLUMN WIDTH
                for col in ws.columns:
                    max_length = 0
                    col_letter = col[0].column_letter

                    for cell in col:
                        try:
                            if cell.value:
                                max_length = max(max_length, len(str(cell.value)))
                        except:
                            pass

                    ws.column_dimensions[col_letter].width = max_length + 2

                # 🔥 FREEZE HEADER
                ws.freeze_panes = "A4"

                # 🔥 SUMMARY SECTION
                ws.append([])
                ws.append(["Summary"])

                ws.append(["High", self.risk_counts["High"]])
                ws.append(["Medium", self.risk_counts["Medium"]])
                ws.append(["Low", self.risk_counts["Low"]])
                ws.append(["Safe", self.risk_counts["Safe"]])

                wb.save(filename)

            elif filename.endswith(".json"):
                with open(filename, "w") as f:
                    json.dump(data, f, indent=4)

            else:
                with open(filename, "w") as f:
                    f.write("=== NETRECON SCAN REPORT ===\n\n")
                    f.write(f"Target: {data['target']}\n")
                    f.write(f"{data['os']}\n")
                    f.write(f"Total Open Ports: {len(data['results'])}\n\n")

                    f.write("---- OPEN PORTS ----\n")
                    for r in data["results"]:
                        f.write(f"Port: {r['port']} | {r['service']}\n")

            self.status_label.setText("Report saved successfully")

        except Exception as e:
            self.status_label.setText(f"Error: {str(e)}")
    
    def show_details(self, row, column):
        try:
            domain = self.table.item(row, 1).text()
            port = self.table.item(row, 4).text()
            service = self.table.item(row, 6).text()
            version = self.table.item(row, 7).text()
            cve = self.table.item(row, 8).text()
            risk = self.table.item(row, 9).text()

            # 🔥 find message from stored results
            msg = ""
            for r in self.scan_results:
                if r["domain"] == domain and str(r["port"]) == port:
                    msg = r.get("message", "")
                    break

            text = f"""
            Domain: {domain}
            Port: {port}

            Service: {service}
            Version: {version}
            CVE: {cve}
            Risk Level: {risk}

            Reason: {msg}
            """

            QMessageBox.information(self, "Scan Details", text)

        except Exception as e:
            print("Error:", e)
    
    def load_history(self, index):
        if index < 0:
            return

        data = self.history[index]

        self.table.setRowCount(0)

        for r in data["results"]:
            row = self.table.rowCount()
            self.table.insertRow(row)

            self.table.setItem(row, 0, QTableWidgetItem(r["type"]))
            self.table.setItem(row, 1, QTableWidgetItem(r["domain"]))
            self.table.setItem(row, 2, QTableWidgetItem(r.get("country","Unknown")))
            self.table.setItem(row, 3, QTableWidgetItem(r.get("city","Unknown")))
            self.table.setItem(row, 4, QTableWidgetItem(str(r["port"])))
            self.table.setItem(row, 5, QTableWidgetItem(r["status"]))
            self.table.setItem(row, 6, QTableWidgetItem(r["service"]))
            self.table.setItem(row, 7, QTableWidgetItem(r.get("version","Unknown")))
            self.table.setItem(row, 8, QTableWidgetItem(r.get("cve","None")))
            self.table.setItem(row, 9, QTableWidgetItem(r.get("risk","Unknown")))
            self.apply_row_color(
                row,
                r.get("risk", "Unknown")
            )
    
    def show_dashboard(self):
        if not self.scan_results:
            QMessageBox.warning(self, "No Data", "Run a scan first")
            return

        import matplotlib.pyplot as plt

        high = self.risk_counts["High"]
        medium = self.risk_counts["Medium"]
        low = self.risk_counts["Low"]
        safe = self.risk_counts["Safe"]

        labels = []
        sizes = []
        colors = []

        # ✅ Only show non-zero values (clean UI)
        if high > 0:
            labels.append(f"High ({high})")
            sizes.append(high)
            colors.append("#FF4C4C")

        if medium > 0:
            labels.append(f"Medium ({medium})")
            sizes.append(medium)
            colors.append("#FFA500")

        if low > 0:
            labels.append(f"Low ({low})")
            sizes.append(low)
            colors.append("#FFD700")

        if safe > 0:
            labels.append(f"Safe ({safe})")
            sizes.append(safe)
            colors.append("#00FF7F")

        plt.figure(figsize=(9, 8))

        wedges, texts, autotexts = plt.pie(
            sizes,
            labels=labels,
            colors=colors,
            autopct='%1.1f%%',
            startangle=140,
            textprops={'fontsize': 10}
        )
        # 🎯 Convert pie → donut
        centre_circle = plt.Circle(
            (0, 0),
            0.65,
            fc='#f5f5f5'
        )
        plt.gca().add_artist(centre_circle)

        score = self.calculate_risk_score()

        plt.title(
            f"NETRECON Security Dashboard\nRisk Score: {score}",
            fontsize=16,
            fontweight="bold"
        )

        plt.axis('equal')

        # ✅ Make percentages readable
        for autotext in autotexts:
            autotext.set_color("black")

        plt.tight_layout()
        plt.subplots_adjust(bottom=0.12)
        
        plt.text(
            0,
            0,
            f"Score\n{score}",
            ha="center",
            va="center",
            fontsize=16,
            fontweight="bold"
        )
        plt.figtext(
            0.5,
            0.05,
            f"High: {high}    Medium: {medium}    Low: {low}    Safe: {safe}",
            ha="center",
            fontsize=11,
            fontweight="bold"
        )
        plt.show()        
    def calculate_risk_score(self):
        total_score = 0

        seen = set()

        for r in self.scan_results:

            key = (
            r["domain"],
            r["port"],
            r["risk"]
        )

            if key in seen:
                continue

            seen.add(key)

            total_score += self.risk_scores.get(
                r["risk"],
                0
            )

        return total_score
# 🔹 Run App
from PyQt5.QtGui import QIcon

if __name__ == "__main__":
    app = QApplication(sys.argv)

    # ✅ FIXED ICON
    app.setWindowIcon(QIcon("icon.png"))

    # ✅ Splash
    pixmap = QPixmap("splash.png")
    splash = QSplashScreen(pixmap)
    splash.show()

    def start_app():
        global login
        login = LoginWindow()
        login.show()
        splash.finish(login)

    QTimer.singleShot(2000, start_app)

    sys.exit(app.exec_())
