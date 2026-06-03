import os

class Config:
    SECRET_KEY = os.environ.get('SECRET_KEY', 'dev-secret-key-change-in-production')
    SQLALCHEMY_DATABASE_URI = 'sqlite:///nids.db'  # or mysql://user:pass@localhost/nids
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    
    # Detection thresholds
    PORT_SCAN_THRESHOLD = 10          # distinct ports in 5 seconds
    DDOS_PPS_THRESHOLD = 100          # packets per 10 seconds per IP
    BRUTE_FORCE_THRESHOLD = 10        # attempts to sensitive port in 15 sec
    SUSPICIOUS_PROTOCOL_THRESHOLD = 20 # packets of non-TCP/UDP/ICMP in 10 sec
    
    # Time windows (seconds)
    PORT_SCAN_WINDOW = 5
    DDOS_WINDOW = 10
    BRUTE_WINDOW = 15
    PROTOCOL_WINDOW = 10
    
    # Alert cooldown (seconds) - avoid repeated same alert
    ALERT_COOLDOWN = 60
    
    # Network interface for sniffing (None = auto, or 'eth0', 'wlan0')
    SNIFF_INTERFACE = None