import re
from datetime import datetime

def is_valid_ip(ip):
    ipv4_pattern = r'^(\d{1,3}\.){3}\d{1,3}$'
    ipv6_pattern = r'^([0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}$'
    if re.match(ipv4_pattern, ip):
        parts = ip.split('.')
        return all(0 <= int(p) <= 255 for p in parts)
    elif re.match(ipv6_pattern, ip):
        return True
    return False

def is_private_ip(ip):
    if ip.startswith('127.') or ip == '::1':
        return True
    if ip.startswith('10.') or ip.startswith('192.168.'):
        return True
    if ip.startswith('172.') and 16 <= int(ip.split('.')[1]) <= 31:
        return True
    if ip.startswith('169.254.'):
        return True
    return False

def normalize_timestamp(ts):
    if isinstance(ts, (int, float)):
        return datetime.fromtimestamp(ts)
    return ts

def hash_ip(ip):
    import hashlib
    return hashlib.sha256(ip.encode()).hexdigest()[:16]