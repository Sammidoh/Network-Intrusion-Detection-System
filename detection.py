import time
from collections import defaultdict
from alerts import alert_manager

class DetectionEngine:
    def __init__(self, config):
        self.config = config
        # Tracking structures
        self.ip_packets = defaultdict(list)          # src_ip -> list of timestamps
        self.ip_ports = defaultdict(dict)            # src_ip -> {dst_port: last_seen}
        self.ip_brute = defaultdict(list)            # src_ip -> timestamps of attempts to sensitive ports
        self.ip_protocols = defaultdict(lambda: defaultdict(list))  # src_ip -> protocol -> timestamps
        
    def update_packet(self, pkt_info):
        src_ip = pkt_info['src_ip']
        dst_port = pkt_info.get('dst_port')
        protocol = pkt_info['protocol']
        timestamp = pkt_info['timestamp']
        
        # Skip blocked IPs (checked earlier, but safe)
        if not src_ip or src_ip == '0.0.0.0':
            return
        
        now = timestamp if timestamp else time.time()
        
        # 1. DDoS / Traffic spike detection (packet rate per IP)
        self.ip_packets[src_ip].append(now)
        self._clean_old(self.ip_packets[src_ip], self.config.DDOS_WINDOW)
        if len(self.ip_packets[src_ip]) >= self.config.DDOS_PPS_THRESHOLD:
            alert_manager.raise_alert(
                src_ip, 'DDoS Spike',
                f'IP {src_ip} sent {len(self.ip_packets[src_ip])} packets in {self.config.DDOS_WINDOW}s',
                severity='high'
            )
        
        # 2. Port scanning: distinct destination ports in short time window
        if dst_port and dst_port > 0:
            self.ip_ports[src_ip][dst_port] = now
            # Clean old ports from dict
            old_ports = [p for p, ts in self.ip_ports[src_ip].items() if now - ts > self.config.PORT_SCAN_WINDOW]
            for p in old_ports:
                del self.ip_ports[src_ip][p]
            if len(self.ip_ports[src_ip]) >= self.config.PORT_SCAN_THRESHOLD:
                alert_manager.raise_alert(
                    src_ip, 'Port Scan',
                    f'IP {src_ip} scanned {len(self.ip_ports[src_ip])} distinct ports in {self.config.PORT_SCAN_WINDOW}s',
                    severity='medium'
                )
        
        # 3. Brute force login attempts (sensitive ports: 22, 21, 80, 443, 3389, 8080)
        sensitive_ports = {22, 21, 80, 443, 3389, 8080}
        if dst_port and dst_port in sensitive_ports:
            self.ip_brute[src_ip].append(now)
            self._clean_old(self.ip_brute[src_ip], self.config.BRUTE_WINDOW)
            if len(self.ip_brute[src_ip]) >= self.config.BRUTE_FORCE_THRESHOLD:
                alert_manager.raise_alert(
                    src_ip, 'Brute Force',
                    f'IP {src_ip} made {len(self.ip_brute[src_ip])} attempts to port {dst_port} in {self.config.BRUTE_WINDOW}s',
                    severity='high'
                )
        
        # 4. Unusual protocol usage (non-TCP/UDP/ICMP with high volume)
        if protocol not in ['TCP', 'UDP', 'ICMP']:
            self.ip_protocols[src_ip][protocol].append(now)
            self._clean_old(self.ip_protocols[src_ip][protocol], self.config.PROTOCOL_WINDOW)
            if len(self.ip_protocols[src_ip][protocol]) >= self.config.SUSPICIOUS_PROTOCOL_THRESHOLD:
                alert_manager.raise_alert(
                    src_ip, 'Unusual Protocol',
                    f'IP {src_ip} sent {len(self.ip_protocols[src_ip][protocol])} {protocol} packets in {self.config.PROTOCOL_WINDOW}s',
                    severity='medium'
                )
        
        # 5. Suspicious IP activity: aggregate if multiple alert types triggered
        # This is indirectly covered; we can also track overall suspicious behavior
        # For simplicity, we rely on the above alerts.
        
    def _clean_old(self, timestamps_list, window_secs):
        now = time.time()
        while timestamps_list and now - timestamps_list[0] > window_secs:
            timestamps_list.pop(0)