import threading
import queue
import time
from scapy.all import sniff, IP, TCP, UDP, ICMP
from detection import DetectionEngine
from models import db, PacketLog
from config import Config

packet_queue = queue.Queue(maxsize=10000)

def packet_callback(packet):
    """Callback for Scapy sniff – extracts basic info and enqueues."""
    if not packet.haslayer(IP):
        return
    try:
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst
        proto = packet[IP].proto
        protocol_name = {6: 'TCP', 17: 'UDP', 1: 'ICMP'}.get(proto, f'IP-{proto}')
        src_port = None
        dst_port = None
        if packet.haslayer(TCP):
            src_port = packet[TCP].sport
            dst_port = packet[TCP].dport
        elif packet.haslayer(UDP):
            src_port = packet[UDP].sport
            dst_port = packet[UDP].dport
        packet_size = len(packet)
        timestamp = time.time()
        
        pkt_info = {
            'src_ip': src_ip,
            'dst_ip': dst_ip,
            'protocol': protocol_name,
            'src_port': src_port,
            'dst_port': dst_port,
            'packet_size': packet_size,
            'timestamp': timestamp,
            'raw_summary': packet.summary()
        }
        packet_queue.put(pkt_info)
    except Exception as e:
        print(f"Error processing packet: {e}")

def start_sniffing(interface=None):
    """Start packet capture in a background thread."""
    def sniff_thread():
        print(f"Starting packet capture on interface {interface or 'default'}")
        sniff(iface=interface, prn=packet_callback, store=False, timeout=None)
    
    thread = threading.Thread(target=sniff_thread, daemon=True)
    thread.start()
    return thread

def process_packets(detection_engine, config):
    """Worker thread that consumes packets from queue, updates detection & DB."""
    while True:
        try:
            pkt_info = packet_queue.get(timeout=1)
        except queue.Empty:
            continue
        
        # Check if src_ip is blocked (import inside to avoid circular)
        from models import BlockedIP
        blocked = BlockedIP.query.filter_by(ip_address=pkt_info['src_ip']).first()
        if blocked and (blocked.expires_at is None or blocked.expires_at > time.time()):
            continue  # skip blocked IP
        
        # Update detection engine
        detection_engine.update_packet(pkt_info)
        
        # Log to database
        try:
            log = PacketLog(
                src_ip=pkt_info['src_ip'],
                dst_ip=pkt_info['dst_ip'],
                protocol=pkt_info['protocol'],
                src_port=pkt_info['src_port'],
                dst_port=pkt_info['dst_port'],
                packet_size=pkt_info['packet_size'],
                raw_summary=pkt_info['raw_summary']
            )
            db.session.add(log)
            db.session.commit()
        except Exception as e:
            db.session.rollback()
            print(f"DB log error: {e}")