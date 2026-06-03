from models import db, Alert
from datetime import datetime
import time

class AlertManager:
    def __init__(self, cooldown_seconds=60):
        self.cooldown = cooldown_seconds
        self.last_alert = {}  # (src_ip, attack_type) -> timestamp
    
    def raise_alert(self, src_ip, attack_type, description, severity='medium'):
        key = (src_ip, attack_type)
        now = time.time()
        if key in self.last_alert and (now - self.last_alert[key]) < self.cooldown:
            return False  # cooldown active
        
        self.last_alert[key] = now
        alert = Alert(
            src_ip=src_ip,
            attack_type=attack_type,
            description=description,
            severity=severity,
            timestamp=datetime.utcnow()
        )
        db.session.add(alert)
        db.session.commit()
        print(f"[ALERT] {attack_type} from {src_ip} - {description}")
        return True

# Global instance
alert_manager = AlertManager(cooldown_seconds=60)