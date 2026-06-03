from flask import Flask, render_template, request, redirect, url_for, session, jsonify
from functools import wraps
from datetime import datetime, timedelta
import threading
import time

from config import Config
from models import db, User, Alert, BlockedIP, PacketLog
from detection import DetectionEngine
from capture import start_sniffing, process_packets
from alerts import alert_manager

app = Flask(__name__)
app.config.from_object(Config)
db.init_app(app)

detection_engine = DetectionEngine(Config)

def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user_id' not in session:
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated_function

def admin_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user_id' not in session:
            return redirect(url_for('login'))
        user = User.query.get(session['user_id'])
        if not user or not user.is_admin:
            return "Access denied (admin only)", 403
        return f(*args, **kwargs)
    return decorated_function

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form.get('username')
        password = request.form.get('password')
        user = User.query.filter_by(username=username).first()
        if user and user.check_password(password):
            session['user_id'] = user.id
            session['username'] = user.username
            return redirect(url_for('dashboard'))
        else:
            return render_template('login.html', error='Invalid credentials')
    return render_template('login.html')

@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('login'))

@app.route('/')
@login_required
def dashboard():
    return render_template('dashboard.html')

@app.route('/live')
@login_required
def live():
    return render_template('live.html')

@app.route('/alerts')
@login_required
def alerts_page():
    return render_template('alerts.html')

@app.route('/analytics')
@login_required
def analytics():
    return render_template('analytics.html')

@app.route('/admin')
@login_required
@admin_required
def admin_panel():
    return render_template('admin.html')

# ---------- API ENDPOINTS ----------
@app.route('/api/stats')
@login_required
def api_stats():
    total_packets = PacketLog.query.count()
    total_alerts = Alert.query.count()
    high_alerts = Alert.query.filter_by(severity='high').count()
    blocked_ips = BlockedIP.query.count()
    return jsonify({
        'total_packets': total_packets,
        'total_alerts': total_alerts,
        'high_alerts': high_alerts,
        'blocked_ips': blocked_ips
    })

@app.route('/api/alerts/recent')
@login_required
def api_recent_alerts():
    limit = request.args.get('limit', 20, type=int)
    alerts = Alert.query.order_by(Alert.timestamp.desc()).limit(limit).all()
    return jsonify([{
        'id': a.id,
        'timestamp': a.timestamp.isoformat(),
        'src_ip': a.src_ip,
        'attack_type': a.attack_type,
        'description': a.description,
        'severity': a.severity,
        'is_resolved': a.is_resolved
    } for a in alerts])

@app.route('/api/traffic/recent')
@login_required
def api_recent_traffic():
    limit = request.args.get('limit', 30, type=int)
    packets = PacketLog.query.order_by(PacketLog.timestamp.desc()).limit(limit).all()
    return jsonify([{
        'timestamp': p.timestamp.isoformat(),
        'src_ip': p.src_ip,
        'dst_ip': p.dst_ip,
        'protocol': p.protocol,
        'src_port': p.src_port,
        'dst_port': p.dst_port,
        'size': p.packet_size
    } for p in packets])

@app.route('/api/traffic/protocol-stats')
@login_required
def api_protocol_stats():
    from sqlalchemy import func
    stats = db.session.query(PacketLog.protocol, func.count(PacketLog.id)).group_by(PacketLog.protocol).all()
    return jsonify([{'protocol': p[0], 'count': p[1]} for p in stats])

@app.route('/api/alerts/timeline')
@login_required
def api_alerts_timeline():
    hours = 24
    now = datetime.utcnow()
    labels = []
    data = []
    for i in range(hours):
        hour_start = now - timedelta(hours=hours-i)
        hour_end = hour_start + timedelta(hours=1)
        count = Alert.query.filter(Alert.timestamp >= hour_start, Alert.timestamp < hour_end).count()
        labels.append(hour_start.strftime('%H:00'))
        data.append(count)
    return jsonify({'labels': labels, 'data': data})

@app.route('/api/block', methods=['POST'])
@login_required
@admin_required
def block_ip():
    ip = request.json.get('ip')
    reason = request.json.get('reason', 'Manual block')
    duration_hours = request.json.get('duration_hours')

    if not ip:
        return jsonify({'error': 'IP required'}), 400

    existing = BlockedIP.query.filter_by(ip_address=ip).first()
    if existing:
        return jsonify({'error': 'IP already blocked'}), 400

    expires_at = None
    if duration_hours:
        expires_at = datetime.utcnow() + timedelta(hours=duration_hours)

    blocked = BlockedIP(ip_address=ip, reason=reason, expires_at=expires_at)
    db.session.add(blocked)
    db.session.commit()
    return jsonify({'message': f'IP {ip} blocked'})

@app.route('/api/unblock', methods=['POST'])
@login_required
@admin_required
def unblock_ip():
    ip = request.json.get('ip')
    blocked = BlockedIP.query.filter_by(ip_address=ip).first()
    if not blocked:
        return jsonify({'error': 'IP not found'}), 404
    db.session.delete(blocked)
    db.session.commit()
    return jsonify({'message': f'IP {ip} unblocked'})

@app.route('/api/blocked-ips')
@login_required
def api_blocked_ips():
    ips = BlockedIP.query.all()
    return jsonify([{'ip': b.ip_address, 'reason': b.reason, 'expires': b.expires_at.isoformat() if b.expires_at else None} for b in ips])

@app.route('/api/alerts/resolve/<int:alert_id>', methods=['POST'])
@login_required
@admin_required
def resolve_alert(alert_id):
    alert = Alert.query.get_or_404(alert_id)
    alert.is_resolved = True
    db.session.commit()
    return jsonify({'message': 'Alert resolved'})

if __name__ == '__main__':
    with app.app_context():
        db.create_all()
        if not User.query.filter_by(username='admin').first():
            admin = User(username='admin')
            admin.set_password('password123')
            db.session.add(admin)
            db.session.commit()
            print("Created admin user: admin / password123")

    sniff_thread = start_sniffing(interface=Config.SNIFF_INTERFACE)
    processor_thread = threading.Thread(target=process_packets, args=(detection_engine, Config), daemon=True)
    processor_thread.start()

    def cleanup_old_logs():
        while True:
            time.sleep(3600)
            with app.app_context():
                cutoff = datetime.utcnow() - timedelta(days=1)
                deleted = PacketLog.query.filter(PacketLog.timestamp < cutoff).delete()
                db.session.commit()
                print(f"Cleaned up {deleted} old packet logs")

    cleanup_thread = threading.Thread(target=cleanup_old_logs, daemon=True)
    cleanup_thread.start()

    app.run(host='0.0.0.0', port=5000, debug=False, use_reloader=False)