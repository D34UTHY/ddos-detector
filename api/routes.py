"""
api/routes.py
Flask REST API + Socket.IO para o painel web.
"""

import os
import threading
import time
import logging

from flask import Flask, jsonify, request, send_from_directory
from flask_socketio import SocketIO

from detection.risk_scorer import calculate_risk, get_risk_color
from config import FLASK_HOST, FLASK_PORT, EMIT_INTERVAL

logger = logging.getLogger(__name__)

BASE_DIR     = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FRONTEND_DIR = os.path.join(BASE_DIR, 'frontend')


def create_app(engine, db):
    app      = Flask(__name__, static_folder=FRONTEND_DIR, static_url_path='')
    app.config['SECRET_KEY'] = 'ddos-detector-2024'
    socketio = SocketIO(app, cors_allowed_origins='*', async_mode='threading')

    # ── callback do engine → eventos Socket.IO ──────────────────────────────
    def on_event(event, data):
        if event == 'attack_detected':
            db.log_attack(data)
            socketio.emit('attack_alert', data)
        elif event == 'attack_ended':
            db.close_attack(
                data['src_ip'], data['attack_type'],
                data.get('end_time', time.time()),
                data.get('peak_rate', 0),
            )
            socketio.emit('attack_ended', data)

    engine.register_callback(on_event)

    # ── thread de emissão periódica de stats ────────────────────────────────
    _stat_counter = [0]

    def emit_loop():
        while True:
            try:
                stats             = engine.get_stats()
                risk_score, level = calculate_risk(stats)

                _stat_counter[0] += 1
                if _stat_counter[0] % 5 == 0:
                    db.log_stats(stats, risk_score, level)

                socketio.emit('stats_update', {
                    **stats,
                    'risk_score': risk_score,
                    'risk_level': level,
                    'risk_color': get_risk_color(level),
                })
            except Exception as e:
                logger.error(f"emit_loop: {e}")
            time.sleep(EMIT_INTERVAL)

    threading.Thread(target=emit_loop, daemon=True).start()

    # ── rotas ────────────────────────────────────────────────────────────────
    @app.route('/')
    def index():
        return app.send_static_file('index.html')

    @app.route('/api/stats')
    def get_stats():
        stats             = engine.get_stats()
        risk_score, level = calculate_risk(stats)
        return jsonify({**stats, 'risk_score': risk_score,
                        'risk_level': level, 'risk_color': get_risk_color(level)})

    @app.route('/api/attacks')
    def get_attacks():
        return jsonify(db.get_attacks(
            limit       = request.args.get('limit', 50, type=int),
            offset      = request.args.get('offset', 0, type=int),
            src_ip      = request.args.get('ip'),
            attack_type = request.args.get('type'),
        ))

    @app.route('/api/history')
    def get_history():
        return jsonify(db.get_stats_history(
            minutes=request.args.get('minutes', 60, type=int)
        ))

    @app.route('/api/summary')
    def get_summary():
        return jsonify(db.get_summary())

    @app.route('/api/simulate', methods=['POST'])
    def simulate():
        from simulator.attack_gen import AttackSimulator
        body      = request.json or {}
        atype     = body.get('type', 'SYN_FLOOD')
        duration  = int(body.get('duration', 15))
        src_ip    = body.get('src_ip', '10.0.0.99')
        intensity = float(body.get('intensity', 2.0))

        sim = AttackSimulator(engine)
        threading.Thread(
            target=sim.run_attack,
            args=(atype, duration, src_ip, intensity),
            daemon=True,
        ).start()

        return jsonify({'status': 'started', 'type': atype,
                        'duration': duration, 'src_ip': src_ip})

    @app.route('/api/simulate/mixed', methods=['POST'])
    def simulate_mixed():
        from simulator.attack_gen import AttackSimulator
        duration = int((request.json or {}).get('duration', 20))
        sim      = AttackSimulator(engine)
        sim.run_mixed(duration=duration)
        return jsonify({'status': 'started', 'type': 'MIXED', 'duration': duration})

    return app, socketio
