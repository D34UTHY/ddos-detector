"""
detection/engine.py
Motor de detecção com janela deslizante por IP e por tipo de protocolo.
"""

import threading
import time
import logging
from collections import defaultdict, deque

from config import THRESHOLDS, WINDOW_SIZE, MAX_TRACKED_IPS, IP_TIMEOUT

logger = logging.getLogger(__name__)


def _empty_window():
    return {
        'SYN':   deque(),
        'UDP':   deque(),
        'ICMP':  deque(),
        'HTTP':  deque(),
        'total': deque(),
        'last_seen': 0.0,
    }


class DetectionEngine:
    def __init__(self):
        self._lock         = threading.RLock()
        self._windows      = defaultdict(_empty_window)   # ip → window
        self._alerts       = deque(maxlen=200)
        self._active       = {}                           # "ip:type" → attack dict
        self._callbacks    = []
        self._total_pkts   = 0
        self._by_type      = defaultdict(int)

    # ── ingestão de pacotes ─────────────────────────────────────────────────
    def process_packet(self, pkt):
        src      = pkt['src_ip']
        now      = pkt['timestamp']
        proto    = pkt['protocol']
        flags    = pkt.get('flags')
        dst_port = pkt.get('dst_port')
        cutoff   = now - WINDOW_SIZE

        with self._lock:
            self._total_pkts += 1
            w = self._windows[src]
            w['last_seen'] = now

            # prune expirados
            for key in ('SYN', 'UDP', 'ICMP', 'HTTP', 'total'):
                while w[key] and w[key][0] < cutoff:
                    w[key].popleft()

            w['total'].append(now)

            if proto == 'TCP':
                # SYN puro (sem ACK)
                if flags is not None:
                    if (flags & 0x02) and not (flags & 0x10):
                        w['SYN'].append(now)
                        self._by_type['SYN'] += 1
                # HTTP: qualquer TCP para portas web
                if dst_port in (80, 8080, 443, 8443, 3000, 8000):
                    w['HTTP'].append(now)
                    self._by_type['HTTP'] += 1

            elif proto == 'UDP':
                w['UDP'].append(now)
                self._by_type['UDP'] += 1

            elif proto == 'ICMP':
                w['ICMP'].append(now)
                self._by_type['ICMP'] += 1

            self._check_attacks(src, w, now)

            if len(self._windows) > MAX_TRACKED_IPS:
                self._gc(now)

    # ── verificação de ataques ──────────────────────────────────────────────
    def _check_attacks(self, src, w, now):
        mapping = {
            'SYN_FLOOD':  ('SYN',  THRESHOLDS['SYN_FLOOD']),
            'UDP_FLOOD':  ('UDP',  THRESHOLDS['UDP_FLOOD']),
            'ICMP_FLOOD': ('ICMP', THRESHOLDS['ICMP_FLOOD']),
            'HTTP_FLOOD': ('HTTP', THRESHOLDS['HTTP_FLOOD']),
        }

        for atype, (key, thresh) in mapping.items():
            rate    = len(w[key]) / WINDOW_SIZE
            akey    = f"{src}:{atype}"

            if rate >= thresh:
                if akey not in self._active:
                    alert = {
                        'id':          int(now * 1000),
                        'timestamp':   now,
                        'src_ip':      src,
                        'attack_type': atype,
                        'rate':        round(rate, 1),
                        'threshold':   thresh,
                        'status':      'DETECTED',
                    }
                    self._active[akey] = dict(alert, peak_rate=rate, start_time=now)
                    self._alerts.appendleft(alert)
                    self._emit('attack_detected', alert)
                else:
                    self._active[akey]['rate']      = round(rate, 1)
                    self._active[akey]['peak_rate'] = max(
                        self._active[akey]['peak_rate'], rate
                    )
            else:
                if akey in self._active:
                    ended = self._active.pop(akey)
                    ended['status']   = 'ENDED'
                    ended['end_time'] = now
                    self._emit('attack_ended', ended)

    def _emit(self, event, data):
        for cb in self._callbacks:
            try:
                cb(event, data)
            except Exception as e:
                logger.error(f"Callback error: {e}")

    def _gc(self, now):
        cutoff    = now - IP_TIMEOUT
        to_remove = [ip for ip, w in self._windows.items() if w['last_seen'] < cutoff]
        for ip in to_remove[:50]:
            del self._windows[ip]

    # ── API pública ─────────────────────────────────────────────────────────
    def register_callback(self, cb):
        self._callbacks.append(cb)

    def inject_packet(self, pkt):
        """Usado pelo simulador — injeta direto sem passar pelo Scapy."""
        self.process_packet(pkt)

    def get_stats(self):
        with self._lock:
            now    = time.time()
            result = []

            for ip, w in self._windows.items():
                t = len(w['total']) / WINDOW_SIZE
                if t <= 0:
                    continue
                result.append({
                    'ip':         ip,
                    'total_rate': round(t, 1),
                    'syn_rate':   round(len(w['SYN'])  / WINDOW_SIZE, 1),
                    'udp_rate':   round(len(w['UDP'])  / WINDOW_SIZE, 1),
                    'icmp_rate':  round(len(w['ICMP']) / WINDOW_SIZE, 1),
                    'http_rate':  round(len(w['HTTP']) / WINDOW_SIZE, 1),
                })

            result.sort(key=lambda x: x['total_rate'], reverse=True)

            return {
                'total_packets':  self._total_pkts,
                'packets_by_type': dict(self._by_type),
                'top_ips':        result[:20],
                'active_attacks': list(self._active.values()),
                'recent_alerts':  list(self._alerts)[:30],
                'timestamp':      now,
            }

    def get_alerts(self):
        with self._lock:
            return list(self._alerts)
