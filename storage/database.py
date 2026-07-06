"""
storage/database.py
Persistência em SQLite: histórico de ataques e séries temporais de stats.
"""

import sqlite3
import threading
import time
import logging

from config import DATABASE_PATH

logger = logging.getLogger(__name__)


class Database:
    def __init__(self):
        self._lock = threading.Lock()
        self._init()

    # ── setup ───────────────────────────────────────────────────────────────
    def _conn(self):
        c = sqlite3.connect(DATABASE_PATH, check_same_thread=False)
        c.row_factory = sqlite3.Row
        return c

    def _init(self):
        with self._lock:
            c = self._conn()
            c.executescript("""
                CREATE TABLE IF NOT EXISTS attacks (
                    id          INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp   REAL    NOT NULL,
                    src_ip      TEXT    NOT NULL,
                    attack_type TEXT    NOT NULL,
                    rate        REAL    NOT NULL DEFAULT 0,
                    peak_rate   REAL             DEFAULT 0,
                    threshold   REAL             DEFAULT 0,
                    duration    REAL             DEFAULT 0,
                    status      TEXT             DEFAULT 'DETECTED',
                    simulated   INTEGER          DEFAULT 0
                );

                CREATE TABLE IF NOT EXISTS packet_stats (
                    id          INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp   REAL    NOT NULL,
                    total_pps   REAL    DEFAULT 0,
                    syn_pps     REAL    DEFAULT 0,
                    udp_pps     REAL    DEFAULT 0,
                    icmp_pps    REAL    DEFAULT 0,
                    http_pps    REAL    DEFAULT 0,
                    risk_score  REAL    DEFAULT 0,
                    risk_level  TEXT    DEFAULT 'LOW'
                );

                CREATE INDEX IF NOT EXISTS idx_atk_ts ON attacks(timestamp);
                CREATE INDEX IF NOT EXISTS idx_atk_ip ON attacks(src_ip);
                CREATE INDEX IF NOT EXISTS idx_sta_ts ON packet_stats(timestamp);
            """)
            c.commit()
            c.close()

    # ── escrita ─────────────────────────────────────────────────────────────
    def log_attack(self, alert):
        with self._lock:
            c = self._conn()
            try:
                c.execute("""
                    INSERT INTO attacks (timestamp, src_ip, attack_type, rate, threshold, peak_rate, status, simulated)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """, (
                    alert.get('timestamp', time.time()),
                    alert.get('src_ip', '?'),
                    alert.get('attack_type', '?'),
                    alert.get('rate', 0),
                    alert.get('threshold', 0),
                    alert.get('rate', 0),
                    'DETECTED',
                    1 if alert.get('simulated') else 0,
                ))
                c.commit()
            except Exception as e:
                logger.error(f"log_attack: {e}")
            finally:
                c.close()

    def close_attack(self, src_ip, attack_type, end_time, peak_rate):
        with self._lock:
            c = self._conn()
            try:
                c.execute("""
                    UPDATE attacks
                    SET status='ENDED', peak_rate=?, duration=?-timestamp
                    WHERE src_ip=? AND attack_type=? AND status='DETECTED'
                    ORDER BY timestamp DESC LIMIT 1
                """, (peak_rate, end_time, src_ip, attack_type))
                c.commit()
            except Exception as e:
                logger.error(f"close_attack: {e}")
            finally:
                c.close()

    def log_stats(self, stats, risk_score, risk_level):
        with self._lock:
            c = self._conn()
            try:
                ips       = stats.get('top_ips', [])
                total_pps = sum(i['total_rate'] for i in ips)
                syn_pps   = sum(i['syn_rate']   for i in ips)
                udp_pps   = sum(i['udp_rate']   for i in ips)
                icmp_pps  = sum(i['icmp_rate']  for i in ips)
                http_pps  = sum(i['http_rate']  for i in ips)
                c.execute("""
                    INSERT INTO packet_stats
                    (timestamp, total_pps, syn_pps, udp_pps, icmp_pps, http_pps, risk_score, risk_level)
                    VALUES (?,?,?,?,?,?,?,?)
                """, (time.time(), total_pps, syn_pps, udp_pps, icmp_pps, http_pps, risk_score, risk_level))
                c.commit()
            except Exception as e:
                logger.error(f"log_stats: {e}")
            finally:
                c.close()

    # ── leitura ─────────────────────────────────────────────────────────────
    def get_attacks(self, limit=50, offset=0, src_ip=None, attack_type=None):
        with self._lock:
            c = self._conn()
            try:
                q, p = "SELECT * FROM attacks WHERE 1=1", []
                if src_ip:
                    q += " AND src_ip=?";      p.append(src_ip)
                if attack_type:
                    q += " AND attack_type=?"; p.append(attack_type)
                q += " ORDER BY timestamp DESC LIMIT ? OFFSET ?"
                p += [limit, offset]
                rows = c.execute(q, p).fetchall()
                return [dict(r) for r in rows]
            except Exception as e:
                logger.error(f"get_attacks: {e}")
                return []
            finally:
                c.close()

    def get_stats_history(self, minutes=60):
        with self._lock:
            c = self._conn()
            try:
                cutoff = time.time() - minutes * 60
                rows = c.execute(
                    "SELECT * FROM packet_stats WHERE timestamp>? ORDER BY timestamp ASC",
                    (cutoff,)
                ).fetchall()
                return [dict(r) for r in rows]
            except Exception as e:
                logger.error(f"get_stats_history: {e}")
                return []
            finally:
                c.close()

    def get_summary(self):
        with self._lock:
            c = self._conn()
            try:
                total  = c.execute("SELECT COUNT(*) FROM attacks").fetchone()[0]
                today  = c.execute(
                    "SELECT COUNT(*) FROM attacks WHERE timestamp>?",
                    (time.time() - 86400,)
                ).fetchone()[0]
                top_ip = c.execute("""
                    SELECT src_ip, COUNT(*) as cnt FROM attacks
                    GROUP BY src_ip ORDER BY cnt DESC LIMIT 1
                """).fetchone()
                by_type = c.execute("""
                    SELECT attack_type, COUNT(*) as cnt FROM attacks
                    GROUP BY attack_type ORDER BY cnt DESC
                """).fetchall()
                return {
                    'total_attacks':  total,
                    'attacks_today':  today,
                    'top_attacker':   dict(top_ip) if top_ip else None,
                    'by_type':        [dict(r) for r in by_type],
                }
            except Exception as e:
                logger.error(f"get_summary: {e}")
                return {}
            finally:
                c.close()
