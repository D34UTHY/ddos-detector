"""
simulator/attack_gen.py
Gera tráfego sintético e injeta direto no engine de detecção.
Não envia pacotes reais — seguro para uso em qualquer ambiente.
"""

import time
import random
import threading
import logging

from config import THRESHOLDS

logger = logging.getLogger(__name__)

# Configuração por tipo de ataque
PROFILES = {
    'SYN_FLOOD': {
        'protocol': 'TCP',
        'flags':    0x02,   # SYN puro
        'dst_port': 80,
    },
    'UDP_FLOOD': {
        'protocol': 'UDP',
        'flags':    None,
        'dst_port': 53,
    },
    'ICMP_FLOOD': {
        'protocol': 'ICMP',
        'flags':    None,
        'dst_port': None,
    },
    'HTTP_FLOOD': {
        'protocol': 'TCP',
        'flags':    0x18,   # PSH+ACK (simula requisições HTTP)
        'dst_port': 80,
    },
}


class AttackSimulator:
    def __init__(self, engine):
        self.engine   = engine
        self._running = False

    def run_attack(self, attack_type: str, duration: int, src_ip: str, intensity: float = 2.0):
        profile = PROFILES.get(attack_type)
        if not profile:
            logger.error(f"Tipo desconhecido: {attack_type}")
            return

        thresh     = THRESHOLDS.get(attack_type, 100)
        target_pps = int(thresh * intensity)
        interval   = 1.0 / target_pps

        logger.info(f"[SIM] {attack_type} | {src_ip} | {target_pps} pps | {duration}s")
        self._running = True

        end = time.time() + duration
        while time.time() < end and self._running:
            self.engine.inject_packet({
                'src_ip':    src_ip,
                'dst_ip':    '192.168.1.1',
                'protocol':  profile['protocol'],
                'flags':     profile['flags'],
                'dst_port':  profile['dst_port'],
                'size':      random.randint(64, 1500),
                'timestamp': time.time(),
                'simulated': True,
            })
            time.sleep(interval)

        logger.info(f"[SIM] {attack_type} encerrado")

    def run_mixed(self, duration: int = 20):
        """Dispara SYN + UDP + ICMP simultaneamente de IPs diferentes."""
        attacks = [
            ('SYN_FLOOD',  '10.0.0.1', 2.0),
            ('UDP_FLOOD',  '10.0.0.2', 2.0),
            ('ICMP_FLOOD', '10.0.0.3', 2.0),
        ]
        threads = []
        for atype, ip, intensity in attacks:
            t = threading.Thread(
                target=self.run_attack,
                args=(atype, duration, ip, intensity),
                daemon=True,
            )
            t.start()
            threads.append(t)
        return threads

    def stop(self):
        self._running = False
