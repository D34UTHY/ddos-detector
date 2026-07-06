"""
capture/sniffer.py
Captura de pacotes ao vivo via Scapy (requer Npcap no Windows).
"""

import threading
import time
import logging

logger = logging.getLogger(__name__)


class PacketSniffer:
    def __init__(self, engine):
        self.engine = engine
        self._sniffer = None
        self._running = False
        self._lock = threading.Lock()
        self._packet_count = 0

    # ── processamento de cada pacote ────────────────────────────────────────
    def _process(self, packet):
        try:
            from scapy.layers.inet import IP, TCP, UDP, ICMP

            if not packet.haslayer(IP):
                return

            src_ip   = packet[IP].src
            dst_ip   = packet[IP].dst
            protocol = None
            flags    = None
            dst_port = None
            size     = len(packet)

            if packet.haslayer(TCP):
                protocol = 'TCP'
                flags    = int(packet[TCP].flags)
                dst_port = packet[TCP].dport
            elif packet.haslayer(UDP):
                protocol = 'UDP'
                dst_port = packet[UDP].dport
            elif packet.haslayer(ICMP):
                protocol = 'ICMP'
            else:
                return

            with self._lock:
                self._packet_count += 1

            self.engine.process_packet({
                'src_ip':    src_ip,
                'dst_ip':    dst_ip,
                'protocol':  protocol,
                'flags':     flags,
                'dst_port':  dst_port,
                'size':      size,
                'timestamp': time.time(),
                'simulated': False,
            })

        except Exception as e:
            logger.debug(f"Erro ao processar pacote: {e}")

    # ── controle ────────────────────────────────────────────────────────────
    def start(self):
        from scapy.all import AsyncSniffer
        from config import INTERFACE

        self._running = True
        self._sniffer = AsyncSniffer(
            iface=INTERFACE,
            filter="ip and (tcp or udp or icmp)",
            prn=self._process,
            store=False,
        )
        self._sniffer.start()
        logger.info(f"Sniffer iniciado | interface: {INTERFACE or 'auto'}")

    def stop(self):
        self._running = False
        if self._sniffer:
            try:
                self._sniffer.stop()
            except Exception:
                pass
        logger.info("Sniffer encerrado")

    def get_and_reset_count(self):
        with self._lock:
            c = self._packet_count
            self._packet_count = 0
            return c
