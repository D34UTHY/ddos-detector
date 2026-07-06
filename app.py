"""
app.py — Entry point do painel web.
Execute com: python app.py
Requer privilégios de administrador para captura de pacotes.
"""

import sys
import logging

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s [%(levelname)s] %(name)s: %(message)s',
    datefmt='%H:%M:%S',
)
logger = logging.getLogger(__name__)

BANNER = """
╔══════════════════════════════════════════╗
║       DDoS Attack Detector  v1.0        ║
║       Modo: Painel Web                  ║
╚══════════════════════════════════════════╝
"""


def main():
    from detection.engine import DetectionEngine
    from storage.database import Database
    from api.routes import create_app
    from capture.sniffer import PacketSniffer
    from config import FLASK_HOST, FLASK_PORT

    print(BANNER)

    engine   = DetectionEngine()
    db       = Database()
    app, sio = create_app(engine, db)

    # Tenta iniciar captura ao vivo
    sniffer = PacketSniffer(engine)
    try:
        sniffer.start()
        logger.info("✓ Captura de pacotes ao vivo ativada")
    except Exception as e:
        logger.warning(f"✗ Captura ao vivo indisponível: {e}")
        logger.warning("  → Rode como Administrador e verifique se o Npcap está instalado.")
        logger.warning("  → Use o Simulador no painel para testar a detecção.")

    logger.info(f"Painel web disponível em → http://localhost:{FLASK_PORT}")
    sio.run(app, host=FLASK_HOST, port=FLASK_PORT,
            debug=False, allow_unsafe_werkzeug=True)


if __name__ == '__main__':
    main()
