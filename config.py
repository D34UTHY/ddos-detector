# ─────────────────────────────────────────────────────────────────────────────
# config.py — Configurações globais do DDoS Detector
# ─────────────────────────────────────────────────────────────────────────────

# Limiares de detecção (pacotes por segundo)
THRESHOLDS = {
    'SYN_FLOOD':  50,
    'UDP_FLOOD':  200,
    'ICMP_FLOOD': 50,
    'HTTP_FLOOD': 100,
}

# Janela deslizante em segundos
WINDOW_SIZE = 10

# Peso de risco por tipo de ataque
RISK_WEIGHTS = {
    'SYN_FLOOD':  1.0,
    'UDP_FLOOD':  0.8,
    'ICMP_FLOOD': 0.7,
    'HTTP_FLOOD': 0.9,
}

# Bandas de risco: (min, max) → (nome, cor hex)
RISK_BANDS = {
    (0,  25):  ('LOW',      '#22C55E'),
    (25, 50):  ('MEDIUM',   '#F5A623'),
    (50, 75):  ('HIGH',     '#F97316'),
    (75, 101): ('CRITICAL', '#E53E3E'),
}

# Banco de dados
DATABASE_PATH = 'ddos_detector.db'

# Servidor web
FLASK_HOST = '0.0.0.0'
FLASK_PORT = 5000

# Interface de rede (None = auto-detectar)
INTERFACE = 'Wi-Fi'

# Intervalo de emissão de stats via Socket.IO (segundos)
EMIT_INTERVAL = 1

# Máximo de IPs rastreados simultaneamente
MAX_TRACKED_IPS = 500

# Tempo de inatividade para remover IP do rastreamento (segundos)
IP_TIMEOUT = 60
