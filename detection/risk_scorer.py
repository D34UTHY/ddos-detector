"""
detection/risk_scorer.py
Calcula o score de risco global (0–100) e o nível correspondente.
"""

from config import THRESHOLDS, RISK_WEIGHTS, RISK_BANDS


def calculate_risk(stats):
    """Retorna (score: float, level: str)."""
    active = stats.get('active_attacks', [])

    if not active:
        # Calcula proximidade dos top IPs em relação aos limiares
        top_ips = stats.get('top_ips', [])
        if not top_ips:
            return 0.0, 'LOW'

        max_ratio = 0.0
        for ip in top_ips[:5]:
            ratios = [
                ip['syn_rate']  / THRESHOLDS['SYN_FLOOD'],
                ip['udp_rate']  / THRESHOLDS['UDP_FLOOD'],
                ip['icmp_rate'] / THRESHOLDS['ICMP_FLOOD'],
                ip['http_rate'] / THRESHOLDS['HTTP_FLOOD'],
            ]
            max_ratio = max(max_ratio, max(ratios))

        score = min(max_ratio * 40, 24.9)   # teto de 24.9 sem ataque ativo
    else:
        scores = []
        for a in active:
            atype  = a.get('attack_type', '')
            rate   = a.get('rate', 0)
            thresh = THRESHOLDS.get(atype, 1)
            weight = RISK_WEIGHTS.get(atype, 0.8)
            ratio  = rate / thresh
            scores.append(min(ratio * weight * 80, 100))

        base  = max(scores)
        bonus = (len(active) - 1) * 5          # múltiplos ataques aumentam score
        score = min(base + bonus, 100)

    return round(score, 1), _level(score)


def _level(score):
    for (lo, hi), (name, _) in RISK_BANDS.items():
        if lo <= score < hi:
            return name
    return 'LOW'


def get_risk_color(level):
    colors = {
        'LOW':      '#22C55E',
        'MEDIUM':   '#F5A623',
        'HIGH':     '#F97316',
        'CRITICAL': '#E53E3E',
    }
    return colors.get(level, '#64748B')
