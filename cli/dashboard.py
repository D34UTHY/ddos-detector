"""
cli/dashboard.py
Painel interativo no terminal usando Rich Live.
"""

import time
import threading
import logging

from rich.console import Console
from rich.table import Table
from rich.live import Live
from rich.panel import Panel
from rich.text import Text
from rich.columns import Columns
from rich.layout import Layout
from rich import box

from detection.risk_scorer import calculate_risk

logger  = logging.getLogger(__name__)
console = Console()

_RISK_COLOR = {
    'LOW':      'green',
    'MEDIUM':   'yellow',
    'HIGH':     'orange1',
    'CRITICAL': 'red bold',
}


class CLIDashboard:
    def __init__(self, engine, db):
        self.engine  = engine
        self.db      = db
        self.running = False

    # ── widgets ──────────────────────────────────────────────────────────────
    def _risk_panel(self, score, level, attacks):
        color = _RISK_COLOR.get(level, 'white')
        filled = int(score / 5)
        bar    = f"[{color}]{'█' * filled}[/{color}][dim]{'░' * (20 - filled)}[/dim]"

        t = Text()
        t.append(f"\n  Risco:  ", style='dim')
        t.append(f"{level}\n", style=f"bold {color}")
        t.append(f"  Score:  ", style='dim')
        t.append(f"{score:.1f}/100\n", style=color)
        t.append(f"  {bar}\n\n")
        t.append(f"  Ativos: ", style='dim')
        t.append(
            f"{len(attacks)} ataque(s)\n",
            style='bold red' if attacks else 'green',
        )
        return Panel(t, title='[bold]⚡ Nível de Ameaça[/bold]', border_style=color)

    def _stats_panel(self, stats):
        by_t = stats.get('packets_by_type', {})
        t = Text()
        t.append(f"\n  Total:  ", style='dim')
        t.append(f"{stats.get('total_packets', 0):,}\n", style='bold white')
        t.append(f"  SYN:    ", style='dim')
        t.append(f"{by_t.get('SYN',  0):,}\n", style='yellow')
        t.append(f"  UDP:    ", style='dim')
        t.append(f"{by_t.get('UDP',  0):,}\n", style='blue')
        t.append(f"  ICMP:   ", style='dim')
        t.append(f"{by_t.get('ICMP', 0):,}\n", style='magenta')
        t.append(f"  HTTP:   ", style='dim')
        t.append(f"{by_t.get('HTTP', 0):,}\n", style='green')
        return Panel(t, title='[bold]📦 Totais por Protocolo[/bold]', border_style='dim')

    def _ip_table(self, top_ips):
        tbl = Table(
            title='Top IPs por Volume',
            box=box.SIMPLE_HEAVY,
            header_style='bold cyan',
            border_style='dim',
            min_width=70,
        )
        tbl.add_column('IP de Origem',  style='cyan',    min_width=18)
        tbl.add_column('pps Total',     justify='right', style='white')
        tbl.add_column('SYN',           justify='right', style='yellow')
        tbl.add_column('UDP',           justify='right', style='blue')
        tbl.add_column('ICMP',          justify='right', style='magenta')
        tbl.add_column('HTTP',          justify='right', style='green')

        if not top_ips:
            tbl.add_row('[dim]Aguardando tráfego…[/dim]', '', '', '', '', '')
            return tbl

        for ip in top_ips[:15]:
            rate  = ip['total_rate']
            color = 'red bold' if rate > 100 else ('yellow' if rate > 30 else 'white')
            tbl.add_row(
                ip['ip'],
                f"[{color}]{rate}[/{color}]",
                str(ip['syn_rate']),
                str(ip['udp_rate']),
                str(ip['icmp_rate']),
                str(ip['http_rate']),
            )
        return tbl

    def _alert_table(self, alerts):
        tbl = Table(
            title='Alertas Recentes',
            box=box.SIMPLE_HEAVY,
            header_style='bold red',
            border_style='dim',
            min_width=65,
        )
        tbl.add_column('Horário',  style='dim',    min_width=10)
        tbl.add_column('IP',       style='cyan')
        tbl.add_column('Tipo',     style='yellow')
        tbl.add_column('pps',      justify='right')
        tbl.add_column('Status')

        if not alerts:
            tbl.add_row('[dim]Sem alertas[/dim]', '', '', '', '')
            return tbl

        for a in alerts[:10]:
            ts    = time.strftime('%H:%M:%S', time.localtime(a['timestamp']))
            sc    = 'red' if a.get('status') == 'DETECTED' else 'dim green'
            label = 'ATIVO' if a.get('status') == 'DETECTED' else 'ENCERRADO'
            tbl.add_row(ts, a['src_ip'], a['attack_type'],
                        f"{a['rate']:.1f}", f"[{sc}]{label}[/{sc}]")
        return tbl

    # ── loop principal ───────────────────────────────────────────────────────
    def start(self):
        self.running = True
        with Live(console=console, refresh_per_second=2, screen=False) as live:
            while self.running:
                try:
                    stats         = self.engine.get_stats()
                    score, level  = calculate_risk(stats)
                    alerts        = stats.get('recent_alerts', [])
                    active        = stats.get('active_attacks', [])
                    top_ips       = stats.get('top_ips', [])

                    lay = Layout()
                    lay.split_column(
                        Layout(name='top',    size=10),
                        Layout(name='tables'),
                    )
                    lay['top'].split_row(
                        Layout(self._risk_panel(score, level, active)),
                        Layout(self._stats_panel(stats)),
                    )
                    lay['tables'].split_row(
                        Layout(self._ip_table(top_ips)),
                        Layout(self._alert_table(alerts)),
                    )
                    live.update(lay)
                    time.sleep(1)

                except KeyboardInterrupt:
                    self.running = False

    def stop(self):
        self.running = False
