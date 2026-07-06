"""
cli.py — Entry point da interface de linha de comando.

Uso:
  python cli.py monitor                        # painel ao vivo
  python cli.py simulate --type SYN_FLOOD      # simular ataque
  python cli.py simulate --type ALL            # ataque misto
  python cli.py history                        # histórico de ataques
  python cli.py summary                        # resumo geral
"""

import argparse
import logging
import threading
import time

logging.basicConfig(
    level=logging.WARNING,
    format='%(asctime)s [%(levelname)s] %(name)s: %(message)s',
)


def _start_engine_and_sniffer():
    from detection.engine import DetectionEngine
    from storage.database import Database
    from capture.sniffer import PacketSniffer

    engine  = DetectionEngine()
    db      = Database()
    sniffer = PacketSniffer(engine)

    try:
        sniffer.start()
    except Exception as e:
        print(f"\n[AVISO] Captura ao vivo indisponível: {e}")
        print("[INFO]  Rode como Administrador ou use 'simulate' para testar.\n")

    return engine, db, sniffer


def cmd_monitor(args):
    engine, db, _ = _start_engine_and_sniffer()
    from cli.dashboard import CLIDashboard
    try:
        CLIDashboard(engine, db).start()
    except KeyboardInterrupt:
        print("\nMonitor encerrado.")


def cmd_simulate(args):
    from rich.console import Console
    from simulator.attack_gen import AttackSimulator
    from cli.dashboard import CLIDashboard

    engine, db, _ = _start_engine_and_sniffer()
    console       = CLIDashboard(engine, db)
    sim           = AttackSimulator(engine)

    if args.type == 'ALL':
        print(f"\n▶ Ataque misto por {args.duration}s…")
        sim.run_mixed(duration=args.duration)
    else:
        print(f"\n▶ {args.type} de {args.ip} | {args.duration}s | {args.intensity}× intensidade")
        threading.Thread(
            target=sim.run_attack,
            args=(args.type, args.duration, args.ip, args.intensity),
            daemon=True,
        ).start()

    # Para o dashboard após a simulação encerrar
    def stopper():
        time.sleep(args.duration + 3)
        console.stop()

    threading.Thread(target=stopper, daemon=True).start()
    try:
        console.start()
    except KeyboardInterrupt:
        pass


def cmd_history(args):
    from rich.console import Console
    from rich.table import Table
    from rich import box
    from storage.database import Database

    db      = Database()
    attacks = db.get_attacks(limit=args.limit, attack_type=args.type)
    console = Console()

    tbl = Table(title='Histórico de Ataques', box=box.ROUNDED, header_style='bold red')
    tbl.add_column('Data/Hora',  style='dim')
    tbl.add_column('IP',         style='cyan')
    tbl.add_column('Tipo',       style='yellow')
    tbl.add_column('pps',        justify='right')
    tbl.add_column('Pico (pps)', justify='right')
    tbl.add_column('Status')
    tbl.add_column('Sim?')

    for a in attacks:
        ts    = time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(a['timestamp']))
        sc    = 'red' if a['status'] == 'DETECTED' else 'green'
        label = 'ATIVO' if a['status'] == 'DETECTED' else 'ENCERRADO'
        sim   = '[dim]sim[/dim]' if a.get('simulated') else ''
        tbl.add_row(ts, a['src_ip'], a['attack_type'],
                    f"{a['rate']:.1f}", f"{a.get('peak_rate', 0):.1f}",
                    f"[{sc}]{label}[/{sc}]", sim)

    console.print(tbl)


def cmd_summary(args):
    from rich.console import Console
    from rich.panel import Panel
    from rich.text import Text
    from storage.database import Database

    db      = Database()
    data    = db.get_summary()
    console = Console()
    t       = Text()

    t.append('\n  Total de Ataques:  ', style='dim')
    t.append(f"{data.get('total_attacks', 0)}\n", style='bold white')
    t.append('  Ataques Hoje:      ', style='dim')
    t.append(f"{data.get('attacks_today', 0)}\n", style='bold yellow')

    top = data.get('top_attacker')
    if top:
        t.append('  IP Mais Ativo:     ', style='dim')
        t.append(f"{top['src_ip']} ({top['cnt']} vezes)\n", style='bold red')

    by_type = data.get('by_type', [])
    if by_type:
        t.append('\n  Por tipo:\n', style='dim')
        for row in by_type:
            t.append(f"    {row['attack_type']}: ", style='yellow')
            t.append(f"{row['cnt']}\n", style='white')

    console.print(Panel(t, title='[bold]Resumo do Detector[/bold]', border_style='cyan'))


# ── CLI ─────────────────────────────────────────────────────────────────────
def main():
    parser = argparse.ArgumentParser(
        prog='ddos-detector',
        description='DDoS Attack Detector — Interface de Linha de Comando',
    )
    sub = parser.add_subparsers(dest='cmd', metavar='COMANDO')

    # monitor
    sub.add_parser('monitor', help='Painel ao vivo no terminal')

    # simulate
    p_sim = sub.add_parser('simulate', help='Simular um ataque')
    p_sim.add_argument('--type', default='SYN_FLOOD',
                       choices=['SYN_FLOOD', 'UDP_FLOOD', 'ICMP_FLOOD', 'HTTP_FLOOD', 'ALL'])
    p_sim.add_argument('--duration',  type=int,   default=15,     help='Duração em segundos')
    p_sim.add_argument('--ip',        default='10.0.0.99',        help='IP simulado do atacante')
    p_sim.add_argument('--intensity', type=float, default=2.0,    help='Multiplicador de intensidade')

    # history
    p_his = sub.add_parser('history', help='Histórico de ataques')
    p_his.add_argument('--limit', type=int, default=20)
    p_his.add_argument('--type',  default=None, dest='type')

    # summary
    sub.add_parser('summary', help='Resumo geral')

    args = parser.parse_args()
    if not args.cmd:
        parser.print_help()
        return

    dispatch = {
        'monitor':  cmd_monitor,
        'simulate': cmd_simulate,
        'history':  cmd_history,
        'summary':  cmd_summary,
    }
    dispatch[args.cmd](args)


if __name__ == '__main__':
    main()
