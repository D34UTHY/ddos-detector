# DDoS Attack Detector

Monitor de segurança de rede em tempo real. Captura pacotes via Scapy, analisa padrões de tráfego com janela deslizante e detecta SYN Flood, UDP Flood, ICMP Flood e HTTP Flood. Inclui painel web com Socket.IO, interface de terminal com Rich e simulador de ataques embutido.

![Python](https://img.shields.io/badge/Python-3.10+-blue?style=flat-square&logo=python)
![Flask](https://img.shields.io/badge/Flask-3.0-lightgrey?style=flat-square&logo=flask)
![Scapy](https://img.shields.io/badge/Scapy-2.5-green?style=flat-square)
![Rich](https://img.shields.io/badge/Rich-13.7-orange?style=flat-square)
![SQLite](https://img.shields.io/badge/SQLite-3-blue?style=flat-square&logo=sqlite)

---

## Como funciona

Cada pacote IP capturado é registrado em uma janela deslizante de 10 segundos por IP de origem. Quando a taxa de pacotes de um determinado protocolo ultrapassa o limiar configurado, o motor de detecção emite um alerta, calcula um score de risco (0–100) e atualiza o painel em tempo real via WebSocket.

O simulador injeta pacotes diretamente no motor de detecção, sem gerar tráfego real na rede — útil para demonstrar o projeto sem precisar de Npcap instalado.

---

## Pré-requisitos

| Requisito | Observação |
|-----------|-----------|
| Python 3.10+ | https://www.python.org/downloads/ |
| Npcap | Obrigatório para captura real. https://npcap.com/#download |
| Terminal como Administrador | Sem isso, o Scapy não consegue abrir a interface de rede |

> Durante a instalação do Npcap, marque **"Install Npcap in WinPcap API-compatible Mode"**.

---

## Instalação

```bash
git clone https://github.com/seu-usuario/ddos-detector.git
cd ddos-detector

python -m venv venv
venv\Scripts\activate

pip install -r requirements.txt
```

---

## Configuração da interface de rede

Antes de rodar, identifique qual interface o Scapy enxerga na sua máquina:

```bash
python -c "from scapy.all import get_working_ifaces; [print(i.name, '|', i.description) for i in get_working_ifaces()]"
```

Exemplo de saída:
```
Wi-Fi      | Intel(R) Wireless-AC 9462
Ethernet 3 | VirtualBox Host-Only Ethernet Adapter
Tailscale  | Tailscale Tunnel
```

Edite `config.py` e defina a interface correta:

```python
INTERFACE = 'Wi-Fi'      # ou 'Ethernet', dependendo da sua máquina
```

> Deixar `INTERFACE = None` faz o Scapy escolher automaticamente — no Windows isso frequentemente resulta na interface errada.

---

## Uso

> Sempre rode como **Administrador**.

### Painel web

```bash
python app.py
```

Acesse: `http://localhost:5000`

### Terminal (Rich)

```bash
# Monitor ao vivo
python cli.py monitor

# Histórico de ataques
python cli.py history
python cli.py history --limit 50 --type SYN_FLOOD

# Resumo geral
python cli.py summary
```

---

## Testando a detecção

### Opção 1 — Simulador embutido (sem tráfego real, não precisa de Npcap)

Via painel web: use o card **"Simulador de Ataque"** no canto inferior direito.

Via terminal:

```bash
# Ataque único
python cli.py simulate --type SYN_FLOOD --duration 15 --intensity 2.0

# Todos os tipos simultâneos
python cli.py simulate --type ALL --duration 20

# Parâmetros disponíveis
#   --type       SYN_FLOOD | UDP_FLOOD | ICMP_FLOOD | HTTP_FLOOD | ALL
#   --duration   duração em segundos
#   --ip         IP fictício do atacante (ex: 10.0.0.99)
#   --intensity  multiplicador sobre o limiar (2.0 = 2× o limite)
```

### Opção 2 — Tráfego real com ping flood (Windows)

Descubra seu IP local:

```bash
ipconfig
# Anote o IPv4 da interface Wi-Fi ou Ethernet — ex: 192.168.1.100
```

Abra 3 ou 4 terminais como Administrador e rode em cada um:

```bash
ping -t -l 65500 192.168.1.100
```

> **Importante:** use seu IP local (192.168.x.x), não `127.0.0.1`. O Scapy captura na interface de rede física — o loopback é invisível para ele.

Um único `ping -t` raramente passa do limiar de 50 pps no Windows. Rodar múltiplos em paralelo ou reduzir o limiar temporariamente em `config.py` garante a detecção:

```python
THRESHOLDS = {
    'ICMP_FLOOD': 5,   # reduz só para o teste
}
```

### Opção 3 — hping3 via WSL (mais controle)

```bash
sudo apt install hping3

# SYN flood
sudo hping3 --syn --flood -p 80 192.168.1.100

# UDP flood
sudo hping3 --udp --flood -p 53 192.168.1.100

# ICMP flood
sudo hping3 --icmp --flood 192.168.1.100
```

---

## Bloqueio de IPs

Quando um ataque é detectado, o painel exibe o comando `netsh` correspondente. Clique nele para copiar e execute no PowerShell como Administrador:

```powershell
netsh advfirewall firewall add rule name="BLOCK_10.0.0.1" dir=in action=block remoteip=10.0.0.1
```

---

## Tipos de ataque detectados

| Tipo | Protocolo | Limiar padrão | Descrição |
|------|-----------|--------------|-----------|
| `SYN_FLOOD` | TCP flag SYN | 50 pps | Esgota a fila de conexões TCP half-open |
| `UDP_FLOOD` | UDP | 200 pps | Sobrecarga com pacotes UDP aleatórios |
| `ICMP_FLOOD` | ICMP | 50 pps | Ping flood / Smurf attack |
| `HTTP_FLOOD` | TCP portas 80/443/8080 | 100 pps | Requisições HTTP em massa |

Todos os limiares são ajustáveis em `config.py`.

---

## Configuração completa

```python
# config.py

THRESHOLDS = {
    'SYN_FLOOD':  50,
    'UDP_FLOOD':  200,
    'ICMP_FLOOD': 50,
    'HTTP_FLOOD': 100,
}

WINDOW_SIZE = 10      # janela deslizante em segundos
INTERFACE   = 'Wi-Fi' # interface de captura
FLASK_PORT  = 5000
```

---

## Estrutura do projeto

```
ddos-detector/
├── app.py                  # Entry point — painel web
├── cli.py                  # Entry point — terminal
├── config.py               # Limiares, interface, porta
├── requirements.txt
│
├── capture/
│   └── sniffer.py          # AsyncSniffer via Scapy
│
├── detection/
│   ├── engine.py           # Motor de detecção — janela deslizante por IP
│   └── risk_scorer.py      # Score de risco 0–100 + nível LOW/MEDIUM/HIGH/CRITICAL
│
├── storage/
│   └── database.py         # Persistência SQLite
│
├── api/
│   └── routes.py           # Flask REST + Socket.IO
│
├── cli/
│   └── dashboard.py        # Painel Rich com Live
│
├── simulator/
│   └── attack_gen.py       # Gerador de tráfego sintético
│
└── frontend/
    └── index.html          # Painel web — Chart.js + Socket.IO
```

---

## Limitações conhecidas

- No Windows, pacotes para `127.0.0.1` não são capturados pelo Scapy — use o IP local da interface de rede.
- Máquinas com múltiplas interfaces (VPN, VirtualBox, Tailscale) precisam de `INTERFACE` configurado manualmente — auto-detect escolhe errado com frequência.
- O simulador injeta pacotes direto no motor, sem passar pela rede, então não testa a camada de captura do Scapy.

---

## Licença

MIT