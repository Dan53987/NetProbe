#!/usr/bin/env python3
"""
NetProbe CLI — Network Scanner
Capolavoro di Informatica - Anno Scolastico 2025/2026
"""

import socket
import subprocess
import platform
import ipaddress
import csv
import sys
import os
import time
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed

# ─────────────────────────────────────────────
#  COLORI ANSI
# ─────────────────────────────────────────────
class C:
    GREEN  = "\033[92m"
    CYAN   = "\033[96m"
    YELLOW = "\033[93m"
    RED    = "\033[91m"
    BOLD   = "\033[1m"
    DIM    = "\033[2m"
    RESET  = "\033[0m"

def g(text): return f"{C.GREEN}{text}{C.RESET}"
def c(text): return f"{C.CYAN}{text}{C.RESET}"
def y(text): return f"{C.YELLOW}{text}{C.RESET}"
def r(text): return f"{C.RED}{text}{C.RESET}"
def b(text): return f"{C.BOLD}{text}{C.RESET}"
def d(text): return f"{C.DIM}{text}{C.RESET}"

# ─────────────────────────────────────────────
#  PORTE COMUNI
# ─────────────────────────────────────────────
COMMON_PORTS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP",
    53: "DNS", 80: "HTTP", 110: "POP3", 143: "IMAP",
    443: "HTTPS", 445: "SMB", 3306: "MySQL", 3389: "RDP",
    5432: "PostgreSQL", 6379: "Redis", 8080: "HTTP-Alt",
    8443: "HTTPS-Alt", 27017: "MongoDB", 5900: "VNC",
    1433: "MSSQL", 161: "SNMP"
}

# ─────────────────────────────────────────────
#  FUNZIONI DI RETE
# ─────────────────────────────────────────────
def ping_host(ip: str) -> bool:
    param = "-n" if platform.system().lower() == "windows" else "-c"
    try:
        res = subprocess.run(
            ["ping", param, "1", "-W", "1", str(ip)],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=2
        )
        if res.returncode == 0:
            return True
    except Exception:
        pass
    for port in (80, 443, 22):
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(0.8)
            s.connect((str(ip), port))
            s.close()
            return True
        except Exception:
            pass
    return False


def get_hostname(ip: str) -> str:
    try:
        return socket.gethostbyaddr(str(ip))[0]
    except Exception:
        return "—"


def grab_banner(ip: str, port: int) -> str:
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(1.5)
        s.connect((str(ip), port))
        s.send(b"HEAD / HTTP/1.0\r\n\r\n")
        banner = s.recv(256).decode(errors="ignore").strip().split("\n")[0]
        s.close()
        return banner[:55] if banner else "—"
    except Exception:
        return "—"


def scan_port(ip: str, port: int):
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(0.8)
        res = s.connect_ex((str(ip), port))
        s.close()
        if res == 0:
            service = COMMON_PORTS.get(port, "unknown")
            banner = grab_banner(ip, port) if port in (21, 22, 25, 80, 110, 443, 8080) else "—"
            return (port, service, banner)
    except Exception:
        pass
    return None


def parse_range(text: str):
    text = text.strip()
    try:
        if "-" in text:
            parts = text.split("-")
            base = parts[0].strip()
            end  = parts[1].strip()
            if "." in end:
                s = int(ipaddress.ip_address(base))
                e = int(ipaddress.ip_address(end))
                return [str(ipaddress.ip_address(i)) for i in range(s, e + 1)]
            else:
                prefix = ".".join(base.split(".")[:-1])
                return [f"{prefix}.{i}" for i in range(int(base.split(".")[-1]), int(end) + 1)]
        elif "/" in text:
            net = ipaddress.ip_network(text, strict=False)
            return [str(h) for h in net.hosts()]
        else:
            return [text]
    except Exception as ex:
        print(r(f"[ERRORE] Range IP non valido: {ex}"))
        return []


def progress_bar(done, total, width=40):
    pct = done / total if total else 0
    filled = int(pct * width)
    bar = "█" * filled + "░" * (width - filled)
    return f"[{bar}] {pct*100:5.1f}%  {done}/{total}"


# ─────────────────────────────────────────────
#  BANNER APPLICAZIONE
# ─────────────────────────────────────────────
def print_banner():
    print()
    print(g(b("  ███╗   ██╗███████╗████████╗██████╗ ██████╗  ██████╗ ██████╗ ███████╗")))
    print(g(b("  ████╗  ██║██╔════╝╚══██╔══╝██╔══██╗██╔══██╗██╔═══██╗██╔══██╗██╔════╝")))
    print(g(b("  ██╔██╗ ██║█████╗     ██║   ██████╔╝██████╔╝██║   ██║██████╔╝█████╗  ")))
    print(g(b("  ██║╚██╗██║██╔══╝     ██║   ██╔═══╝ ██╔══██╗██║   ██║██╔══██╗██╔══╝  ")))
    print(g(b("  ██║ ╚████║███████╗   ██║   ██║     ██║  ██║╚██████╔╝██████╔╝███████╗")))
    print(g(b("  ╚═╝  ╚═══╝╚══════╝   ╚═╝   ╚═╝     ╚═╝  ╚═╝ ╚═════╝ ╚═════╝ ╚══════╝")))
    print()
    print(c("  Network Scanner v1.0") + d("  — Capolavoro di Informatica 2025/2026"))
    print(d("  " + "─" * 68))
    print()


# ─────────────────────────────────────────────
#  MENU PRINCIPALE
# ─────────────────────────────────────────────
def menu():
    print_banner()

    # Input range IP
    default_ip = "192.168.1.1-254"
    ip_input = input(c("  Range IP") + d(f"  [{default_ip}]: ")).strip()
    if not ip_input:
        ip_input = default_ip

    # Input porte
    default_ports = "1-1024"
    port_input = input(c("  Porte   ") + d(f"  [{default_ports}]: ")).strip()
    if not port_input:
        port_input = default_ports

    try:
        ps, pe = (int(x) for x in port_input.split("-")) if "-" in port_input else (int(port_input), int(port_input))
        assert 1 <= ps <= pe <= 65535
    except Exception:
        print(r("  [ERRORE] Range porte non valido. Uso 1-1024."))
        ps, pe = 1, 1024

    # Input thread
    thread_input = input(c("  Thread  ") + d("  [100]: ")).strip()
    try:
        n_threads = max(10, min(500, int(thread_input))) if thread_input else 100
    except Exception:
        n_threads = 100

    print()
    return ip_input, ps, pe, n_threads


# ─────────────────────────────────────────────
#  SCANSIONE
# ─────────────────────────────────────────────
def run_scan(ip_range_str, p_start, p_end, n_threads):
    ips = parse_range(ip_range_str)
    if not ips:
        return

    results = []
    t0 = time.time()

    # ── FASE 1: Host discovery ─────────────────
    print(b(y(f"  [ FASE 1/2 ]  Host Discovery su {len(ips)} indirizzi IP")))
    print(d("  " + "─" * 68))
    alive = []

    with ThreadPoolExecutor(max_workers=min(n_threads, 200)) as ex:
        futures = {ex.submit(ping_host, ip): ip for ip in ips}
        done = 0
        for fut in as_completed(futures):
            done += 1
            ip = futures[fut]
            sys.stdout.write(f"\r  {d(progress_bar(done, len(ips)))}  ")
            sys.stdout.flush()
            try:
                if fut.result():
                    alive.append(ip)
                    hostname = get_hostname(ip)
                    sys.stdout.write("\r" + " " * 70 + "\r")
                    print(f"  {g('●')}  {b(ip):<18} {c(hostname)}")
            except Exception:
                pass

    sys.stdout.write("\r" + " " * 70 + "\n")

    if not alive:
        print(y("  Nessun host raggiungibile nel range specificato."))
        print(d(f"  Suggerimento: controlla il tuo gateway con 'ipconfig' o 'ip route'"))
        return

    print()
    print(g(f"  Host attivi trovati: {len(alive)}"))
    print()

    # ── FASE 2: Port scanning ──────────────────
    print(b(y(f"  [ FASE 2/2 ]  Port Scanning (porte {p_start}–{p_end}, {n_threads} thread)")))
    print(d("  " + "─" * 68))

    tasks = [(ip, port) for ip in alive for port in range(p_start, p_end + 1)]
    total = len(tasks)
    done = 0
    open_count = 0
    t_last = time.time()
    speed = 0
    done_last = 0

    with ThreadPoolExecutor(max_workers=n_threads) as ex:
        futures = {ex.submit(scan_port, ip, port): (ip, port) for ip, port in tasks}
        for fut in as_completed(futures):
            done += 1
            ip, port = futures[fut]

            elapsed = time.time() - t_last
            if elapsed >= 0.8:
                speed = int((done - done_last) / elapsed)
                t_last = time.time()
                done_last = done

            sys.stdout.write(f"\r  {d(progress_bar(done, total))}  {d(str(speed) + '/s')}  ")
            sys.stdout.flush()

            try:
                res = fut.result()
                if res:
                    port_n, service, banner = res
                    open_count += 1
                    hostname = get_hostname(ip)
                    tag = g("OPEN")
                    col = g if port_n in COMMON_PORTS else c
                    sys.stdout.write("\r" + " " * 75 + "\r")
                    banner_str = f"  {d(banner)}" if banner != "—" else ""
                    print(f"  {tag}  {b(ip):<18} {d(hostname):<28} {col(str(port_n)):<7} {y(service):<14}{banner_str}")
                    results.append((ip, hostname, port_n, "OPEN", service, banner))
            except Exception:
                pass

    sys.stdout.write("\r" + " " * 75 + "\n")

    # ── Riepilogo ─────────────────────────────
    elapsed = time.time() - t0
    print()
    print(d("  " + "─" * 68))
    print(f"  {b('Scansione completata')}  {d(f'in {elapsed:.1f}s')}")
    print(f"  Host attivi   : {g(str(len(alive)))}")
    print(f"  Porte aperte  : {g(str(open_count))}")
    print(f"  Velocità media: {d(str(int(total / elapsed)) + ' scan/s')}")
    print()

    return results


# ─────────────────────────────────────────────
#  EXPORT CSV
# ─────────────────────────────────────────────
def export_csv(results):
    if not results:
        print(y("  Nessun risultato da esportare."))
        return
    fname = f"netprobe_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"
    with open(fname, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["IP", "Hostname", "Porta", "Stato", "Servizio", "Banner"])
        w.writerows(results)
    print(g(f"  Risultati salvati in: {fname}"))


# ─────────────────────────────────────────────
#  ENTRY POINT
# ─────────────────────────────────────────────
if __name__ == "__main__":
    try:
        ip_range, p_start, p_end, n_threads = menu()
        results = run_scan(ip_range, p_start, p_end, n_threads)

        if results:
            save = input(c("\n  Esportare i risultati in CSV? [s/N]: ")).strip().lower()
            if save == "s":
                export_csv(results)

        print()
        print(d("  Premi INVIO per uscire..."))
        input()

    except KeyboardInterrupt:
        print(r("\n\n  Scansione interrotta."))
        sys.exit(0)
