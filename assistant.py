import sys
import os
import json
import nmap
import socket
import subprocess
import re
from datetime import datetime
from pathlib import Path
from dotenv import load_dotenv
from groq import Groq
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.prompt import Prompt
from rich.progress import Progress, SpinnerColumn, TextColumn

console = Console()
nm = nmap.PortScanner()

# --- 1. CONFIGURATION ---
def load_keys():
    current = Path(__file__).resolve().parent
    for i in range(4):
        check_path = current / '.env'
        if check_path.exists():
            load_dotenv(dotenv_path=check_path)
            return True
        current = current.parent
    return False

load_keys()
api_key = os.getenv("GROQ_API_KEY")
client = Groq(api_key=api_key) if api_key else None
MODEL = "llama-3.3-70b-versatile"
VAULT_PATH = Path.home() / "AEGIS_Logs"
VAULT_PATH.mkdir(parents=True, exist_ok=True)
latest_scan_data = []

# --- 2. TARGETING ---
def get_local_subnet():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(('8.8.8.8', 80))
        local_ip = s.getsockname()[0]
        return f"{local_ip.rsplit('.', 1)[0]}.0/24"
    except: return "127.0.0.1"
    finally: s.close()

def get_arp_table():
    devices = {}
    try:
        output = subprocess.check_output("arp -a", shell=True).decode('utf-8')
        pattern = re.compile(r'\(([\d\.]+)\) at ([0-9a-fA-F:]+)')
        for line in output.split('\n'):
            match = pattern.search(line)
            if match: devices[match.group(1)] = match.group(2)
    except: pass
    return devices

# --- 3. OPTIMIZED SCAN MODES ---
def perform_scan(mode="standard"):
    global latest_scan_data
    
    # Allow user to specify target: "audit 192.168.0.15"
    if len(sys.argv) > 2: target = sys.argv[2]
    else: target = get_local_subnet()

    if mode == "audit":
        console.print(f"\n[bold red]🚨 FAST AUDIT: {target}[/bold red]")
        # OPTIMIZATION:
        # --script-timeout 60s: Kills any hung script after 1 min (Fixes the 20min wait)
        # --host-timeout 5m: Skips a device entirely if it takes >5 mins
        # --top-ports 100: Only checks critical ports (HTTP, SSH, FTP, SMB) instead of all
        args = "-sV --script vuln --script-timeout 60s --host-timeout 5m --top-ports 100"
    else:
        console.print(f"\n[bold cyan]⚔️  HYBRID RECON: {target}[/bold cyan]")
        args = "-sn -PE -PP -PR -PS80,443 -PA80,443 -PU5353 -sV --top-ports 50 --max-retries 2"

    raw_hosts = []
    
    with Progress(SpinnerColumn(), TextColumn("[bold green]{task.description}"), transient=True) as progress:
        task = progress.add_task("🔭 Scanning...", total=1)
        
        try:
            nm.scan(hosts=target, arguments=args)
            
            for host in nm.all_hosts():
                info = {
                    "ip": host,
                    "source": "Active",
                    "hostname": nm[host].hostname(),
                    "mac": nm[host]['addresses'].get('mac', 'Unknown'),
                    "vendor": nm[host]['vendor'].get(nm[host]['addresses'].get('mac', ''), 'Generic'),
                    "open_ports": [],
                    "vulns": []
                }
                
                if 'tcp' in nm[host]:
                    for p in nm[host]['tcp']:
                        if nm[host]['tcp'][p]['state'] == 'open':
                            svc = nm[host]['tcp'][p].get('name', '')
                            info["open_ports"].append(f"{p}/{svc}")
                            
                            # Collect Vulnerabilities
                            script_out = nm[host]['tcp'][p].get('script', {})
                            for k, v in script_out.items():
                                info["vulns"].append(f"{k}") # Just name to save space

                raw_hosts.append(info)
        except Exception as e:
            console.print(f"[red]Error: {e}[/red]")
            return

        # Ghost Hunting (Standard Mode Only)
        if mode == "standard":
            progress.update(task, description="👻 Checking ARP Cache...", completed=0.8)
            arp_cache = get_arp_table()
            known = [h['ip'] for h in raw_hosts]
            for ip, mac in arp_cache.items():
                if ip.startswith(target.rsplit('.', 1)[0]) and ip not in known:
                    raw_hosts.append({
                        "ip": ip, "source": "Cached", "hostname": "?", "mac": mac, 
                        "vendor": "Unknown", "open_ports": [], "vulns": []
                    })
        
        progress.update(task, completed=1)

    # AI Analysis
    if client and raw_hosts:
        console.print(f"[purple]🧠 AI Analysis ({len(raw_hosts)} Assets)...[/purple]")
        prompt = (
            "Analyze scan data. "
            "1. Deduce Device Type.\n"
            "2. Risk = CRITICAL if 'vulns' list is not empty. Otherwise Low/Med.\n"
            "3. Summarize vulns.\n"
            "JSON: { 'devices': [ { 'ip': '...', 'type': '...', 'risk': '...', 'notes': '...' } ] }"
            f"\nDATA: {json.dumps(raw_hosts)}"
        )
        try:
            res = client.chat.completions.create(
                messages=[{"role":"system","content":"JSON only."},{"role":"user","content":prompt}],
                model=MODEL,
                response_format={"type":"json_object"}
            )
            enriched = json.loads(res.choices[0].message.content).get('devices', [])
            latest_scan_data = []
            for raw in raw_hosts:
                ai = next((x for x in enriched if x.get('ip') == raw['ip']), {})
                latest_scan_data.append({**raw, **ai})
        except: latest_scan_data = raw_hosts
    else: latest_scan_data = raw_hosts

    display_results(latest_scan_data, mode)
    save_report(latest_scan_data, target, mode)

# --- 4. DISPLAY & SAVE ---
def display_results(data, mode):
    table = Table(title=f"AEGIS REPORT ({mode.upper()})")
    table.add_column("IP", style="cyan")
    table.add_column("Type", style="magenta")
    table.add_column("Vulns/Ports", style="yellow")
    table.add_column("Risk", justify="right")

    for d in sorted(data, key=lambda x: x['ip']):
        vulns = d.get('vulns', [])
        ports = d.get('open_ports', [])
        
        if vulns:
            info = f"[bold red]! {len(vulns)} EXPLOTS FOUND[/bold red]"
        elif ports:
            info = f"{len(ports)} Open Ports"
        else:
            info = "-"

        risk = d.get('risk', 'N/A')
        col = "red" if "Critical" in risk else ("green" if "Low" in risk else "white")
        
        table.add_row(d['ip'], d.get('type','?'), info, f"[{col}]{risk}[/{col}]")
    console.print(table)

def save_report(data, target, mode):
    ts = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
    f = VAULT_PATH / f"{mode.upper()}_{ts}.md"
    with open(f, "w") as file:
        file.write(f"# {mode.upper()} SCAN: {target}\n\n")
        for d in data:
            file.write(f"### {d['ip']} ({d.get('type')})\n")
            if d.get('vulns'): 
                file.write(f"**🚨 VULNERABILITIES:**\n")
                for v in d['vulns']: file.write(f"- {v}\n")
            file.write("\n---\n")
    console.print(f"[dim]💾 Saved: {f}[/dim]")

# --- 5. MAIN ---
def main():
    console.clear()
    console.print(Panel.fit("[bold green]⚔️  AEGIS NET-HUNTER (TUNED)[/bold green]"))
    while True:
        try:
            u = Prompt.ask("[bold cyan]USER[/bold cyan]")
            if u.lower() in ['exit', 'quit']: break
            if "audit" in u.lower(): perform_scan("audit")
            elif "scan" in u.lower(): perform_scan("standard")
            else:
                if client:
                    ctx = json.dumps(latest_scan_data) if latest_scan_data else ""
                    res = client.chat.completions.create(messages=[{"role":"system","content":"You are AEGIS. "+ctx},{"role":"user","content":u}],model=MODEL)
                    console.print(f"[green]AEGIS >[/green] {res.choices[0].message.content}\n")
        except KeyboardInterrupt: break

if __name__ == "__main__":
    main()