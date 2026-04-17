import nmap
import os
import json
import sys
import socket
from datetime import datetime
from dotenv import load_dotenv
from groq import Groq
from rich.console import Console
from rich.table import Table
from rich.progress import Progress, SpinnerColumn, TextColumn

# 1. CONFIGURATION
load_dotenv(dotenv_path="../../.env")
console = Console()
nm = nmap.PortScanner()

# 2. AI BRAIN
api_key = os.getenv("GROQ_API_KEY")
client = None
if api_key:
    try:
        client = Groq(api_key=api_key)
    except:
        pass

def get_target():
    """
    Determines the target subnet. 
    Priority 1: User provided argument (e.g., python main.py 192.168.1.0/24)
    Priority 2: Auto-detect local IP
    """
    # Check command line args
    if len(sys.argv) > 1:
        return sys.argv[1]

    # Auto-detect
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        # Try to connect to a public DNS to find the 'real' internet interface
        s.connect(('8.8.8.8', 80)) 
        IP = s.getsockname()[0]
    except Exception:
        IP = '127.0.0.1'
    finally:
        s.close()
    
    # Convert IP to Subnet (assume /24)
    return f"{IP.rsplit('.', 1)[0]}.0/24"

def ai_classify_devices(device_list):
    if not client: return device_list
    
    prompt = (
        "Analyze network scan data. Deduce 'Device Type' (Mobile, Desktop, IoT, Router, Game Console) "
        "and 'Risk Level' (Low, Medium, High). Use MAC Vendor as the primary clue.\n"
        "Return JSON: { 'devices': [ { 'ip': '...', 'type': '...', 'risk': '...' } ] }"
        f"\n\nDATA: {json.dumps(device_list)}"
    )

    try:
        completion = client.chat.completions.create(
            messages=[
                {"role": "system", "content": "You are a Network Security Analyst. Output JSON only."},
                {"role": "user", "content": prompt}
            ],
            model="llama-3.3-70b-versatile",
            response_format={"type": "json_object"},
            temperature=0.1
        )
        return json.loads(completion.choices[0].message.content).get('devices', [])
    except:
        return []

def scan_network():
    target = get_target()
    
    console.print(f"\n[bold green]⚔️  AEGIS NET-HUNTER[/bold green]")
    
    # PERMISSION CHECK
    if os.geteuid() != 0:
        console.print("[yellow]⚠️  WARNING: Running without ROOT. Scan may be blind.[/yellow]")
        console.print("[yellow]   Try: sudo python3 Core/NetHunter/main.py[/yellow]")
    
    console.print(f"[dim]Targeting Sector: {target}[/dim]\n")

    raw_devices = []

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        transient=True
    ) as progress:
        
        task1 = progress.add_task("🔭 Scanning Spectrum...", total=1)
        
        # SCAN ARGUMENTS EXPLAINED:
        # -sn: Ping Scan (No ports, just detection)
        # -PR: ARP Ping (Crucial for local LAN)
        # -PS: TCP SYN Ping (Backup if ARP fails)
        try:
            nm.scan(hosts=target, arguments='-sn -PR -PS')
        except Exception as e:
            console.print(f"[red]Scan Error: {e}[/red]")
            return

        progress.update(task1, completed=1)

        for host in nm.all_hosts():
            try:
                mac = nm[host]['addresses'].get('mac', 'Unknown')
                vendor = nm[host]['vendor'].get(mac, 'Generic')
                raw_devices.append({
                    "ip": host,
                    "mac": mac,
                    "vendor": vendor,
                    "hostname": nm[host].hostname()
                })
            except: pass

        if client and raw_devices:
            task2 = progress.add_task("🧠 Neural Classification...", total=1)
            ai_results = ai_classify_devices(raw_devices)
            progress.update(task2, completed=1)
            
            for dev in raw_devices:
                analysis = next((i for i in ai_results if i["ip"] == dev["ip"]), None)
                if analysis:
                    dev['type'] = analysis.get('type', 'Unknown')
                    dev['risk'] = analysis.get('risk', 'Low')
                else:
                    dev['type'] = "Unclassified"
                    dev['risk'] = "Unknown"
        else:
            for dev in raw_devices:
                dev['type'] = "N/A"
                dev['risk'] = "N/A"

    table = Table(title=f"Recon Report: {target}")
    table.add_column("IP Address", style="cyan")
    table.add_column("MAC Vendor", style="magenta")
    table.add_column("AI ID", style="green")
    table.add_column("Risk", justify="right")

    sorted_devices = sorted(raw_devices, key=lambda x: x['ip'])
    for d in sorted_devices:
        risk_color = "red" if "High" in str(d.get('risk')) else "white"
        table.add_row(
            d['ip'],
            d['vendor'],
            d.get('type', 'N/A'),
            f"[{risk_color}]{d.get('risk', 'N/A')}[/{risk_color}]"
        )

    console.print(table)
    console.print(f"\n[bold]Assets Detected:[/bold] {len(sorted_devices)}")

if __name__ == "__main__":
    scan_network()