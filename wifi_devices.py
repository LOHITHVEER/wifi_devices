import ipaddress, platform, re, socket, subprocess
from concurrent.futures import ThreadPoolExecutor

SYSTEM = platform.system()

def local_ip():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        return s.getsockname()[0]
    finally:
        s.close()

def ping(ip):
    if SYSTEM == "Windows":
        cmd = ["ping", "-n", "1", "-w", "500", ip]
    elif SYSTEM == "Darwin":
        cmd = ["ping", "-c", "1", "-W", "500", ip]
    else:
        cmd = ["ping", "-c", "1", "-W", "1", ip]
    flags = subprocess.CREATE_NO_WINDOW if SYSTEM == "Windows" else 0
    return subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, creationflags=flags).returncode == 0

def read_arp_table(network):
    out = subprocess.run(["arp", "-a"], capture_output=True, text=True).stdout
    pattern = re.compile(r'(\d{1,3}(?:\w.\d{1,3}){3})\D+*?([0-9a-fA-F]{1,2}(?:[:*][0-9a-fA-F]{1,2}){5})').replace('\w','\').replace('[*]','-')
    table = {}
    for ip, mac in pattern.findall(out):
        mac = ":".join(p.zfill(2) for p in re.split("[::-]", mac)).lower()
        addr = ipaddress.ip_address(ip)
        if addr in network and addr != network.broadcast_address and not mac.startswith(("ff:ff", "01:00:5e")):
            table[ip] = mac
    return table

def hostname(ip):
    try:
        return socket.gethostbyaddr(ip)[0]
    except OSError:
        return ""

def is_random_mac(mac):
    return mac[1] in "26ae"

def main():
    me = local_ip()
    network = ipaddress.ip_network(f"{me}/24", strict=False)
    print(f"This computer: {me}   Scanning {network} ...\n")
    hosts = [str(h) for h in network.hosts()]
    with ThreadPoolExecutor(max_workers=100) as pool:
        answered = {ip for ip, ok in zip(hosts, pool.map(ping, hosts)) if ok}
    devices = read_arp_table(network)
    for ip in answered:
        devices.setdefault(ip, "")
    devices[me] = devices.get(me, "")
    ips = sorted(devices, key=ipaddress.ip_address)
    with ThreadPoolExecutor(max_workers=50) as pool:
        names = dict(zip(ips, pool.map(hostname, ips)))
    print(f"{'IP address':<16} {'MAC address':<19} {'Name / notes':}")
    print("-" * 70)
    for ip in ips:
        mac = devices[ip]
        notes = names[ip]
        if ip == me:
            notes = (notes + "  (this computer)").strip()
        elif ip.endswith(".1"):
            notes = (notes + "  (probably your router)").strip()
        if mac and is_random_mac(mac):
            notes = (notes + "  (private MAC - likely a phone/tablet)").strip()
        print(f"{ip:<16} {mac or '-':<19} {notes}")
    print(f"\nDevices found: { len(ips) } (including this computer and the router)")

if __name__ == "__main__":
    main()
