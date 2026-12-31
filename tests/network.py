#!/usr/bin/env python3
"""Runs lazyarp against a small simulated network and checks what it finds.

Usage: tests/network.py path/to/lazyarp

Needs Linux with iproute2, iptables, util-linux and Python 3. Where unprivileged
user namespaces aren't allowed, run it with sudo. Everything happens in network
namespaces of its own; the real network and firewall stay as they are.

The network, 10.9.0.0/24, hangs off eth0 (10.9.0.1), behind a firewall that
drops everything incoming except answers and mDNS, like ufw does:
  .254      router: default gateway, knows names by reverse DNS
  .10       printer: answers mDNS questions sent to it directly
  .11       TV: answers UPnP searches by multicast only, and has a description
  .12       phone: dozes, and misses the first request that wakes it up
  .20-.119  silent hosts
"""

import datetime
import http.server
import json
import os
import select
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

ROUTER, PRINTER, TV, PHONE = "10.9.0.254", "10.9.0.10", "10.9.0.11", "10.9.0.12"
SILENT = [f"10.9.0.{i}" for i in range(20, 120)]
NEWCOMER = "10.9.0.200"
MACS = {
    ROUTER: "50:c7:bf:00:00:fe",  # TP-Link
    PRINTER: "00:1b:a9:00:00:0a",  # Brother
    TV: "02:00:00:00:00:0b",  # private
}
HOSTNAMES = {PRINTER: "printer.lan", TV: "living-room.lan", SILENT[0]: "raspberrypi.lan"}


def run(command):
    subprocess.run(command, shell=True, check=True)


def ip_batch(lines):
    """Runs many `ip` commands at once."""
    subprocess.run(["ip", "-batch", "-"], input="\n".join(lines), text=True, check=True)


# --- The simulated devices, in a namespace of their own ---


def dns_name(name):
    labels = name.encode().split(b".")
    return b"".join(bytes([len(label)]) + label for label in labels) + b"\0"


def dns_record(name, kind, data):
    return dns_name(name) + struct.pack("!HHIH", kind, 1, 120, len(data)) + data


def dns_response(query, records):
    return query[:2] + struct.pack("!5H", 0x8400, 0, len(records), 0, 0) + b"".join(records)


def udp_server(ip, port, answer, group=None):
    """Calls `answer` with each packet and sends what it returns to the sender.

    With a multicast group, packets sent directly to the device are ignored.
    """
    receiver = sender = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sender.bind((ip, port))
    if group:
        receiver = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        receiver.bind((group, port))
        member = socket.inet_aton(group) + socket.inet_aton(ip)
        receiver.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, member)

    def serve():
        while True:
            packet, client = receiver.recvfrom(9000)
            reply = answer(packet)
            if reply:
                sender.sendto(reply, client)

    threading.Thread(target=serve, daemon=True).start()


def router_dns(query):
    for ip, name in HOSTNAMES.items():
        reverse = ".".join(reversed(ip.split("."))) + ".in-addr.arpa"
        if dns_name(reverse) in query:
            return dns_response(query, [dns_record(reverse, 12, dns_name(name))])


def printer_mdns(query):
    service, instance = "_ipp._tcp.local", "Büro’s Printer._ipp._tcp.local"
    if dns_name(service) in query:
        txt = b"".join(bytes([len(t)]) + t for t in [b"txtvers=1", b"ty=ACME Jet 400"])
        return dns_response(query, [
            dns_record(service, 12, dns_name(instance)),
            dns_record(instance, 33, struct.pack("!3H", 0, 0, 631) + dns_name("acme.local")),
            dns_record(instance, 16, txt),
            dns_record("acme.local", 1, socket.inet_aton(PRINTER)),
        ])


def tv_ssdp(search):
    if search.startswith(b"M-SEARCH") and b"ssdp:all" in search:
        return (
            "HTTP/1.1 200 OK\r\nST: urn:schemas-upnp-org:device:MediaRenderer:1\r\n"
            f"SERVER: ACME/1 UPnP/1.0\r\nLOCATION: http://{TV}:7676/tv.xml\r\n\r\n"
        ).encode()


def doze(ip):
    """Makes a host miss the first ARP request after a few quiet seconds."""
    device = "host" + ip.split(".")[-1]
    watcher = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0806))
    watcher.bind((device, 0))

    def answer_arp(is_awake):
        with open(f"/proc/sys/net/ipv4/conf/{device}/arp_ignore", "w") as setting:
            setting.write("1" if is_awake else "8")

    def live():
        while True:
            answer_arp(False)
            while watcher.recv(100)[38:42] != socket.inet_aton(ip):
                pass
            answer_arp(True)
            time.sleep(3)
            while select.select([watcher], [], [], 0)[0]:
                watcher.recv(100)

    threading.Thread(target=live, daemon=True).start()


class TvDescription(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(
            b"<root><device><deviceType>urn:schemas-upnp-org:device:MediaRenderer:1</deviceType>"
            b"<friendlyName>Ana &amp; Ben's TV</friendlyName><manufacturer>ACME</manufacturer>"
            b"<modelName>Vision 9</modelName></device></root>"
        )

    def log_message(self, *_):
        pass


def plug_in(ip):
    """Connects a host to the switch. It keeps its address until it is unplugged."""
    host, port = "host" + ip.split(".")[-1], "port" + ip.split(".")[-1]
    address = f"address {MACS[ip]}" if ip in MACS else ""
    return [
        f"link add {host} {address} type veth peer name {port}",
        f"link set {port} master switch up",
        # Otherwise a question for a host that has left is copied to every port.
        # That overflows the kernel's queue, which loses questions for others.
        f"link set {port} type bridge_slave flood off",
        f"addr add {ip}/24 dev {host}",
        f"link set {host} up",
    ]


def unplug(ip):
    return [f"link del host{ip.split('.')[-1]}"]


def simulate_devices():
    print("waiting for the cable", flush=True)
    sys.stdin.readline()

    # All hosts live in one namespace, but each must speak only for itself.
    for setting in ["arp_ignore=1", "arp_announce=2", "rp_filter=0"]:
        for scope in ["all", "default"]:
            run(f"sysctl -qw net.ipv4.conf.{scope}.{setting}")
    run("ip link add switch type bridge mcast_snooping 0")
    run("ip link set switch up && ip link set peer0 master switch up")
    ip_batch(sum(map(plug_in, [ROUTER, PRINTER, TV, PHONE, *SILENT]), []))

    udp_server(ROUTER, 53, router_dns)
    udp_server(PRINTER, 5353, printer_mdns)
    udp_server(TV, 1900, tv_ssdp, group="239.255.255.250")
    server = http.server.ThreadingHTTPServer((TV, 7676), TvDescription)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    raw_printing = socket.create_server((PRINTER, 9100))
    doze(PHONE)

    print("ready", flush=True)
    for line in sys.stdin:
        ip_batch(json.loads(line))
        print("done", flush=True)
    raw_printing.close()


# --- The machine that scans ---


def set_up_network():
    run("ip link set lo up")
    devices = subprocess.Popen(
        ["unshare", "--net", sys.executable, __file__, "--devices"],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, bufsize=1,
    )
    assert devices.stdout.readline() == "waiting for the cable\n"
    run(f"ip link add eth0 type veth peer name peer0 netns {devices.pid}")
    run("ip addr add 10.9.0.1/24 dev eth0 && ip link set eth0 up")
    run(f"ip route add default via {ROUTER}")
    run("iptables -P INPUT DROP")
    run("iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT")
    run("iptables -A INPUT -p udp -d 224.0.0.251 --dport 5353 -j ACCEPT")
    # Makes the kernel doubt old entries sooner, or the test would take minutes.
    run("sysctl -qw net.ipv4.neigh.eth0.base_reachable_time_ms=12000")
    devices.stdin.write("\n")
    assert devices.stdout.readline() == "ready\n"
    # The switch takes a second to come up.
    socket.create_connection((PRINTER, 9100), timeout=20).close()
    return devices


def scan(binary, *args, passive=False):
    without_raw_sockets = ["setpriv", "--bounding-set", "-net_raw", "--inh-caps", "-net_raw"]
    command = [*(without_raw_sockets if passive else []), binary, "--json", *args]
    started = time.monotonic()
    output = subprocess.run(command, stdout=subprocess.PIPE, check=True, timeout=90).stdout
    report = json.loads(output)
    seconds = time.monotonic() - started
    print(f"{report['mode']} scan: {len(report['devices'])} devices in {seconds:.1f} s")
    assert report["mode"] == ("passive" if passive else "active")
    assert report["interface"] == "eth0"
    return {device["ip"]: device for device in report["devices"]}


def check(device, **expected):
    actual = {key: device[key] for key in expected}
    assert actual == expected, f"{device['ip']}: expected {expected}, got {actual}"


def check_identification(devices):
    check(devices["10.9.0.1"], is_this_machine=True, type="Computer")
    check(devices[ROUTER], is_gateway=True, type="Router", hostname=None)
    check(devices[PRINTER], name="Büro’s Printer", type="Printer", model="ACME Jet 400",
          hostname="acme", open_ports=[9100])
    check(devices[TV], name="Ana & Ben's TV", type="Smart TV", model="Vision 9",
          vendor="ACME", hostname="living-room.lan")
    check(devices[SILENT[0]], name="raspberrypi", type="Computer", open_ports=[])
    assert not any(device["is_new"] for device in devices.values())


def age_memory(days):
    """Pretend that the last scan was some days ago."""
    path = os.path.join(os.environ["XDG_STATE_HOME"], "lazyarp/devices.json")
    with open(path) as file:
        memory = json.load(file)

    def shift(record, key):
        time = datetime.datetime.fromisoformat(record[key][:19] + "+00:00")
        record[key] = (time - datetime.timedelta(days=days)).isoformat()

    for network in memory["networks"].values():
        shift(network, "first_scan")
        for device in network["devices"]:
            shift(device, "first_seen")
            shift(device, "last_seen")
    with open(path, "w") as file:
        json.dump(memory, file)


def main(binary):
    devices = set_up_network()
    everyone = {"10.9.0.1", ROUTER, PRINTER, TV, PHONE, *SILENT}

    found = scan(binary)
    assert found.keys() == everyone, found.keys() ^ everyone
    check_identification(found)

    found = scan(binary, passive=True)
    assert found.keys() == everyone, found.keys() ^ everyone
    check_identification(found)

    # Ten hosts leave and one arrives.
    gone = SILENT[-10:]
    changes = sum(map(unplug, gone), plug_in(NEWCOMER))
    devices.stdin.write(json.dumps(changes) + "\n")
    assert devices.stdout.readline() == "done\n"
    age_memory(days=2)
    time.sleep(31)  # An answer from the last 30 s counts as being there.

    found = scan(binary, "--no-port-scan", passive=True)
    everyone = everyone - {*gone} | {NEWCOMER}
    assert found.keys() == everyone, found.keys() ^ everyone
    new = [ip for ip, device in found.items() if device["is_new"]]
    assert new == [NEWCOMER], new
    assert found[NEWCOMER]["open_ports"] is None
    check(found[PRINTER], name="Büro’s Printer", type="Printer", open_ports=[9100])

    devices.kill()
    print("all good")


if __name__ == "__main__":
    if sys.argv[1] == "--devices":
        simulate_devices()
    elif sys.argv[1] == "--inside":
        with tempfile.TemporaryDirectory() as directory:
            os.environ["XDG_STATE_HOME"] = directory
            main(sys.argv[2])
    else:
        user = [] if os.geteuid() == 0 else ["--user", "--map-root-user"]
        inside = [sys.executable, __file__, "--inside", os.path.abspath(sys.argv[1])]
        os.execvp("unshare", ["unshare", *user, "--net", *inside])
