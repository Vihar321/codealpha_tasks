from scapy.all import sniff, IP
from datetime import datetime

# Protocol mapping
protocol_map = {
    6: "TCP",
    17: "UDP",
    1: "ICMP"
}

def packet_callback(packet):
    if IP in packet:
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst
        proto_num = packet[IP].proto
        proto_name = protocol_map.get(proto_num, f"Other ({proto_num})")
        length = len(packet)

        print(f"[{timestamp}] {src_ip} -> {dst_ip} | Protocol: {proto_name} | Size: {length} bytes")

print("Starting packet capture... Press CTRL+C to stop.")
sniff(prn=packet_callback, store=False)

