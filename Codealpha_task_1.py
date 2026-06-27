from scapy.all import sniff, IP, TCP, UDP, ICMP

def packet_callback(packet):
    print("\n" + "="*50)
    print("📦 New Packet Captured!")
    
    if IP in packet:
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst
        protocol = packet[IP].proto
        
        print(f"🔹 Source IP      : {src_ip}")
        print(f"🔹 Destination IP : {dst_ip}")
        
        if TCP in packet:
            print(f"🔹 Protocol       : TCP")
            print(f"🔹 Source Port    : {packet[TCP].sport}")
            print(f"🔹 Dest Port      : {packet[TCP].dport}")
            
        elif UDP in packet:
            print(f"🔹 Protocol       : UDP")
            print(f"🔹 Source Port    : {packet[UDP].sport}")
            print(f"🔹 Dest Port      : {packet[UDP].dport}")
            
        elif ICMP in packet:
            print(f"🔹 Protocol       : ICMP (Ping)")
            
        else:
            print(f"🔹 Protocol Number: {protocol}")
            
        # Payload
        if packet.haslayer('Raw'):
            payload = packet['Raw'].load
            print(f"🔹 Payload        : {payload[:50]}")

print("🚀 Network Sniffer Started... Press CTRL+C to stop\n")

# Capture 20 packets
sniff(prn=packet_callback, count=20, store=0)

print("\n✅ Sniffing Complete!")
