#!/usr/bin/env python3
"""
Network Packet Sniffer - For Kali Linux
CodeAlpha Internship Task
"""

from scapy.all import *
from datetime import datetime
import sys

class PacketSniffer:
    def __init__(self):
        self.packet_count = 0
        self.packets = []
        
    def analyze_packet(self, packet):
        """Analyze each captured packet"""
        self.packet_count += 1
        
        print(f"\n{'='*70}")
        print(f"📦 PACKET #{self.packet_count}")
        print(f"{'='*70}")
        print(f"⏰ Time: {datetime.now().strftime('%H:%M:%S')}")
        
        # Check for IPv4
        if packet.haslayer(IP):
            ip = packet[IP]
            print(f"🌐 Source IP: {ip.src}")
            print(f"🌐 Destination IP: {ip.dst}")
            
            # Protocol detection
            if ip.proto == 6:
                print(f"🔧 Protocol: TCP")
            elif ip.proto == 17:
                print(f"🔧 Protocol: UDP")
            elif ip.proto == 1:
                print(f"🔧 Protocol: ICMP")
            else:
                print(f"🔧 Protocol: Other ({ip.proto})")
            
            # MAC Addresses
            if packet.haslayer(Ether):
                eth = packet[Ether]
                print(f"🏷️  Source MAC: {eth.src}")
                print(f"🏷️  Destination MAC: {eth.dst}")
            
            # TCP Details
            if packet.haslayer(TCP):
                tcp = packet[TCP]
                print(f"🔌 Source Port: {tcp.sport}")
                print(f"🔌 Destination Port: {tcp.dport}")
                print(f"🚩 TCP Flags: {tcp.flags}")
                
                if tcp.sport == 80 or tcp.dport == 80:
                    print("🌐 HTTP Traffic Detected!")
                elif tcp.sport == 443 or tcp.dport == 443:
                    print("🔒 HTTPS Traffic Detected")
            
            # UDP Details
            elif packet.haslayer(UDP):
                udp = packet[UDP]
                print(f"🔌 Source Port: {udp.sport}")
                print(f"🔌 Destination Port: {udp.dport}")
                
                if udp.sport == 53 or udp.dport == 53:
                    print("🌐 DNS Traffic Detected")
            
            # ICMP Details
            elif packet.haslayer(ICMP):
                icmp = packet[ICMP]
                print(f"📡 ICMP Type: {icmp.type}")
                if icmp.type == 8:
                    print("📡 ICMP Echo Request (Ping Sent)")
                elif icmp.type == 0:
                    print("📡 ICMP Echo Reply (Pong Received)")
            
            # Show Payload
            if packet.haslayer(Raw):
                payload = packet[Raw].load[:100]
                print(f"\n📦 Payload (first 100 bytes):")
                printable = ''.join(char if 32 <= ord(char) <= 126 else '.' for char in payload.decode('latin1'))
                print(f"   {printable}")
        
        elif packet.haslayer(IPv6):
            ipv6 = packet[IPv6]
            print(f"🌐 Source IPv6: {ipv6.src}")
            print(f"🌐 Destination IPv6: {ipv6.dst}")
            print(f"🔧 Protocol: IPv6")
        
        self.packets.append(packet)
    
    def start_sniffing(self, packet_limit=20):
        """Start capturing packets"""
        print("""
╔══════════════════════════════════════════════════════════════╗
║              NETWORK PACKET SNIFFER - KALI LINUX            ║
╠══════════════════════════════════════════════════════════════╣
║  Capturing live network traffic...                          ║
║  Press Ctrl+C to stop                                        ║
╚══════════════════════════════════════════════════════════════╝
        """)
        
        print(f"[*] Will capture {packet_limit} packets")
        print("[*] Open another terminal and run 'ping google.com'\n")
        
        try:
            sniff(prn=self.analyze_packet, count=packet_limit, store=False)
        except KeyboardInterrupt:
            print("\n\n[*] Capture stopped")
        except Exception as e:
            print(f"\n[!] Error: {e}")
            sys.exit(1)
        
        self.save_results()
    
    def save_results(self):
        if self.packets:
            filename = f"capture_{datetime.now().strftime('%Y%m%d_%H%M%S')}.pcap"
            wrpcap(filename, self.packets)
            print(f"\n✅ Saved: {filename}")
            print(f"📊 Total packets: {self.packet_count}")

if __name__ == "__main__":
    sniffer = PacketSniffer()
    sniffer.start_sniffing(packet_limit=20)
