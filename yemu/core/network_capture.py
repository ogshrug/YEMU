import logging

# scapy warns about a missing libpcap provider on import; reading capture files doesn't need one
logging.getLogger("scapy.runtime").setLevel(logging.ERROR)

try:
    from scapy.layers.dns import DNS
    from scapy.layers.inet import IP
    from scapy.utils import PcapReader

    HAVE_SCAPY = True
except ImportError:
    HAVE_SCAPY = False


def iocs_from_packets(packets):
    """(type, value) pairs: every destination IP, and every name the guest looked up."""
    iocs = set()
    for pkt in packets:
        if pkt.haslayer(IP):
            iocs.add(("ip", pkt[IP].dst))
        dns = pkt.getlayer(DNS)
        if dns is not None and dns.qr == 0 and dns.qd is not None:
            iocs.add(("domain", dns.qd.qname.decode('utf-8', 'replace').rstrip('.')))
    return sorted(iocs)


class NetworkCapture:
    def __init__(self):
        self.logger = logging.getLogger(__name__)

    def analyze_pcap(self, pcap_path):
        if not HAVE_SCAPY:
            self.logger.warning("Scapy not found. PCAP analysis disabled.")
            return []
        try:
            # stream the packets: holding a whole capture in memory makes Python's garbage collector stop
            # every thread for a long time
            with PcapReader(pcap_path) as packets:
                return iocs_from_packets(packets)
        except Exception as e:
            self.logger.error(f"PCAP analysis failed: {e}")
            return []
