import logging

# scapy warns about a missing libpcap provider on import; reading capture files doesn't need one
logging.getLogger("scapy.runtime").setLevel(logging.ERROR)

try:
    from scapy.layers.dns import DNS
    from scapy.layers.inet import IP
    from scapy.utils import PcapReader  # noqa: F401  (yemu/core/isolate.py opens captures with it)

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
