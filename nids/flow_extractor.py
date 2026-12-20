"""Flow extractor matching RT-IoT2022 Zeek-flowmeter units for Scapy live/PCAP traffic."""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from typing import Any

PORT_SERVICE_MAP: dict[int, str] = {
    20: "ftp",
    21: "ftp",
    22: "ssh",
    25: "smtp",
    53: "dns",
    67: "dhcp",
    68: "dhcp",
    80: "http",
    8080: "http",
    8000: "http",
    123: "ntp",
    443: "ssl",
    1883: "mqtt",
    8883: "mqtt",
    1812: "radius",
    1813: "radius",
    6667: "irc",
}

# Only map services present in RT-IoT2022 training categories; others fall back to "-".
RT_KNOWN_SERVICES = {"-", "dhcp", "dns", "http", "irc", "mqtt", "ntp", "radius", "ssh", "ssl"}


@dataclass(slots=True)
class PacketInfo:
    ts: float
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    proto: str
    header_len: int
    payload_len: int
    syn_flag: int
    fin_flag: int
    rst_flag: int
    window: int


def infer_service(src_port: int, dst_port: int) -> str:
    for port in (dst_port, src_port):
        svc = PORT_SERVICE_MAP.get(port)
        if svc and svc in RT_KNOWN_SERVICES:
            return svc
    return "-"


def _ensure_scapy_layers() -> None:
    """Register L2/IP/TCP/UDP/ICMP dissectors in conf.l2types before reading PCAPs."""
    import scapy.layers.inet  # noqa: F401
    import scapy.layers.inet6  # noqa: F401
    import scapy.layers.l2  # noqa: F401


def parse_scapy_packet(pkt: Any) -> PacketInfo | None:
    """Convert a Scapy packet into normalized transport fields."""
    from scapy.layers.inet import ICMP, IP, TCP, UDP

    if not pkt.haslayer(IP):
        return None
    ip = pkt[IP]
    ts = float(getattr(pkt, "time", 0.0) or 0.0)
    src_ip = str(ip.src)
    dst_ip = str(ip.dst)
    ip_ihl = int(getattr(ip, "ihl", 5) or 5) * 4
    ip_len = getattr(ip, "len", None)

    if pkt.haslayer(TCP):
        tcp = pkt[TCP]
        hdr_len = int(getattr(tcp, "dataofs", 5) or 5) * 4
        if ip_len is not None:
            payload_len = max(0, int(ip_len) - ip_ihl - hdr_len)
        else:
            payload_len = len(bytes(tcp.payload))
        flags = int(tcp.flags)
        return PacketInfo(
            ts=ts,
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=int(tcp.sport),
            dst_port=int(tcp.dport),
            proto="tcp",
            header_len=hdr_len,
            payload_len=payload_len,
            syn_flag=1 if (flags & 0x02) else 0,
            fin_flag=1 if (flags & 0x01) else 0,
            rst_flag=1 if (flags & 0x04) else 0,
            window=int(getattr(tcp, "window", 0) or 0),
        )

    if pkt.haslayer(UDP):
        udp = pkt[UDP]
        hdr_len = 8
        if ip_len is not None:
            payload_len = max(0, int(ip_len) - ip_ihl - hdr_len)
        else:
            payload_len = len(bytes(udp.payload))
        return PacketInfo(
            ts=ts,
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=int(udp.sport),
            dst_port=int(udp.dport),
            proto="udp",
            header_len=hdr_len,
            payload_len=payload_len,
            syn_flag=0,
            fin_flag=0,
            rst_flag=0,
            window=0,
        )

    if pkt.haslayer(ICMP):
        icmp = pkt[ICMP]
        hdr_len = 8
        if ip_len is not None:
            payload_len = max(0, int(ip_len) - ip_ihl - hdr_len)
        else:
            payload_len = len(bytes(icmp.payload))
        return PacketInfo(
            ts=ts,
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=0,
            dst_port=0,
            proto="icmp",
            header_len=hdr_len,
            payload_len=payload_len,
            syn_flag=0,
            fin_flag=0,
            rst_flag=0,
            window=0,
        )

    return None


@dataclass
class ActiveFlow:
    orig_ip: str
    orig_port: int
    resp_ip: str
    resp_port: int
    proto: str
    first_ts: float
    last_ts: float
    service: str
    fwd_ts: list[float] = field(default_factory=list)
    all_ts: list[float] = field(default_factory=list)
    fwd_payloads: list[int] = field(default_factory=list)
    bwd_payloads: list[int] = field(default_factory=list)
    all_payloads: list[int] = field(default_factory=list)
    fwd_headers: list[int] = field(default_factory=list)
    bwd_headers: list[int] = field(default_factory=list)
    syn_count: int = 0
    fwd_init_window: int = 0
    fwd_last_window: int = 0
    saw_fin_or_rst_ts: float | None = None
    reason: str = "active"

    def add_packet(self, p: PacketInfo) -> None:
        self.last_ts = max(self.last_ts, p.ts)
        self.all_ts.append(p.ts)
        self.all_payloads.append(p.payload_len)
        self.syn_count += p.syn_flag
        if p.fin_flag or p.rst_flag:
            self.saw_fin_or_rst_ts = p.ts

        is_fwd = (p.src_ip == self.orig_ip and p.src_port == self.orig_port)
        if is_fwd:
            if not self.fwd_ts:
                self.fwd_init_window = p.window
            self.fwd_last_window = p.window
            self.fwd_ts.append(p.ts)
            self.fwd_payloads.append(p.payload_len)
            self.fwd_headers.append(p.header_len)
        else:
            self.bwd_payloads.append(p.payload_len)
            self.bwd_headers.append(p.header_len)

    def to_rt_features(self) -> tuple[dict[str, Any], dict[str, Any]]:
        """Compute exact 40 RT-IoT2022 E2 features matching Zeek flowmeter units."""
        dur = max(0.0, self.last_ts - self.first_ts)
        n_fwd = len(self.fwd_ts)
        n_bwd = len(self.bwd_payloads)
        n_tot = n_fwd + n_bwd

        fwd_data_pkts = sum(1 for x in self.fwd_payloads if x > 0)
        fwd_pay_tot = float(sum(self.fwd_payloads))
        bwd_pay_tot = float(sum(self.bwd_payloads))
        all_pay_tot = float(sum(self.all_payloads))

        if n_fwd > 0:
            fwd_pay_min = float(min(self.fwd_payloads))
            fwd_pay_max = float(max(self.fwd_payloads))
            fwd_pay_avg = fwd_pay_tot / n_fwd
            fwd_hdr_tot = float(sum(self.fwd_headers))
            fwd_hdr_min = float(min(self.fwd_headers))
            fwd_hdr_max = float(max(self.fwd_headers))
        else:
            fwd_pay_min = fwd_pay_max = fwd_pay_avg = 0.0
            fwd_hdr_tot = fwd_hdr_min = fwd_hdr_max = 0.0

        bwd_pay_max = float(max(self.bwd_payloads)) if n_bwd > 0 else 0.0
        bwd_hdr_tot = float(sum(self.bwd_headers)) if n_bwd > 0 else 0.0

        all_pay_max = float(max(self.all_payloads)) if n_tot > 0 else 0.0
        all_pay_avg = all_pay_tot / n_tot if n_tot > 0 else 0.0
        if n_tot > 1:
            mean = all_pay_avg
            var = sum((x - mean) ** 2 for x in self.all_payloads) / (n_tot - 1)
            all_pay_std = math.sqrt(var)
        else:
            all_pay_std = 0.0

        sorted_all = sorted(self.all_ts)
        flow_iats_us = [max(0.0, (sorted_all[i] - sorted_all[i - 1]) * 1_000_000.0) for i in range(1, len(sorted_all))]
        if flow_iats_us:
            fiat_min = float(min(flow_iats_us))
            fiat_max = float(max(flow_iats_us))
            fiat_tot = float(sum(flow_iats_us))
            fiat_avg = fiat_tot / len(flow_iats_us)
        else:
            fiat_min = fiat_max = fiat_tot = fiat_avg = 0.0

        sorted_fwd = sorted(self.fwd_ts)
        fwd_iats_us = [max(0.0, (sorted_fwd[i] - sorted_fwd[i - 1]) * 1_000_000.0) for i in range(1, len(sorted_fwd))]
        fwd_iat_max = float(max(fwd_iats_us)) if fwd_iats_us else 0.0

        # Active bursts split whenever idle gap exceeds 5.0 seconds (Zeek/CIC convention).
        active_durations_us: list[float] = []
        n_subflows = 1
        if sorted_all:
            b_start = sorted_all[0]
            b_end = sorted_all[0]
            for ts in sorted_all[1:]:
                gap = ts - b_end
                if gap > 1.0:
                    n_subflows += 1
                if gap > 5.0:
                    active_durations_us.append(max(0.0, (b_end - b_start) * 1_000_000.0))
                    b_start = ts
                b_end = ts
            active_durations_us.append(max(0.0, (b_end - b_start) * 1_000_000.0))

        act_min = float(min(active_durations_us)) if active_durations_us else 0.0
        act_max = float(max(active_durations_us)) if active_durations_us else 0.0
        act_tot = float(sum(active_durations_us)) if active_durations_us else 0.0
        act_avg = act_tot / len(active_durations_us) if active_durations_us else 0.0

        inv_dur = (1.0 / dur) if dur > 0.0 else 0.0
        features = {
            "id.orig_p": float(self.orig_port),
            "id.resp_p": float(self.resp_port),
            "flow_duration": float(dur),
            "bwd_pkts_tot": float(n_bwd),
            "fwd_data_pkts_tot": float(fwd_data_pkts),
            "fwd_pkts_per_sec": float(n_fwd * inv_dur),
            "bwd_pkts_per_sec": float(n_bwd * inv_dur),
            "flow_pkts_per_sec": float(n_tot * inv_dur),
            "fwd_header_size_tot": fwd_hdr_tot,
            "fwd_header_size_min": fwd_hdr_min,
            "fwd_header_size_max": fwd_hdr_max,
            "bwd_header_size_tot": bwd_hdr_tot,
            "bwd_header_size_max": float(max(self.bwd_headers)) if n_bwd > 0 else 0.0,
            "flow_SYN_flag_count": float(self.syn_count),
            "fwd_pkts_payload.min": fwd_pay_min,
            "fwd_pkts_payload.max": fwd_pay_max,
            "fwd_pkts_payload.tot": fwd_pay_tot,
            "fwd_pkts_payload.avg": fwd_pay_avg,
            "bwd_pkts_payload.max": bwd_pay_max,
            "bwd_pkts_payload.tot": bwd_pay_tot,
            "flow_pkts_payload.max": all_pay_max,
            "flow_pkts_payload.tot": all_pay_tot,
            "flow_pkts_payload.avg": all_pay_avg,
            "flow_pkts_payload.std": all_pay_std,
            "fwd_iat.max": fwd_iat_max,
            "flow_iat.min": fiat_min,
            "flow_iat.max": fiat_max,
            "flow_iat.tot": fiat_tot,
            "flow_iat.avg": fiat_avg,
            "payload_bytes_per_second": float(all_pay_tot * inv_dur),
            "bwd_subflow_pkts": float(n_bwd / n_subflows),
            "fwd_subflow_bytes": float(fwd_pay_tot / n_subflows),
            "bwd_subflow_bytes": float(bwd_pay_tot / n_subflows),
            "active.min": act_min,
            "active.max": act_max,
            "active.tot": act_tot,
            "active.avg": act_avg,
            "fwd_init_window_size": float(self.fwd_init_window),
            "fwd_last_window_size": float(self.fwd_last_window),
            "service": self.service,
        }
        meta = {
            "src_ip": self.orig_ip,
            "src_port": self.orig_port,
            "dst_ip": self.resp_ip,
            "dst_port": self.resp_port,
            "proto": self.proto,
            "service": self.service,
            "pkts_tot": n_tot,
            "flow_ts": self.last_ts,
        }
        return meta, features


class FlowTable:
    """Bidirectional flow aggregator with idle/active/FIN timeouts."""

    def __init__(
        self,
        idle_timeout: float = 1.5,
        active_timeout: float = 5.0,
        fin_timeout: float = 0.4,
        ignore_ports: set[int] | None = None,
    ) -> None:
        self.idle_timeout = idle_timeout
        self.active_timeout = active_timeout
        self.fin_timeout = fin_timeout
        self.ignore_ports = set(ignore_ports if ignore_ports is not None else {8000})
        self.flows: dict[tuple[Any, ...], ActiveFlow] = {}

    @staticmethod
    def _flow_key(p: PacketInfo) -> tuple[Any, ...]:
        ep_a = (p.src_ip, p.src_port)
        ep_b = (p.dst_ip, p.dst_port)
        if ep_a <= ep_b:
            return (p.proto, ep_a, ep_b)
        return (p.proto, ep_b, ep_a)

    def ingest_packet(self, p: PacketInfo) -> list[tuple[dict[str, Any], dict[str, Any]]]:
        if p.src_port in self.ignore_ports or p.dst_port in self.ignore_ports:
            return []

        emitted: list[tuple[dict[str, Any], dict[str, Any]]] = []
        key = self._flow_key(p)
        flow = self.flows.get(key)

        if flow is not None:
            # Close previous flow cleanly if idle/active gap exceeded before this packet.
            if (p.ts - flow.last_ts) >= self.idle_timeout or (p.ts - flow.first_ts) >= self.active_timeout:
                emitted.append(flow.to_rt_features())
                del self.flows[key]
                flow = None

        if flow is None:
            flow = ActiveFlow(
                orig_ip=p.src_ip,
                orig_port=p.src_port,
                resp_ip=p.dst_ip,
                resp_port=p.dst_port,
                proto=p.proto,
                first_ts=p.ts,
                last_ts=p.ts,
                service=infer_service(p.src_port, p.dst_port),
            )
            self.flows[key] = flow

        flow.add_packet(p)
        return emitted

    def flush_expired(self, now_ts: float) -> list[tuple[dict[str, Any], dict[str, Any]]]:
        emitted: list[tuple[dict[str, Any], dict[str, Any]]] = []
        to_del: list[tuple[Any, ...]] = []
        for key, flow in self.flows.items():
            if (now_ts - flow.last_ts) >= self.idle_timeout:
                to_del.append(key)
            elif (now_ts - flow.first_ts) >= self.active_timeout:
                to_del.append(key)
            elif flow.saw_fin_or_rst_ts is not None and (now_ts - flow.saw_fin_or_rst_ts) >= self.fin_timeout:
                to_del.append(key)
        for key in to_del:
            emitted.append(self.flows.pop(key).to_rt_features())
        return emitted

    def flush_all(self) -> list[tuple[dict[str, Any], dict[str, Any]]]:
        items = sorted(self.flows.values(), key=lambda f: f.last_ts)
        self.flows.clear()
        return [f.to_rt_features() for f in items]


def extract_flows_from_pcap(
    pcap_path: str,
    ignore_ports: set[int] | None = None,
    max_flows: int = 5000,
) -> list[tuple[dict[str, Any], dict[str, Any]]]:
    """Stream-parse a PCAP/PCAPNG file into bidirectional RT-IoT2022 feature dicts."""
    _ensure_scapy_layers()
    from scapy.utils import PcapReader

    table = FlowTable(ignore_ports=set() if ignore_ports is None else ignore_ports)
    out: list[tuple[dict[str, Any], dict[str, Any]]] = []
    with PcapReader(pcap_path) as reader:
        for pkt in reader:
            p = parse_scapy_packet(pkt)
            if p is None:
                continue
            out.extend(table.ingest_packet(p))
            if len(out) >= max_flows:
                return out[:max_flows]
    remaining = max(0, max_flows - len(out))
    if remaining:
        out.extend(table.flush_all()[:remaining])
    return out


def list_network_interfaces() -> list[str]:
    """Return available network interface names without crashing if npcap/root is absent."""
    try:
        from scapy.interfaces import get_if_list

        ifaces = [str(x) for x in get_if_list() if str(x).strip()]
        return ifaces
    except Exception:
        return []
