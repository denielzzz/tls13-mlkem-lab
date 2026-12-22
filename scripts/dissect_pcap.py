#!/usr/bin/env python3
"""
dissect_pcap.py - Dissecacao em Dupla Camada (TLS L7 vs Ethernet/IP/TCP L2-L4)
Projeto de TCC (BCC - UFPR): Avaliacao Comparativa do Handshake TLS 1.3 com ML-KEM

Suporta DLT_EN10MB (Ethernet 14 B + 802.1Q opcional), DLT_LINUX_SLL/SLL2,
DLT_NULL e DLT_RAW. Extrai por fluxo TCP:
  - Camada TLS (L7):
      * ch_record_bytes / client_hello_bytes / server_hello_bytes
      * cli_tls_bytes / srv_tls_bytes / total_tls_bytes
  - Camada Ethernet/IP/TCP (L2-L4):
      * mss_negotiated (opcao TCP SYN kind=2), mtu, initcwnd
      * ch_tcp_segments, srv_tcp_segments, srv_flight1_segments
      * total_l2_bytes, total_ip_bytes, total_frames, retransmissions
      * srv_flight_pauses, srv_max_gap_ms (evidencia direta de stall IW10!)
"""

import argparse
import csv
import os
import struct
import sys
from collections import defaultdict


def parse_pcap_packets(pcap_path: str):
    """Le pacotes de um arquivo PCAP classico (libpcap) em Python puro."""
    with open(pcap_path, "rb") as f:
        ghdr = f.read(24)
        if len(ghdr) < 24:
            return
        magic = struct.unpack("<I", ghdr[:4])[0]
        if magic in (0xA1B2C3D4, 0xA1B23C4D):
            endian = "<"
        elif magic in (0xD4C3B2A1, 0x4D3CB2A1):
            endian = ">"
        else:
            raise ValueError(f"Formato PCAP nao suportado (magic=0x{magic:08x}) em {pcap_path}")

        ts_scale = 1e-9 if magic in (0xA1B23C4D, 0x4D3CB2A1) else 1e-6
        _, _, _, _, _, _, network = struct.unpack(endian + "IHHiIII", ghdr)

        while True:
            phdr = f.read(16)
            if len(phdr) < 16:
                break
            ts_sec, ts_sub, incl_len, orig_len = struct.unpack(endian + "IIII", phdr)
            raw = f.read(incl_len)
            if len(raw) < incl_len:
                break
            yield ts_sec + ts_sub * ts_scale, orig_len, network, raw


def parse_tcp_mss_option(options: bytes) -> int:
    """Extrai o valor MSS (kind=2, len=4) das opcoes TCP de um pacote SYN."""
    idx = 0
    while idx < len(options):
        kind = options[idx]
        if kind == 0:  # EOL
            break
        if kind == 1:  # NOP
            idx += 1
            continue
        if idx + 1 >= len(options):
            break
        opt_len = options[idx + 1]
        if opt_len < 2 or idx + opt_len > len(options):
            break
        if kind == 2 and opt_len == 4:
            return struct.unpack("!H", options[idx + 2 : idx + 4])[0]
        idx += opt_len
    return 0


def extract_ipv4_tcp(network: int, raw: bytes):
    """Extrai cabecalhos IPv4 e TCP a partir de diferentes encapsulamentos L2."""
    offset = 0
    if network == 1:  # DLT_EN10MB (Ethernet, 14 bytes)
        if len(raw) < 14:
            return None
        eth_type = struct.unpack("!H", raw[12:14])[0]
        offset = 14
        if eth_type == 0x8100:  # VLAN 802.1Q
            if len(raw) < 18:
                return None
            eth_type = struct.unpack("!H", raw[16:18])[0]
            offset = 18
        if eth_type != 0x0800:
            return None
    elif network == 0:  # DLT_NULL
        offset = 4
    elif network == 101:  # DLT_RAW
        offset = 0
    elif network == 113:  # DLT_LINUX_SLL
        if len(raw) < 16:
            return None
        proto = struct.unpack("!H", raw[14:16])[0]
        if proto != 0x0800:
            return None
        offset = 16
    elif network == 276:  # DLT_LINUX_SLL2
        if len(raw) < 20:
            return None
        proto = struct.unpack("!H", raw[0:2])[0]
        if proto != 0x0800:
            return None
        offset = 20
    else:
        return None

    if len(raw) < offset + 20:
        return None
    ip_hdr = raw[offset:]
    version = ip_hdr[0] >> 4
    ihl = (ip_hdr[0] & 0x0F) * 4
    if version != 4 or len(ip_hdr) < ihl:
        return None

    tot_len = struct.unpack("!H", ip_hdr[2:4])[0]
    if ip_hdr[9] != 6:  # TCP
        return None

    src_ip = ".".join(str(b) for b in ip_hdr[12:16])
    dst_ip = ".".join(str(b) for b in ip_hdr[16:20])

    tcp_start = offset + ihl
    tcp_end = min(len(raw), offset + tot_len)
    if tcp_end < tcp_start + 20:
        return None

    tcp_seg = raw[tcp_start:tcp_end]
    src_port, dst_port, seq, ack, off_flags = struct.unpack("!HHIIH", tcp_seg[:14])
    data_offset = ((off_flags >> 12) & 0x0F) * 4
    flags = off_flags & 0x01FF
    if len(tcp_seg) < data_offset:
        return None

    options = tcp_seg[20:data_offset]
    mss = parse_tcp_mss_option(options) if (flags & 0x002) else 0
    payload = tcp_seg[data_offset:]
    return {
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "src_port": src_port,
        "dst_port": dst_port,
        "seq": seq,
        "ack": ack,
        "flags": flags,
        "mss": mss,
        "payload": payload,
        "ip_len": tot_len,
    }


def parse_tls_handshake_lengths(stream_bytes: bytes):
    """Percorre registros TLS no fluxo TCP reagrupado e extrai tamanhos ClientHello/ServerHello."""
    idx = 0
    total_tls_record_bytes = 0
    ch_len = 0
    ch_record_bytes = 0
    sh_len = 0
    handshake_buffer = bytearray()

    while idx + 5 <= len(stream_bytes):
        rec_type = stream_bytes[idx]
        rec_ver = struct.unpack("!H", stream_bytes[idx + 1 : idx + 3])[0]
        rec_len = struct.unpack("!H", stream_bytes[idx + 3 : idx + 5])[0]
        if rec_type not in (20, 21, 22, 23) or rec_ver not in (0x0301, 0x0302, 0x0303, 0x0304):
            break
        rec_total = 5 + rec_len
        total_tls_record_bytes += rec_total
        frag = stream_bytes[idx + 5 : idx + rec_total]
        if rec_type == 22:
            if ch_record_bytes == 0 and len(frag) >= 1 and frag[0] == 1:
                ch_record_bytes = rec_total
            handshake_buffer.extend(frag)
        idx += rec_total
        if len(frag) < rec_len:
            break

    h_idx = 0
    while h_idx + 4 <= len(handshake_buffer):
        msg_type = handshake_buffer[h_idx]
        msg_len = (
            (handshake_buffer[h_idx + 1] << 16)
            | (handshake_buffer[h_idx + 2] << 8)
            | handshake_buffer[h_idx + 3]
        )
        if msg_type == 1 and ch_len == 0:
            ch_len = 4 + msg_len
        elif msg_type == 2 and sh_len == 0:
            sh_len = 4 + msg_len
        h_idx += 4 + msg_len
        if msg_type not in (1, 2, 4, 8, 11, 13, 15, 20, 24, 254):
            break

    if ch_record_bytes == 0 and ch_len > 0:
        ch_record_bytes = ch_len + 5

    return ch_len, ch_record_bytes, sh_len, total_tls_record_bytes


def seq_lt(a: int, b: int) -> bool:
    return ((a - b) & 0xFFFFFFFF) >= 0x80000000


def ranges_overlap(s1: int, e1: int, s2: int, e2: int) -> bool:
    return not (not seq_lt(s1, e2) or not seq_lt(s2, e1))


def dissect_pcap(
    pcap_path: str,
    server_port: int = 8443,
    algorithm: str = "UNKNOWN",
    client_profile: str = "",
    auth_label: str = "",
    mtu: int = 1500,
    initcwnd: int = 10,
    rtt_ms: float = 0.0,
    suite_tag: str = "",
):
    streams = defaultdict(
        lambda: {
            "frames": 0,
            "l2_bytes": 0,
            "ip_bytes": 0,
            "mss_cli": 0,
            "mss_srv": 0,
            "cli_data_segments": 0,
            "cli_flight1_segments": 0,
            "srv_data_segments": 0,
            "retransmissions": 0,
            "cli_seen_ranges": [],
            "srv_seen_ranges": [],
            "cli_segments": [],
            "srv_segments": [],
            "server_responded": False,
            "cli_flight2_started": False,
            "srv_flight_events": [],  # (ts, kind: 'SRV_DATA'|'CLI_ACK')
            "srv_flight1_segs": 0,
        }
    )

    conn_seq = 0
    active_conn_by_client = {}

    for ts, orig_len, network, raw in parse_pcap_packets(pcap_path):
        info = extract_ipv4_tcp(network, raw)
        if not info:
            continue

        sport = info["src_port"]
        dport = info["dst_port"]
        if sport != server_port and dport != server_port:
            continue

        is_c2s = dport == server_port
        cli_endpoint = (info["src_ip"], sport) if is_c2s else (info["dst_ip"], dport)
        flags = info["flags"]
        syn = bool(flags & 0x002)
        ack = bool(flags & 0x010)

        if is_c2s and syn and not ack:
            conn_seq += 1
            active_conn_by_client[cli_endpoint] = conn_seq

        cid = active_conn_by_client.get(cli_endpoint)
        if cid is None:
            conn_seq += 1
            cid = conn_seq
            active_conn_by_client[cli_endpoint] = cid

        st = streams[cid]
        st["frames"] += 1
        st["l2_bytes"] += orig_len
        st["ip_bytes"] += info["ip_len"]

        if syn and info["mss"] > 0:
            if is_c2s:
                st["mss_cli"] = info["mss"]
            else:
                st["mss_srv"] = info["mss"]

        payload = info["payload"]
        plen = len(payload)
        if plen > 0:
            seq_start = info["seq"]
            seq_end = (seq_start + plen) & 0xFFFFFFFF

            if is_c2s:
                if st["server_responded"]:
                    st["cli_flight2_started"] = True
                is_retrans = any(
                    ranges_overlap(seq_start, seq_end, r_start, r_end)
                    for r_start, r_end in st["cli_seen_ranges"]
                )
                if is_retrans:
                    st["retransmissions"] += 1
                else:
                    st["cli_seen_ranges"].append((seq_start, seq_end))
                    st["cli_data_segments"] += 1
                    if not st["server_responded"]:
                        st["cli_flight1_segments"] += 1
                    st["cli_segments"].append((seq_start, payload))
            else:
                st["server_responded"] = True
                is_retrans = any(
                    ranges_overlap(seq_start, seq_end, r_start, r_end)
                    for r_start, r_end in st["srv_seen_ranges"]
                )
                if is_retrans:
                    st["retransmissions"] += 1
                else:
                    st["srv_seen_ranges"].append((seq_start, seq_end))
                    st["srv_data_segments"] += 1
                    st["srv_segments"].append((seq_start, payload))
                    if not st["cli_flight2_started"]:
                        st["srv_flight_events"].append((ts, "SRV_DATA"))
        elif is_c2s and ack and st["server_responded"] and not st["cli_flight2_started"]:
            st["srv_flight_events"].append((ts, "CLI_ACK"))

    def reassemble(segs):
        if not segs:
            return b""
        base = segs[0][0]
        ordered = sorted(segs, key=lambda x: (x[0] - base) & 0xFFFFFFFF)
        out = bytearray()
        for _, pl in ordered:
            out.extend(pl)
        return bytes(out)

    # Limiar para detectar pausa de ACK no voo do servidor (prova de stall IW10)
    pause_threshold_s = max(0.004, (rtt_ms * 0.4) / 1000.0) if rtt_ms > 0 else 0.004

    rows = []
    for cid in sorted(streams.keys()):
        st = streams[cid]
        cli_stream = reassemble(st["cli_segments"])
        srv_stream = reassemble(st["srv_segments"])
        ch_len, ch_rec_len, sh_len, cli_tls_bytes = parse_tls_handshake_lengths(cli_stream)
        _, _, sh_len_srv, srv_tls_bytes = parse_tls_handshake_lengths(srv_stream)
        if ch_len == 0 and st["cli_data_segments"] == 0:
            continue

        # Detecta pausas dentro do voo inicial do servidor (espera por ACK do cliente)
        srv_flight_pauses = 0
        srv_max_gap_ms = 0.0
        srv_flight1_segs = 0
        last_srv_ts = None
        saw_cli_ack_since_srv = False
        first_pause_seen = False

        for ts, kind in st["srv_flight_events"]:
            if kind == "CLI_ACK":
                if last_srv_ts is not None:
                    saw_cli_ack_since_srv = True
            else:
                if last_srv_ts is not None:
                    gap_s = ts - last_srv_ts
                    gap_ms = gap_s * 1000.0
                    if gap_ms > srv_max_gap_ms:
                        srv_max_gap_ms = gap_ms
                    if gap_s >= pause_threshold_s and saw_cli_ack_since_srv:
                        srv_flight_pauses += 1
                        first_pause_seen = True
                if not first_pause_seen:
                    srv_flight1_segs += 1
                last_srv_ts = ts
                saw_cli_ack_since_srv = False

        mss_neg = 0
        if st["mss_cli"] > 0 and st["mss_srv"] > 0:
            mss_neg = min(st["mss_cli"], st["mss_srv"])
        else:
            mss_neg = max(st["mss_cli"], st["mss_srv"])

        rows.append(
            {
                "connection_id": cid,
                "suite_tag": suite_tag,
                "algorithm": algorithm,
                "client_profile": client_profile,
                "auth_label": auth_label,
                "mtu": mtu,
                "mss_negotiated": mss_neg,
                "initcwnd": initcwnd,
                "rtt_ms": rtt_ms,
                "client_hello_bytes": ch_len,
                "ch_record_bytes": ch_rec_len,
                "server_hello_bytes": sh_len_srv or sh_len,
                "cli_tls_bytes": cli_tls_bytes,
                "srv_tls_bytes": srv_tls_bytes,
                "total_tls_bytes": cli_tls_bytes + srv_tls_bytes,
                "total_ip_bytes": st["ip_bytes"],
                "total_l2_bytes": st["l2_bytes"],
                "total_frames": st["frames"],
                "ch_tcp_segments": st["cli_flight1_segments"],
                "cli_data_segments": st["cli_data_segments"],
                "srv_tcp_segments": st["srv_data_segments"],
                "srv_flight1_segments": srv_flight1_segs,
                "srv_flight_pauses": srv_flight_pauses,
                "srv_max_gap_ms": round(srv_max_gap_ms, 3),
                "retransmissions": st["retransmissions"],
            }
        )
    return rows


FIELDNAMES = [
    "connection_id",
    "suite_tag",
    "algorithm",
    "client_profile",
    "auth_label",
    "mtu",
    "mss_negotiated",
    "initcwnd",
    "rtt_ms",
    "client_hello_bytes",
    "ch_record_bytes",
    "server_hello_bytes",
    "cli_tls_bytes",
    "srv_tls_bytes",
    "total_tls_bytes",
    "total_ip_bytes",
    "total_l2_bytes",
    "total_frames",
    "ch_tcp_segments",
    "cli_data_segments",
    "srv_tcp_segments",
    "srv_flight1_segments",
    "srv_flight_pauses",
    "srv_max_gap_ms",
    "retransmissions",
]


def main():
    parser = argparse.ArgumentParser(description="Dissecador PCAP Ethernet/TLS 1.3 para o TCC")
    parser.add_argument("--pcap", required=True, help="Caminho do arquivo .pcap")
    parser.add_argument("--port", type=int, default=8443, help="Porta TCP do servidor TLS")
    parser.add_argument("--alg", default="UNKNOWN", help="Nome do algoritmo KEM")
    parser.add_argument("--client-profile", default="", help="Perfil do cliente (minimal|web)")
    parser.add_argument("--auth-label", default="", help="Rotulo da configuracao de certificado")
    parser.add_argument("--mtu", type=int, default=1500, help="MTU do link capturado")
    parser.add_argument("--initcwnd", type=int, default=10, help="initcwnd do servidor")
    parser.add_argument("--rtt-ms", type=float, default=0.0, help="RTT configurado na captura")
    parser.add_argument("--suite-tag", default="", help="Tag da sub-bateria PCAP")
    parser.add_argument("--csv", default=None, help="Arquivo CSV de saida")
    args = parser.parse_args()

    if not os.path.exists(args.pcap):
        print(f"[ERRO] Arquivo PCAP nao encontrado: {args.pcap}", file=sys.stderr)
        sys.exit(1)

    rows = dissect_pcap(
        args.pcap,
        server_port=args.port,
        algorithm=args.alg,
        client_profile=args.client_profile,
        auth_label=args.auth_label,
        mtu=args.mtu,
        initcwnd=args.initcwnd,
        rtt_ms=args.rtt_ms,
        suite_tag=args.suite_tag,
    )

    if args.csv:
        write_header = not os.path.exists(args.csv)
        with open(args.csv, "a", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=FIELDNAMES)
            if write_header:
                writer.writeheader()
            writer.writerows(rows)
    else:
        writer = csv.DictWriter(sys.stdout, fieldnames=FIELDNAMES)
        writer.writeheader()
        writer.writerows(rows)


if __name__ == "__main__":
    main()
