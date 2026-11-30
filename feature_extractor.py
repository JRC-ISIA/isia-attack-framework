"""Extracts defined featureset from pcap, enriches with information engine data"""

import os, pandas as pd
import shutil
import re
import numpy as np
import socket
import statistics
from helper_functions import report_event, request_ntp, get_lc, publish_task_status
from exlcm.extract_cmd_t import extract_cmd_t
from scapy.all import PcapReader, IP, IPv6, TCP, UDP, ICMP
from collections import defaultdict
from dataclasses import dataclass
from typing import Optional
from influxdb_client import InfluxDBClient
from datetime import datetime, timezone, timedelta

@dataclass
class net_features:
    # basic features
    label: str
    ts:float
    datetime_utc: str
    src_ip:str
    dest_ip:str
    protocol:str
    service: str
    duration: float
    scr_bytes: int
    des_bytes: int
    # missed_byte: int  # not available from pcap parsing
    scr_pkts: int
    des_pkts: int
    scr_ip_bytes: int
    des_ip_bytes: int
    # generated features
    conn_state: str
    total_bytes: int
    byte_rate: float
    total_pkts: int
    pkts_rate: float
    orig_bytes_ratio: float
    resp_bytes_ratio: float
    orig_pkts_ratio: float
    resp_pkts_ratio: float
    syn: int
    syn_ack: int
    pure_ack: int
    packet_with_payload: int
    fin_or_rst: int
    bad_checksum: int
    syn_with_rst: int
    src_port:Optional[int] = None
    dest_port:Optional[int] = None
    pkt_len_mean: float = 0.0
    pkt_len_std: float = 0.0
    pkt_len_min: int = 0
    pkt_len_max: int = 0
    iat_mean: float = 0.0
    iat_std: float = 0.0
    iat_min: float = 0.0
    iat_max: float = 0.0

@dataclass
class process_features:
    label: str
    ts: float
    datetime_utc: str
    clamp_cylinder_position: Optional[float] = None
    ejector_axis_position: Optional[float] = None
    injector_axis_position: Optional[float] = None
    plastification_axis_velocity: Optional[float] = None
    injection_pressure: Optional[float] = None
    heating_level_zone_1: Optional[float] = None
    heating_level_zone_2: Optional[float] = None
    heating_level_zone_3: Optional[float] = None
    heating_level_zone_4: Optional[float] = None
    heating_level_zone_5: Optional[float] = None
    actual_temperature_zone_1: Optional[float] = None
    actual_temperature_zone_2: Optional[float] = None
    actual_temperature_zone_3: Optional[float] = None
    actual_temperature_zone_4: Optional[float] = None
    actual_temperature_zone_5: Optional[float] = None
    setpoint_temperature_zone_1: Optional[float] = None
    setpoint_temperature_zone_2: Optional[float] = None
    setpoint_temperature_zone_3: Optional[float] = None
    setpoint_temperature_zone_4: Optional[float] = None
    setpoint_temperature_zone_5: Optional[float] = None
    cycle_duration: Optional[float] = None
    production_cycle_running: Optional[int] = None
    production_class: Optional[str] = None
    powered_on: Optional[int] = None
    free_running: Optional[int] = None
    remove_produced_part_automatically: Optional[int] = None
    status: Optional[str] = None

FIELD_MAP = {
    "clamp_cylinder_position": "Control.mcf.clamp.mpClampBasic.out.info.Cylinder.Position",
    "ejector_axis_position": "Control.mcf.ejector.mpEjectorBasic.out.info.Position",
    "injector_axis_position": "Control.mcf.inject.mpInjectBasic.out.info.Position",
    "plastification_axis_velocity": "Control.mcf.plast.mpInjectPlastBasic.out.info.Velocity",
    "injection_pressure": "Control.mcf.inject.mpInjectBasic.out.info.Pressure",
    "heating_level_zone_1": "Control.mcf.extTempCtrl.mpTempController1.out.heatValue",
    "heating_level_zone_2": "Control.mcf.extTempCtrl.mpTempController2.out.heatValue",
    "heating_level_zone_3": "Control.mcf.extTempCtrl.mpTempController3.out.heatValue",
    "heating_level_zone_4": "Control.mcf.extTempCtrl.mpTempController4.out.heatValue",
    "heating_level_zone_5": "Control.mcf.extTempCtrl.mpTempController5.out.heatValue",
    "actual_temperature_zone_1": "Control.mcf.extTempCtrl.mpTempController1.in.actualTemperature",
    "actual_temperature_zone_2": "Control.mcf.extTempCtrl.mpTempController2.in.actualTemperature",
    "actual_temperature_zone_3": "Control.mcf.extTempCtrl.mpTempController3.in.actualTemperature",
    "actual_temperature_zone_4": "Control.mcf.extTempCtrl.mpTempController4.in.actualTemperature",
    "actual_temperature_zone_5": "Control.mcf.extTempCtrl.mpTempController5.in.actualTemperature",
    "setpoint_temperature_zone_1": "Control.mcf.extTempCtrl.mpTempController1.in.setTemperature",
    "setpoint_temperature_zone_2": "Control.mcf.extTempCtrl.mpTempController2.in.setTemperature",
    "setpoint_temperature_zone_3": "Control.mcf.extTempCtrl.mpTempController3.in.setTemperature",
    "setpoint_temperature_zone_4": "Control.mcf.extTempCtrl.mpTempController4.in.setTemperature",
    "setpoint_temperature_zone_5": "Control.mcf.extTempCtrl.mpTempController5.in.setTemperature",
    "cycle_duration": "Control.imm.status.cycleDuration",
    "production_cycle_running": "Control.imm.status.productionCycleRunning",
    "production_class": "Control.imm.status.productionClassText",
    "powered_on": "Control.imm.ctr.powerOn",
    "free_running": "Control.imm.ctr.freeRunning",
    "remove_produced_part_automatically": "Control.imm.ctr.removeProducedPartAutomatically",
    "status": "Control.imm.status.text",
}

PCAP_PATH = None
JSON_PATH = None

ATTACK_WINDOWS = []
ATTACKER_IPS = set()

def label_dataset(first_ts: float, last_ts: float, src_ip: str) -> str:
    """labels dataset based on logs 'attack start' and 'attack stop' entries and adds label column to dataset"""
    if not ATTACK_WINDOWS:
        return "normal"
    for start, stop, attack_name in ATTACK_WINDOWS:
        if (first_ts <= start and last_ts >= stop) or (start <= first_ts <= stop) or (start <= last_ts <= stop):
            return attack_name
    return "normal"

def check_bad_checksum(pkt):
    if IP in pkt:
        original_cksum = pkt[IP].chksum
        temp_pkt = pkt[IP].copy()
        del temp_pkt.chksum
        temp_pkt = IP(bytes(temp_pkt))
        return original_cksum != temp_pkt.chksum
    return False

OT_SERVICE_MAP = {
    4840: "opcua",
}

def proto_name(proto_num) -> str:
    """Converts the numeric IP protocol number to ‘tcp’/'udp' for getservbyport()"""
    return {6: "tcp", 17: "udp"}.get(proto_num, "tcp")

def resolve_service(src_port, dest_port, proto: str) -> str:
    """First detects OPC-UA, then standard Internet services via the system database; otherwise, blank"""
    for port in (dest_port, src_port):
        if port in OT_SERVICE_MAP:
            return OT_SERVICE_MAP[port]
    for port in (dest_port, src_port):
        if port is None:
            continue
        try:
            return socket.getservbyport(int(port), proto)
        except OSError:
            continue
    return ""

def classify_conn_state(syn_count, syn_ack_count, fin_or_rst_count, is_tcp) -> str:
    """Simplified Zeek-style connection status classification"""
    if not is_tcp:
        return "OTH"
    if syn_count > 0 and syn_ack_count == 0 and fin_or_rst_count == 0:
        return "S0"
    if syn_count > 0 and syn_ack_count > 0 and fin_or_rst_count > 0:
        return "SF"
    if syn_count > 0 and syn_ack_count == 0 and fin_or_rst_count > 0:
        return "REJ"
    return "OTH"
    
FLOW_TIMEOUT = 15

def get_pkt_phase(pkt_time: float) -> str:
    """determines whether a packet falls within an attack window or is normal"""
    for start, stop, name in ATTACK_WINDOWS:
        if start <= pkt_time <= stop:
            return name
    return "normal"

def extract_features(pcap:str):
    """parses pcap and extracts features"""
    report_event("Feature Extractor", "INFO", f"Starting feature extraction for pcap: {pcap}", lc, dest_channel="COORDINATOR_LOG")
    flows = defaultdict(list)
    last_pkt_time = {}
    last_phase = {}
    flow_seq = defaultdict(int)

    with PcapReader(pcap) as reader:
        report_event("Feature Extractor", "INFO", f"Reading pcap and grouping into flows: {pcap}", lc, dest_channel="COORDINATOR_LOG")
        for pkt in reader:
            if not (IP in pkt or IPv6 in pkt):
                continue

            proto = pkt.proto if IP in pkt else pkt.nh
            ip_layer = pkt[IP] if IP in pkt else pkt[IPv6]
            src_ip = ip_layer.src
            dest_ip = ip_layer.dst
            src_port = pkt[TCP].sport if TCP in pkt else (pkt[UDP].sport if UDP in pkt else None)
            dest_port = pkt[TCP].dport if TCP in pkt else (pkt[UDP].dport if UDP in pkt else None)
            base_key = (src_ip, dest_ip, src_port, dest_port, proto)

            pkt_time = float(pkt.time)
            phase = get_pkt_phase(pkt_time)

            timed_out = base_key in last_pkt_time and (pkt_time - last_pkt_time[base_key]) > FLOW_TIMEOUT
            phase_changed = base_key in last_phase and last_phase[base_key] != phase

            if timed_out or phase_changed:
                flow_seq[base_key] += 1

            last_pkt_time[base_key] = pkt_time
            last_phase[base_key] = phase

            flow_key = base_key + (flow_seq[base_key],)
            flows[flow_key].append(pkt)
        report_event("Feature Extractor", "INFO", f"Finished reading pcap and grouping into flows. Total flows: {len(flows)}", lc, dest_channel="COORDINATOR_LOG")    
    
    dataset = []
    for flow_key, packets in flows.items():

        def pkt_src(pkt):
            ip_layer = pkt[IP] if IP in pkt else pkt[IPv6]
            return ip_layer.src

        def pkt_ip_len(pkt):
            ip_layer = pkt[IP] if IP in pkt else pkt[IPv6]
            return len(ip_layer)

        first_ts = float(packets[0].time)
        last_ts = float(packets[-1].time)
        duration = last_ts - first_ts
        label = label_dataset(first_ts, last_ts, flow_key[0])
        syn_count = sum(1 for pkt in packets if TCP in pkt and pkt[TCP].flags & 0x02 != 0)
        syn_ack_count = sum(1 for pkt in packets if TCP in pkt and pkt[TCP].flags & 0x12 == 0x12)
        fin_or_rst_count = sum(1 for pkt in packets if TCP in pkt and (pkt[TCP].flags & 0x01 != 0 or pkt[TCP].flags & 0x04 != 0))
        is_tcp = any(TCP in pkt for pkt in packets)
        conn_state = classify_conn_state(syn_count, syn_ack_count, fin_or_rst_count, is_tcp)
        service = resolve_service(flow_key[2], flow_key[3], proto_name(flow_key[4]))
        pkt_lens = [len(pkt) for pkt in packets]
        pkt_len_mean = statistics.mean(pkt_lens)
        pkt_len_std = statistics.stdev(pkt_lens) if len(pkt_lens) > 1 else 0.0
        pkt_len_min = min(pkt_lens)
        pkt_len_max = max(pkt_lens)

        pkt_times = sorted(float(pkt.time) for pkt in packets)
        iats = [t2 - t1 for t1, t2 in zip(pkt_times, pkt_times[1:])]
        iat_mean = statistics.mean(iats) if iats else 0.0
        iat_std = statistics.stdev(iats) if len(iats) > 1 else 0.0
        iat_min = min(iats) if iats else 0.0
        iat_max = max(iats) if iats else 0.0
        features = net_features(
            label = label,
            ts=first_ts,
            datetime_utc=datetime.fromtimestamp(first_ts, tz=timezone.utc).isoformat(),
            src_ip=flow_key[0],
            dest_ip=flow_key[1],
            src_port=flow_key[2],
            dest_port=flow_key[3],
            protocol=str(flow_key[4]),
            service=service,
            duration=duration,
            scr_bytes=sum(len(pkt) for pkt in packets if pkt_src(pkt) == flow_key[0]),
            des_bytes=sum(len(pkt) for pkt in packets if pkt_src(pkt) == flow_key[1]),
            scr_pkts=sum(1 for pkt in packets if pkt_src(pkt) == flow_key[0]),
            des_pkts=sum(1 for pkt in packets if pkt_src(pkt) == flow_key[1]),
            scr_ip_bytes=sum(pkt_ip_len(pkt) for pkt in packets if pkt_src(pkt) == flow_key[0]),
            des_ip_bytes=sum(pkt_ip_len(pkt) for pkt in packets if pkt_src(pkt) == flow_key[1]),
            conn_state=conn_state,
            total_bytes=sum(len(pkt) for pkt in packets),
            byte_rate=float(sum(len(pkt) for pkt in packets) / (packets[-1].time - packets[0].time)) if packets[-1].time > packets[0].time else 0,
            total_pkts=len(packets),
            pkts_rate=float(len(packets) / (packets[-1].time - packets[0].time)) if packets[-1].time > packets[0].time else 0,
            orig_bytes_ratio=(sum(len(pkt) for pkt in packets if pkt_src(pkt) == flow_key[0]) / sum(len(pkt) for pkt in packets)) if sum(len(pkt) for pkt in packets) > 0 else 0,
            resp_bytes_ratio=(sum(len(pkt) for pkt in packets if pkt_src(pkt) == flow_key[1]) / sum(len(pkt) for pkt in packets)) if sum(len(pkt) for pkt in packets) > 0 else 0,
            orig_pkts_ratio=(sum(1 for pkt in packets if pkt_src(pkt) == flow_key[0]) / len(packets)) if len(packets) > 0 else 0,
            resp_pkts_ratio=(sum(1 for pkt in packets if pkt_src(pkt) == flow_key[1]) / len(packets)) if len(packets) > 0 else 0,
            syn=syn_count,
            syn_ack=syn_ack_count,
            pure_ack=sum(1 for pkt in packets if TCP in pkt and pkt[TCP].flags & 0x10 != 0 and pkt[TCP].flags & 0x02 == 0 and pkt[TCP].flags & 0x04 == 0),
            packet_with_payload=sum(1 for pkt in packets if (TCP in pkt and len(pkt[TCP].payload) > 0) or (UDP in pkt and len(pkt[UDP].payload) > 0) or (ICMP in pkt and len(pkt[ICMP].payload) > 0)),
            fin_or_rst=fin_or_rst_count,
            bad_checksum=sum(1 for pkt in packets if IP in pkt and check_bad_checksum(pkt)),
            syn_with_rst=sum(1 for pkt in packets if TCP in pkt and pkt[TCP].flags & 0x02 != 0 and pkt[TCP].flags & 0x04 != 0),
            pkt_len_mean=pkt_len_mean,
            pkt_len_std=pkt_len_std,
            pkt_len_min=pkt_len_min,
            pkt_len_max=pkt_len_max,
            iat_mean=iat_mean,
            iat_std=iat_std,
            iat_min=iat_min,
            iat_max=iat_max
        )
        dataset.append(features)
        
    return dataset

def fetch_process_timeseries(capture_start_ts: float, capture_stop_ts: float) -> pd.DataFrame:
    url = os.environ.get("INFLUXDB_URL", "http://influxdb_IP")
    token = os.environ.get("INFLUXDB_TOKEN")
    org = os.environ.get("INFLUXDB_ORG", "fh")
    bucket = os.environ.get("INFLUXDB_BUCKET", "OPCUA_DATA")

    if not token:
        raise RuntimeError("INFLUXDB_TOKEN not set")

    start_dt = datetime.fromtimestamp(capture_start_ts, tz=timezone.utc)
    stop_dt = datetime.fromtimestamp(capture_stop_ts, tz=timezone.utc)
    start_str = start_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    stop_str = stop_dt.strftime("%Y-%m-%dT%H:%M:%SZ")

    client = InfluxDBClient(url=url, token=token, org=org)
    read_api = client.query_api()

    seed_query = (
        f'from(bucket: "{bucket}") '
        f'|> range(start: 2020-01-01T00:00:00Z, stop: {start_str}) '
        f'|> filter(fn: (r) => r._field =~ /^Control\\./) '
        f'|> group(columns: ["_field"]) '
        f'|> last()'
    )
    try:
        seed_df = read_api.query_data_frame(org=org, query=seed_query)
        if isinstance(seed_df, list):
            seed_df = pd.concat(seed_df, ignore_index=True)
    except Exception as e:
        print(f"Error occurred while querying InfluxDB (seed): {e}")
        seed_df = pd.DataFrame(columns=["_time", "_field", "_value"])

    window_query = (
        f'from(bucket: "{bucket}") '
        f'|> range(start: {start_str}, stop: {stop_str}) '
        f'|> filter(fn: (r) => r._field =~ /^Control\\./) '
    )
    try:
        window_df = read_api.query_data_frame(org=org, query=window_query)
        if isinstance(window_df, list):
            window_df = pd.concat(window_df, ignore_index=True)
    except Exception as e:
        print(f"Error occurred while querying InfluxDB (window): {e}")
        window_df = pd.DataFrame(columns=["_time", "_field", "_value"])

    client.close()

    df = pd.concat([seed_df, window_df], ignore_index=True)
    if not df.empty:
        df["_time"] = pd.to_datetime(df["_time"], utc=True)
        df = df.sort_values("_time")
    return df

def build_process_dataset(timeseries_df: pd.DataFrame, capture_start_ts: float, capture_stop_ts: float) -> list:
    """Creates a 1 Hz grid between capture_start_ts and capture_stop_ts"""
    start_dt = datetime.fromtimestamp(capture_start_ts, tz=timezone.utc)
    stop_dt = datetime.fromtimestamp(capture_stop_ts, tz=timezone.utc)

    grid = pd.date_range(start=start_dt, end=stop_dt, freq="1s")
    grid_df = pd.DataFrame({"tick": grid})

    results = pd.DataFrame(index=grid_df.index)

    for attr, field_name in FIELD_MAP.items():
        sub = timeseries_df[timeseries_df["_field"] == field_name][["_time", "_value"]].dropna().sort_values("_time").reset_index(drop=True)
        if sub.empty:
            results[attr] = None
            continue
        merged = pd.merge_asof(grid_df[["tick"]], sub, left_on="tick", right_on="_time", direction="backward")
        results[attr] = merged["_value"].values

    for col in ["production_cycle_running", "powered_on", "free_running", "remove_produced_part_automatically"]:
        results[col] = results[col].apply(lambda v: int(v) if isinstance(v, bool) else v)

    epoch = pd.Timestamp("1970-01-01", tz="UTC")
    results["ts"] = (grid_df["tick"] - epoch) / pd.Timedelta(seconds=1)
    results["datetime_utc"] = grid_df["tick"].dt.strftime("%Y-%m-%dT%H:%M:%S+00:00")

    ts_values = results["ts"].values
    labels = np.full(len(ts_values), "normal", dtype=object)
    for start, stop, name in ATTACK_WINDOWS:
        mask = (ts_values >= start) & (ts_values <= stop)
        labels[mask] = name
    results["label"] = labels

    column_order = ["label", "ts", "datetime_utc"] + list(FIELD_MAP.keys())
    results = results[column_order]

    return results.to_dict(orient="records")

def set_attack_times(range_start:float | None = None, range_end:float | None = None):
    """sets global attack start and stop times based on log entries"""
    global ATTACK_WINDOWS
    global ATTACKER_IPS
    ATTACK_WINDOWS = []
    ATTACKER_IPS = set()

    current_start = None
    current_name = "unknown_attack"
    with open("logs/logger.out", "r") as f:
        for line in f:
            if "[Coordinator]" in line and "alias_set requested for" in line:
                match = re.search(r'alias_set requested for ([\d.]+):', line)
                if match:
                    ATTACKER_IPS.add(match.group(1))
                continue
            
            if "[Coordinator]" in line and "attack_label:" in line:
                match = re.search(r'attack_label:\s*(\S+)', line)
                if match:
                    current_name = match.group(1)
                continue

            if "[Attack Client]" not in line:
                continue

            try:
                date_str = line[:19]
                dt = datetime.strptime(date_str, "%Y-%m-%d %H:%M:%S")
                timestamp = dt.timestamp()
            except Exception as e:
                print(f"Error parsing date from log line: {line}. Error: {e}")
                continue
            if "INFO: running" in line:
                current_start = timestamp
            elif "INFO: finished" in line and current_start is not None:
                ATTACK_WINDOWS.append((current_start, timestamp, current_name))
                current_start = None
                current_name = "unknown_attack"
    
    if range_start is not None and range_end is not None:
        ATTACK_WINDOWS = [
            (start, stop, name)
            for start, stop, name in ATTACK_WINDOWS
            if (start <= range_end) or (stop >= range_start)
        ]

def get_capture_window():
    """determines the actual start and stop times of the recording based on the log entries from the capture module"""
    capture_start = None
    capture_stop = None
    with open("logs/logger.out", "r") as f:
        for line in f:
            if "[Capture Module]" not in line:
                continue
            try:
                date_str = line[:19]
                dt = datetime.strptime(date_str, "%Y-%m-%d %H:%M:%S")
                timestamp = dt.timestamp()
            except Exception as e:
                print(f"Error parsing date from log line: {line}. Error: {e}")
                continue
            if "_capture_worker started on:" in line:
                capture_start = timestamp
            elif "_capture_worker stopped" in line:
                capture_stop = timestamp
    return capture_start, capture_stop

def create_dataset():
    """Loads the PCAP from the buffer and creates separate Network Datasets (flows) and Process Datasets (1 Hz)"""
    set_attack_times()

    net_data = extract_features(PCAP_PATH)
    
    capture_start_ts, capture_stop_ts = get_capture_window()
    if capture_start_ts is None or capture_stop_ts is None:
        report_event("Feature Extractor", "WARN", "Capture window cannot be determined from the log; fall back to the first/last packet", lc, dest_channel="COORDINATOR_LOG")
        capture_start_ts = net_data[0].ts
        capture_stop_ts = net_data[-1].ts

    start_time = datetime.fromtimestamp(capture_start_ts, tz=timezone.utc)
    stop_time = datetime.fromtimestamp(capture_stop_ts, tz=timezone.utc)

    report_event("Feature Extractor", "INFO", f"Extracted network features for {len(net_data)} flows. Capture window: {start_time} to {stop_time}", lc, dest_channel="COORDINATOR_LOG")

    net_df = pd.DataFrame([flow.__dict__ for flow in net_data])
    net_df.to_json(JSON_PATH, orient="records", indent=4)
    print("Network dataset created and saved successfully.")
    report_event("Feature Extractor", "INFO", f"Network dataset created and saved to {JSON_PATH}", lc, dest_channel="COORDINATOR_LOG")

    timeseries_df = fetch_process_timeseries(capture_start_ts, capture_stop_ts)
    process_records = build_process_dataset(timeseries_df, capture_start_ts, capture_stop_ts)
    process_json_path = JSON_PATH.replace("dataset_", "process_dataset_")
    pd.DataFrame(process_records).to_json(process_json_path, orient="records", indent=4)
    print("Process dataset created and saved successfully.")
    report_event("Feature Extractor", "INFO", f"Process dataset created and saved to {process_json_path}", lc, dest_channel="COORDINATOR_LOG")

    dest_path = PCAP_PATH.replace('pcap/', 'dataset/')
    os.rename(PCAP_PATH, dest_path)
    print(f"Pcap file moved to archive: {dest_path}")
    report_event("Feature Extractor", "INFO", f"Pcap file moved to archive: {dest_path}", lc, dest_channel="COORDINATOR_LOG")

    shutil.copy2("logs/logger.out", f"dataset/logger_{int(datetime.now().timestamp())}.out")
    report_event("Feature Extractor", "INFO", f"Log file archived: dataset/logger_{int(datetime.now().timestamp())}.out", lc, dest_channel="COORDINATOR_LOG")

def on_cmd(channel,data):

    if channel != "FEATURE_EXTR":
        return
    
    try:
        msg = extract_cmd_t.decode(data)

        if not hasattr(msg, "command") or msg.command == "":
            return
        
        if msg.command == "extract_features":
            report_event("Feature Extractor", "INFO", f"extract_features command received: {channel}", lc, dest_channel="COORDINATOR_LOG")
            if msg.file:
                global PCAP_PATH; PCAP_PATH = f"pcap/{msg.file}"
                report_event("Feature Extractor", "INFO", f"PCAP path set to: {PCAP_PATH}", lc, dest_channel="COORDINATOR_LOG")
            if PCAP_PATH:
                global JSON_PATH; JSON_PATH = PCAP_PATH.replace('pcap/', 'dataset/').replace('capture_Ethernet', 'dataset').replace('.pcap', '.json')
                os.makedirs("dataset", exist_ok=True)
                report_event("Feature Extractor", "INFO", f"JSON path set to: {JSON_PATH}", lc, dest_channel="COORDINATOR_LOG")
                publish_task_status("extract_features", "Feature Extraction", "running", lc=lc)
                create_dataset()
                publish_task_status("extract_features", "Feature Extraction", "finished", lc=lc)

    except Exception as e:
        report_event("Feature Extractor", "ERROR", f"Error processing command: {e}", lc, dest_channel="COORDINATOR_LOG")
        print(f"Error processing command: {e}")
        publish_task_status("extract_features", "Feature Extraction", "error", lc=lc)
        return

if __name__ == "__main__":
    # request_ntp()
    lc = get_lc()
    lc.subscribe("FEATURE_EXTR", on_cmd)
    while True:
        lc.handle()