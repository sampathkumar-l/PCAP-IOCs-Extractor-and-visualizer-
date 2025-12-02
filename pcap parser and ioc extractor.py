# streamlit_ioc_app_fixed.py
import streamlit as st
import tempfile
import os
import shutil
import json
import subprocess
import pandas as pd
from pymongo import MongoClient
from pathlib import Path
import plotly.express as px
import plotly.graph_objects as go
import re
import requests
import math
import base64
import time

# Optional: network graph (pyvis) if you used earlier; keep import guarded
try:
    import networkx as nx
    from pyvis.network import Network
except Exception:
    nx = None
    Network = None

# ---------------------------
# CONFIG (edit these)
# ---------------------------
VT_API_KEY = "1b8c914ed5843f47e63d305d08bf623950b34fadf64027130fef20e4afb3a6f9"  # replace if you want to hardcode
MONGO_URI = "mongodb://localhost:27017/"
DB_NAME = "ioc_db"
COLLECTION = "iocs"

ZEEK_BIN = "/opt/zeek/bin/zeek"
SURICATA_BIN = "suricata"

SUSPICIOUS_EXTS = {
    ".exe", ".dll", ".dat", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".js",
    ".jar", ".apk", ".bin", ".com", ".pif", ".cpl", ".lnk", ".msi", ".img", ".iso"
}

# ---------------------------
# Session init (persist results)
# ---------------------------
if "dfs" not in st.session_state:
    st.session_state["dfs"] = None
if "vt_cache" not in st.session_state:
    st.session_state["vt_cache"] = {}

# ---------------------------
# Mongo helper
# ---------------------------
@st.cache_resource
def get_mongo_client():
    try:
        client = MongoClient(MONGO_URI, serverSelectionTimeoutMS=5000)
        client.server_info()
        return client
    except Exception:
        return None

client = get_mongo_client()
col = client[DB_NAME][COLLECTION] if client else None

# ---------------------------
# Zeek log reader (robust)
# ---------------------------
def read_zeek_log(file_path):
    meta = {"separator":"\t","set_separator":",","empty_field":"(empty)","unset_field":"-","fields":[]}
    rows = []
    try:
        with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
            data_lines = []
            for line in f:
                if line.startswith("#separator"):
                    parts = line.strip().split()
                    if len(parts) >= 2:
                        token = parts[1]
                        try:
                            meta["separator"] = bytes(token, "utf-8").decode("unicode_escape")
                        except Exception:
                            meta["separator"] = "\t"
                elif line.startswith("#set_separator"):
                    meta["set_separator"] = line.split("\t")[-1].strip()
                elif line.startswith("#empty_field"):
                    meta["empty_field"] = line.split("\t")[-1].strip()
                elif line.startswith("#unset_field"):
                    meta["unset_field"] = line.split("\t")[-1].strip()
                elif line.startswith("#fields"):
                    parts = line.strip().split("\t")
                    meta["fields"] = [p.strip() for p in parts[1:]]
                elif not line.startswith("#"):
                    data_lines.append(line.rstrip("\n"))
        if not meta["fields"]:
            return pd.DataFrame()
        if not data_lines:
            return pd.DataFrame(columns=meta["fields"])
        parsed = []
        for ln in data_lines:
            parts = ln.split(meta["separator"])
            if len(parts) < len(meta["fields"]):
                parts += [""] * (len(meta["fields"]) - len(parts))
            parsed.append(parts[:len(meta["fields"])])
        df = pd.DataFrame(parsed, columns=meta["fields"])
        df.replace(meta["unset_field"], "", inplace=True)
        df.replace(meta["empty_field"], "", inplace=True)
        return df
    except Exception as e:
        st.error(f"Failed to read Zeek log {file_path}: {e}")
        return pd.DataFrame()

# ---------------------------
# Suricata eve.json reader
# ---------------------------
def read_suricata_eve(eve_path):
    alerts=[]; dns_rows=[]; http_rows=[]; tls_rows=[]; file_rows=[]
    if not os.path.exists(eve_path):
        return pd.DataFrame(), pd.DataFrame(), pd.DataFrame(), pd.DataFrame(), pd.DataFrame()
    packet_counter = 0
    with open(eve_path, "r", encoding="utf-8", errors="ignore") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                event = json.loads(line)
            except Exception:
                continue
            packet_counter += 1
            etype = event.get("event_type", "").lower()
            # alert
            if "alert" in event:
                a = event.get("alert", {}) or {}
                alerts.append({
                    "packet_num": packet_counter,
                    "timestamp": event.get("timestamp",""),
                    "flow_id": event.get("flow_id",""),
                    "src_ip": event.get("src_ip",""),
                    "src_port": event.get("src_port",""),
                    "dest_ip": event.get("dest_ip",""),
                    "dest_port": event.get("dest_port",""),
                    "proto": event.get("proto",""),
                    "signature": a.get("signature",""),
                    "category": a.get("category",""),
                    "severity": a.get("severity",""),
                    "signature_id": a.get("signature_id",""),
                })
            # dns
            if etype == "dns" or "dns" in event:
                dns = event.get("dns", {}) or {}
                queries = dns.get("queries", []) or []
                qnames = []
                if isinstance(queries, list):
                    for q in queries:
                        if isinstance(q, dict):
                            qnames.append(q.get("rrname",""))
                        else:
                            qnames.append(str(q))
                answers = dns.get("answers", []) or []
                ans_list = []
                if isinstance(answers, list):
                    for a in answers:
                        if isinstance(a, dict):
                            rrname = a.get("rrname","")
                            rrtype = a.get("rrtype","")
                            rdata = a.get("rdata","")
                            ans_list.append(f"{rrname}|{rrtype}|{rdata}")
                        else:
                            ans_list.append(str(a))
                dns_rows.append({
                    "packet_num": packet_counter,
                    "timestamp": event.get("timestamp",""),
                    "src_ip": event.get("src_ip",""),
                    "src_port": event.get("src_port",""),
                    "dest_ip": event.get("dest_ip",""),
                    "dest_port": event.get("dest_port",""),
                    "proto": event.get("proto",""),
                    "queries": ",".join(qnames),
                    "answers": ",".join(ans_list),
                    "rcode": dns.get("rcode",""),
                    "tx_id": dns.get("tx_id", dns.get("id",""))
                })
            # http
            if etype == "http" or "http" in event:
                http = event.get("http", {}) or {}
                hostname = http.get("hostname","") or http.get("host","")
                url = http.get("url","") or http.get("uri","")
                http_rows.append({
                    "packet_num": packet_counter,
                    "timestamp": event.get("timestamp",""),
                    "flow_id": event.get("flow_id",""),
                    "src_ip": event.get("src_ip",""),
                    "src_port": event.get("src_port",""),
                    "dest_ip": event.get("dest_ip",""),
                    "dest_port": event.get("dest_port",""),
                    "proto": event.get("proto",""),
                    "method": http.get("http_method","") or http.get("method",""),
                    "hostname": hostname,
                    "url": url,
                    "user_agent": http.get("http_user_agent","") or http.get("user_agent",""),
                    "status": http.get("status",""),
                    "content_type": http.get("http_content_type","") or http.get("content_type",""),
                    "length": http.get("length","")
                })
            # tls
            if etype == "tls" or "tls" in event:
                tls = event.get("tls", {}) or {}
                ja3 = tls.get("ja3", {})
                ja3_hash = ja3.get("hash","") if isinstance(ja3, dict) else ""
                ja3s = tls.get("ja3s", {})
                ja3s_hash = ja3s.get("hash","") if isinstance(ja3s, dict) else ""
                tls_rows.append({
                    "packet_num": packet_counter,
                    "timestamp": event.get("timestamp",""),
                    "src_ip": event.get("src_ip",""),
                    "src_port": event.get("src_port",""),
                    "dest_ip": event.get("dest_ip",""),
                    "dest_port": event.get("dest_port",""),
                    "proto": event.get("proto",""),
                    "version": tls.get("version",""),
                    "subject": tls.get("subject",""),
                    "issuerdn": tls.get("issuerdn",""),
                    "sni": tls.get("sni",""),
                    "ja3": ja3_hash,
                    "ja3s": ja3s_hash
                })
            # fileinfo
            if etype == "fileinfo" or "fileinfo" in event:
                finfo = event.get("fileinfo",{}) or {}
                file_rows.append({
                    "packet_num": packet_counter,
                    "timestamp": event.get("timestamp",""),
                    "src_ip": event.get("src_ip",""),
                    "src_port": event.get("src_port",""),
                    "dest_ip": event.get("dest_ip",""),
                    "dest_port": event.get("dest_port",""),
                    "proto": event.get("proto",""),
                    "filename": finfo.get("filename",""),
                    "size": finfo.get("size",""),
                    "md5": finfo.get("md5",""),
                    "sha1": finfo.get("sha1",""),
                    "sha256": finfo.get("sha256",""),
                    "magic": finfo.get("magic","")
                })
    return pd.DataFrame(alerts), pd.DataFrame(dns_rows), pd.DataFrame(http_rows), pd.DataFrame(tls_rows), pd.DataFrame(file_rows)

# ---------------------------
# Suricata fast.log parser (regex)
# ---------------------------
FAST_RE = re.compile(
    r'(?P<ts>\d{2}/\d{2}/\d{4}-\d{2}:\d{2}:\d{2}\.\d+)\s+\[\*\*\]\s+\[(?P<gid>\d+):(?P<sid>\d+):(?P<rev>\d+)\]\s+(?P<sig>.*?)\s+\[\*\*\]\s+\[Classification:\s*(?P<class>.*?)\]\s+\[Priority:\s*(?P<priority>\d+)\]\s+\{(?P<proto>\w+)\}\s+(?P<src>[\d\.]+):(?P<srcport>\d+)\s+->\s+(?P<dst>[\d\.]+):(?P<dstport>\d+)'
)

def parse_fast_log(fast_path):
    rows=[]
    if not os.path.exists(fast_path):
        return pd.DataFrame()
    with open(fast_path, "r", encoding="utf-8", errors="ignore") as fh:
        for ln in fh:
            ln = ln.strip()
            if not ln:
                continue
            m = FAST_RE.search(ln)
            if m:
                rows.append({
                    "timestamp": m.group("ts"),
                    "gid": m.group("gid"),
                    "sid": m.group("sid"),
                    "rev": m.group("rev"),
                    "signature": m.group("sig"),
                    "classification": m.group("class"),
                    "priority": int(m.group("priority")),
                    "proto": m.group("proto"),
                    "src_ip": m.group("src"),
                    "src_port": m.group("srcport"),
                    "dest_ip": m.group("dst"),
                    "dest_port": m.group("dstport"),
                    "raw": ln
                })
            else:
                rows.append({"timestamp": None, "signature": ln, "raw": ln})
    return pd.DataFrame(rows)

# ---------------------------
# Zeek dir parser & run functions
# ---------------------------
def parse_zeek_dir(zeek_dir):
    results = {}
    results['conn'] = read_zeek_log(os.path.join(zeek_dir, "conn.log")) if os.path.exists(os.path.join(zeek_dir,"conn.log")) else pd.DataFrame()
    results['dns'] = read_zeek_log(os.path.join(zeek_dir, "dns.log")) if os.path.exists(os.path.join(zeek_dir,"dns.log")) else pd.DataFrame()
    results['http'] = read_zeek_log(os.path.join(zeek_dir, "http.log")) if os.path.exists(os.path.join(zeek_dir,"http.log")) else pd.DataFrame()
    results['ssl'] = read_zeek_log(os.path.join(zeek_dir, "ssl.log")) if os.path.exists(os.path.join(zeek_dir,"ssl.log")) else pd.DataFrame()
    # extracted
    extract_list=[]
    extract_dir = os.path.join(zeek_dir, "extract_files")
    if os.path.isdir(extract_dir):
        for root,_,files in os.walk(extract_dir):
            for fn in files:
                p = os.path.join(root, fn)
                try: sz = os.path.getsize(p)
                except: sz = 0
                extract_list.append({"path": p, "name": fn, "size": sz})
    results['extracted_files'] = extract_list
    return results

def run_zeek(pcap_path: str, out_dir: str) -> tuple:
    try:
        os.makedirs(out_dir, exist_ok=True)
        extract_dir = os.path.join(out_dir, "extract_files")
        os.makedirs(extract_dir, exist_ok=True)
        local_policy = os.path.join(out_dir, "local-policy.zeek")
        with open(local_policy, "w") as f:
            f.write("""
@load base/protocols/conn
@load base/protocols/dns
@load base/protocols/http
@load base/protocols/ssl
@load base/files/extract

redef FileExtract::prefix = "./extract_files/";
redef FileExtract::default_limit = 10485760;
""")
        zeek_cmd = ZEEK_BIN if os.path.exists(ZEEK_BIN) else "zeek"
        if shutil.which(zeek_cmd) is None and shutil.which("zeek") is None:
            return False, f"Zeek binary not found ({ZEEK_BIN})."
        cmd = [zeek_cmd, "-C", "-r", pcap_path, local_policy]
        sp = subprocess.run(cmd, cwd=out_dir, capture_output=True, text=True, timeout=900)
        if sp.returncode != 0:
            # partial success?
            if any(fname.endswith(".log") for fname in os.listdir(out_dir)):
                return True, f"Zeek finished with code {sp.returncode} (partial logs created)."
            return False, sp.stderr[:2000] or sp.stdout[:2000] or f"Zeek returned {sp.returncode}"
        return True, "Zeek completed successfully"
    except subprocess.TimeoutExpired:
        return False, "Zeek timed out (>timeout)."
    except Exception as e:
        return False, str(e)

def run_suricata(pcap_path: str, out_dir: str) -> tuple:
    try:
        os.makedirs(out_dir, exist_ok=True)
        suricata_cmd = SURICATA_BIN if os.path.exists(SURICATA_BIN) else "suricata"
        if shutil.which(suricata_cmd) is None and shutil.which("suricata") is None:
            return False, f"Suricata binary not found ({SURICATA_BIN})."
        cmd = [suricata_cmd, "-k", "none", "-r", pcap_path, "-l", out_dir]
        sp = subprocess.run(cmd, capture_output=True, text=True, timeout=900)
        if sp.returncode != 0:
            if os.path.exists(os.path.join(out_dir, "eve.json")):
                return True, f"Suricata finished with warnings: {sp.stderr[:2000]}"
            return False, sp.stderr[:2000] or sp.stdout[:2000] or f"Suricata returned {sp.returncode}"
        return True, "Suricata completed successfully"
    except subprocess.TimeoutExpired:
        return False, "Suricata timed out (>timeout)."
    except Exception as e:
        return False, str(e)

# ---------------------------
# Helpers: VT, entropy, strings, geoip, beacon detection
# ---------------------------
def vt_lookup(resource: str, api_key: str = None):
    if not api_key:
        return {"error":"No API key provided"}
    cache = st.session_state["vt_cache"]
    if resource in cache:
        return cache[resource]
    headers = {"x-apikey": api_key}
    try:
        if all(c in "0123456789abcdefABCDEF" for c in resource) and len(resource) in (32,40,64):
            url = f"https://www.virustotal.com/api/v3/files/{resource}"
        elif resource.count(".")>=1 and "://" not in resource and ":" not in resource:
            url = f"https://www.virustotal.com/api/v3/domains/{resource}"
        elif resource.startswith("http://") or resource.startswith("https://"):
            encoded = base64.urlsafe_b64encode(resource.encode()).decode().strip("=")
            url = f"https://www.virustotal.com/api/v3/urls/{encoded}"
        else:
            url = f"https://www.virustotal.com/api/v3/ip_addresses/{resource}"
        r = requests.get(url, headers=headers, timeout=15)
        cache[resource] = r.json() if r.status_code==200 else {"error":f"VT status {r.status_code}"}
        return cache[resource]
    except Exception as e:
        cache[resource] = {"error": str(e)}
        return cache[resource]

def entropy(data: bytes) -> float:
    if not data: return 0.0
    occ = {}
    for b in data:
        occ[b] = occ.get(b, 0) + 1
    ent = 0.0; length = len(data)
    for v in occ.values():
        p = v/length; ent -= p * math.log2(p)
    return ent

def extract_strings(data: bytes, min_len: int = 4):
    res = []; cur = []
    for b in data:
        if 32 <= b < 127:
            cur.append(chr(b))
        else:
            if len(cur) >= min_len:
                res.append(''.join(cur))
            cur = []
    if len(cur) >= min_len:
        res.append(''.join(cur))
    return res

def analyze_file_path(path: str):
    out = {"size":0,"entropy":None,"strings":[],"pe":None}
    try:
        with open(path, "rb") as fh:
            data = fh.read()
            out["size"] = len(data)
            out["entropy"] = round(entropy(data), 3)
            out["strings"] = extract_strings(data, 4)[:50]
    except Exception as e:
        out["error"] = str(e)
    return out

def geoip_batch(ips):
    result = {}
    BATCH = 100
    for i in range(0, len(ips), BATCH):
        chunk = ips[i:i+BATCH]
        try:
            r = requests.post("http://ip-api.com/batch", json=[{"query":ip} for ip in chunk], timeout=15)
            if r.status_code == 200:
                arr = r.json()
                for it in arr:
                    ip = it.get("query"); result[ip] = it
            else:
                for ip in chunk: result[ip] = None
        except Exception:
            for ip in chunk: result[ip] = None
    return result

def detect_beaconing(conn_df: pd.DataFrame, min_events: int = 4, max_cv: float = 0.35):
    if conn_df is None or conn_df.empty:
        return []
    # normalize timestamps to numeric seconds
    if "ts" in conn_df.columns:
        times = pd.to_numeric(conn_df["ts"], errors="coerce")
    elif "start" in conn_df.columns:
        times = pd.to_numeric(conn_df["start"], errors="coerce")
    else:
        times = pd.to_datetime(conn_df.get("timestamp", pd.Series([None]*len(conn_df))), errors="coerce").astype('int64')/1e9
    df = conn_df.copy()
    df["_ts_num"] = times
    if "id.orig_h" in df.columns and "id.resp_h" in df.columns:
        group_cols = ["id.orig_h", "id.resp_h"]
    elif "src_ip" in df.columns and "dest_ip" in df.columns:
        group_cols = ["src_ip", "dest_ip"]
    else:
        return []
    g = df.dropna(subset=["_ts_num"]).groupby(group_cols)
    cand = []
    for k,grp in g:
        times_sorted = sorted(grp["_ts_num"].astype(float).tolist())
        if len(times_sorted) < min_events:
            continue
        intervals = [t2 - t1 for t1,t2 in zip(times_sorted, times_sorted[1:])]
        if not intervals:
            continue
        avg = sum(intervals)/len(intervals)
        std = (sum((i-avg)**2 for i in intervals)/len(intervals))**0.5
        cv = std/avg if avg>0 else float('inf')
        if cv <= max_cv:
            cand.append({"src":k[0] if isinstance(k,tuple) else k, "dst":k[1] if isinstance(k,tuple) else None,
                         "count":len(times_sorted), "avg_interval":round(avg,3), "cv":round(cv,3)})
    return sorted(cand, key=lambda x: x["count"], reverse=True)

# ---------------------------
# Process uploaded pcap
# ---------------------------
def process_pcap(uploaded_file):
    work = tempfile.mkdtemp(prefix="ioc_")
    pcap_path = os.path.join(work, "upload.pcap")
    with open(pcap_path, "wb") as f:
        f.write(uploaded_file.getbuffer())
    zeek_out = os.path.join(work, "zeek_out")
    sur_out = os.path.join(work, "suricata_out")
    os.makedirs(zeek_out, exist_ok=True); os.makedirs(sur_out, exist_ok=True)

    zeek_ok, zeek_msg = run_zeek(pcap_path, zeek_out)
    if zeek_ok:
        st.success(f"Zeek: {zeek_msg}")
    else:
        st.error(f"Zeek: {zeek_msg}")

    sur_ok, sur_msg = run_suricata(pcap_path, sur_out)
    if sur_ok:
        st.success(f"Suricata: {sur_msg}")
    else:
        st.error(f"Suricata: {sur_msg}")

    zeek_res = parse_zeek_dir(zeek_out)
    zeek_conn = zeek_res.get("conn", pd.DataFrame())
    zeek_dns = zeek_res.get("dns", pd.DataFrame())
    zeek_http = zeek_res.get("http", pd.DataFrame())
    zeek_ssl = zeek_res.get("ssl", pd.DataFrame())
    zeek_files = zeek_res.get("extracted_files", [])

    # Suricata eve.json
    eve = None
    for f in os.listdir(sur_out):
        if f.startswith("eve") and f.endswith(".json"):
            eve = os.path.join(sur_out, f)
            break
    if eve:
        sur_alerts, sur_dns, sur_http, sur_tls, sur_files = read_suricata_eve(eve)
    else:
        sur_alerts = sur_dns = sur_http = sur_tls = sur_files = pd.DataFrame()

    # fast.log
    fast_path = os.path.join(sur_out, "fast.log")
    sur_fast = parse_fast_log(fast_path) if os.path.exists(fast_path) else pd.DataFrame()

    # Optional: push to Mongo (first N rows)
    combined = []
    for df, tag in [(zeek_conn,"zeek_conn"), (zeek_dns,"zeek_dns"), (zeek_http,"zeek_http"), (zeek_ssl,"zeek_ssl"),
                    (sur_alerts,"sur_alert"), (sur_dns,"sur_dns"), (sur_http,"sur_http"), (sur_files,"sur_file")]:
        if isinstance(df, pd.DataFrame) and not df.empty:
            for _, row in df.head(2000).iterrows():
                rec = row.to_dict(); rec["_source_table"] = tag
                combined.append(rec)
    if col is not None and combined:
        try:
            col.delete_many({}); col.insert_many(combined)
        except Exception:
            pass

    return {
        "workdir": work,
        "zeek_conn": zeek_conn,
        "zeek_dns": zeek_dns,
        "zeek_http": zeek_http,
        "zeek_ssl": zeek_ssl,
        "zeek_files": zeek_files,
        "sur_alerts": sur_alerts,
        "sur_dns": sur_dns,
        "sur_http": sur_http,
        "sur_tls": sur_tls,
        "sur_files": sur_files,
        "sur_fast": sur_fast
    }

# ---------------------------
# UI: header & sidebar
# ---------------------------
st.set_page_config(page_title="PCAP IOC Extractor (fixed)", layout="wide", page_icon="🔍")
st.markdown("<h2 style='text-align:center; color:#FF6B6B'>🔍 PCAP IOC Extractor</h2>", unsafe_allow_html=True)
with st.sidebar:
    st.header("Configuration")
    st.write(f"Zeek: `{ZEEK_BIN}`")
    st.write(f"Suricata: `{SURICATA_BIN}`")
    st.write("Upload a PCAP and click Start Analysis. Results persist across pages.")
    st.markdown("---")
    if client:
        st.success("MongoDB connected")
    else:
        st.info("MongoDB not connected (optional)")

page = st.sidebar.radio("Select page", ["Tables View", "Graphs & Analytics", "Advanced Threat Analysis"])

# Always show uploader and Start button (outside page blocks)
uploaded = st.file_uploader("📤 Upload a PCAP/PCAPNG file", type=["pcap","pcapng"])
if uploaded is not None:
    if st.button("🚀 Start Analysis", use_container_width=True):
        with st.spinner("Running Zeek + Suricata... this can take a while"):
            result = process_pcap(uploaded)
            st.session_state["dfs"] = result
            st.success("Analysis complete — results stored in session.")

dfs = st.session_state["dfs"]

# helper to show table
def show_table(df, title, height=300):
    st.subheader(title)
    if df is None or (isinstance(df, pd.DataFrame) and df.empty):
        st.info("No data")
        return
    st.dataframe(df, use_container_width=True, height=height)
    csv = df.to_csv(index=False)
    st.download_button(label=f"📥 Download {title} as CSV", data=csv, file_name=f"{title.replace(' ','_').lower()}.csv", mime="text/csv")

# ---------------------------
# PAGE: Tables View
# ---------------------------
if page == "Tables View":
    st.markdown("## Tables View")
    if dfs is None:
        st.info("No analysis results yet. Upload a pcap and run analysis.")
    else:
        left, right = st.columns(2)
        with left:
            st.markdown("### Zeek")
            show_table(dfs.get("zeek_conn"), "Zeek - conn.log")
            show_table(dfs.get("zeek_http"), "Zeek - http.log")
            show_table(dfs.get("zeek_dns"), "Zeek - dns.log")
        with right:
            st.markdown("### Zeek extracted & ssl")
            show_table(dfs.get("zeek_ssl"), "Zeek - ssl.log")
            st.markdown("#### Files extracted by Zeek")
            zeek_files = dfs.get("zeek_files") or []
            if zeek_files:
                for ef in zeek_files:
                    st.write(f"• {ef.get('name')} — {ef.get('size',0):,} bytes")
                    try:
                        with open(ef.get("path"), "rb") as fh:
                            st.download_button(label=f"⬇️ {ef.get('name')}", data=fh, file_name=ef.get('name'), key=ef.get('path'))
                    except Exception:
                        st.write("Error reading file")
        st.markdown("---")
        st.markdown("### Suricata")
        show_table(dfs.get("sur_fast"), "Suricata - fast.log")
        show_table(dfs.get("sur_alerts"), "Suricata - alerts (eve.json)")
        show_table(dfs.get("sur_dns"), "Suricata - dns (eve.json)")
        show_table(dfs.get("sur_http"), "Suricata - http (eve.json)")
        show_table(dfs.get("sur_tls"), "Suricata - tls (eve.json)")
        show_table(dfs.get("sur_files"), "Suricata - files (eve.json)")
        st.markdown("---")
        if st.checkbox("🗑️ Remove temporary files after analysis", value=False):
            wd = dfs.get("workdir") if dfs else None
            if wd and os.path.exists(wd):
                try:
                    shutil.rmtree(wd)
                    st.success("Temporary files removed.")
                except Exception as e:
                    st.error(f"Failed to remove: {e}")

# ---------------------------
# PAGE: Graphs & Analytics
# ---------------------------
elif page == "Graphs & Analytics":
    st.markdown("## Graphs & Analytics")
    if dfs is None:
        st.info("No results — run analysis first.")
    else:
        # ----- Top source IPs -----
        st.markdown("### Top Source IPs")
        top_srcs = pd.Series(dtype=int)
        for key in ["zeek_conn","zeek_http","zeek_dns","zeek_ssl"]:
            df = dfs.get(key)
            if isinstance(df, pd.DataFrame) and not df.empty:
                if "id.orig_h" in df.columns:
                    s = df["id.orig_h"].replace("", pd.NA).dropna().value_counts()
                elif "src_ip" in df.columns:
                    s = df["src_ip"].replace("", pd.NA).dropna().value_counts()
                else:
                    s = pd.Series(dtype=int)
                top_srcs = top_srcs.add(s, fill_value=0)
        top_srcs = top_srcs.sort_values(ascending=False).head(20)
        if not top_srcs.empty:
            fig = px.bar(x=top_srcs.values, y=top_srcs.index, orientation='h', title="Top Source IPs (combined)")
            st.plotly_chart(fig, use_container_width=True, key="top_srcs_chart")
        else:
            st.info("No source IPs available.")

        # ----- DNS frequency -----
        st.markdown("---")
        st.markdown("### DNS Query Frequency")
        zdns = dfs.get("zeek_dns")
        if isinstance(zdns, pd.DataFrame) and "query" in zdns.columns:
            try:
                q = zdns["query"].astype(str).value_counts().head(20)
                if not q.empty:
                    fig2 = px.bar(x=q.values, y=q.index, orientation='h', title="Top DNS Queries (Zeek)")
                    st.plotly_chart(fig2, use_container_width=True, key="zeek_dns_chart")
            except Exception as e:
                st.warning(f"Zeek DNS chart failed: {e}")
        s_dns = dfs.get("sur_dns")
        if isinstance(s_dns, pd.DataFrame) and "queries" in s_dns.columns:
            try:
                q2 = s_dns["queries"].astype(str).value_counts().head(20)
                if not q2.empty:
                    fig3 = px.bar(x=q2.values, y=q2.index, orientation='h', title="Top DNS Queries (Suricata)")
                    st.plotly_chart(fig3, use_container_width=True, key="sur_dns_chart")
            except Exception as e:
                st.warning(f"Suricata DNS chart failed: {e}")

        # ----- HTTP hosts -----
        st.markdown("---")
        st.markdown("### HTTP Hosts")
        zhttp = dfs.get("zeek_http")
        if isinstance(zhttp, pd.DataFrame) and "host" in zhttp.columns:
            hosts = zhttp["host"].astype(str).value_counts().head(20)
            if not hosts.empty:
                fig4 = px.bar(x=hosts.values, y=hosts.index, orientation='h', title="Zeek HTTP Hosts")
                st.plotly_chart(fig4, use_container_width=True, key="zeek_http_chart")
        shttp = dfs.get("sur_http")
        if isinstance(shttp, pd.DataFrame) and "hostname" in shttp.columns:
            hosts2 = shttp["hostname"].astype(str).value_counts().head(20)
            if not hosts2.empty:
                fig5 = px.bar(x=hosts2.values, y=hosts2.index, orientation='h', title="Suricata HTTP Hosts")
                st.plotly_chart(fig5, use_container_width=True, key="sur_http_chart")

        # ----- SSL/TLS SNI -----
        st.markdown("---")
        st.markdown("### SSL / TLS SNI")
        sssl = dfs.get("zeek_ssl")
        if isinstance(sssl, pd.DataFrame) and "server_name" in sssl.columns:
            sni_counts = sssl["server_name"].replace("", pd.NA).dropna().astype(str).value_counts().head(20)
            if not sni_counts.empty:
                fig6 = px.bar(x=sni_counts.values, y=sni_counts.index, orientation='h', title="Zeek SSL server_name (SNI)")
                st.plotly_chart(fig6, use_container_width=True, key="zeek_ssl_chart")
        stls = dfs.get("sur_tls")
        if isinstance(stls, pd.DataFrame) and "sni" in stls.columns:
            sni2 = stls["sni"].replace("", pd.NA).dropna().astype(str).value_counts().head(20)
            if not sni2.empty:
                fig7 = px.bar(x=sni2.values, y=sni2.index, orientation='h', title="Suricata TLS SNI")
                st.plotly_chart(fig7, use_container_width=True, key="sur_tls_chart")

        # ----- Suspicious file graph (clean) -----
        st.markdown("---")
        st.markdown("### 🔗 Suspicious File Flow (Source → File → Destination)")

        sur_files_df = dfs.get("sur_files")
        if isinstance(sur_files_df, pd.DataFrame) and not sur_files_df.empty:
            filtered_rows = []
            for _, r in sur_files_df.iterrows():
                fname = str(r.get("filename","") or "")
                ext = Path(fname).suffix.lower()
                if ext in SUSPICIOUS_EXTS and fname:
                    filtered_rows.append(r)
            if not filtered_rows:
                st.success("✔ No suspicious file extensions found.")
            else:
                fdf = pd.DataFrame(filtered_rows)
                nodes = []
                edges = []
                # create node list and edges
                for _, r in fdf.iterrows():
                    s = str(r.get("src_ip","") or "")
                    f = str(r.get("filename","") or "")
                    d = str(r.get("dest_ip","") or "")
                    if not f:
                        continue
                    if s and s not in nodes: nodes.append(s)
                    if f not in nodes: nodes.append(f)
                    if d and d not in nodes: nodes.append(d)
                    if s: edges.append((s, f))
                    if d: edges.append((f, d))
                node_index = {n:i for i,n in enumerate(nodes)}
                # positions: IPs left(0)/right(2) files center(1)
                x = []
                y = []
                for i,n in enumerate(nodes):
                    if "." in n:
                        is_dst = any(n == r.get("dest_ip") for _, r in fdf.iterrows())
                        x.append(2 if is_dst else 0)
                    else:
                        x.append(1)
                    y.append(i * 0.3)
                # build edge coords
                edge_x = []
                edge_y = []
                for a,b in edges:
                    i1 = node_index[a]; i2 = node_index[b]
                    edge_x += [x[i1], x[i2], None]
                    edge_y += [y[i1], y[i2], None]
                fig_net = go.Figure()
                fig_net.add_trace(go.Scatter(x=edge_x, y=edge_y, mode="lines", line=dict(width=1.8,color="gray"), hoverinfo="none"))
                fig_net.add_trace(go.Scatter(x=x, y=y, mode="markers+text", text=nodes, textposition="bottom center",
                                             marker=dict(size=14, color=["lightblue" if "." in n else "orange" for n in nodes])))
                fig_net.update_layout(title="Suspicious File Flow (dangerous extensions only)", height=650,
                                      xaxis=dict(visible=False), yaxis=dict(visible=False), showlegend=False)
                st.plotly_chart(fig_net, use_container_width=True, key="suspicious_file_flow")
        else:
            st.info("No Suricata fileinfo events found.")

# ---------------------------
# PAGE: Advanced Threat Analysis
# ---------------------------
elif page == "Advanced Threat Analysis":
    st.markdown("## ⚡ Advanced Threat Analysis")
    if dfs is None:
        st.info("Run analysis first.")
    else:
        # VT key: prefer hardcoded
        if VT_API_KEY and VT_API_KEY != "YOUR_VT_API_KEY_HERE":
            vt_api_key = VT_API_KEY
        else:
            vt_api_key = st.text_input("VirusTotal API Key (optional)", value="", type="password")
        st.markdown("---")

        cols = st.columns(3)
        with cols[0]:
            st.metric("Zeek records", 0 if dfs.get("zeek_conn") is None else len(dfs.get("zeek_conn")))
        with cols[1]:
            st.metric("Suricata file events", 0 if dfs.get("sur_files") is None else len(dfs.get("sur_files")))
        with cols[2]:
            st.metric("Suricata alerts", 0 if dfs.get("sur_alerts") is None else len(dfs.get("sur_alerts")))

        st.markdown("---")
        # 1) VirusTotal
        st.markdown("### 1) VirusTotal Lookup")
        vt_target = st.text_input("Lookup (hash / domain / ip / url)")
        if st.button("Lookup on VirusTotal"):
            if not vt_api_key:
                st.warning("No VT API key provided")
            else:
                with st.spinner("Querying VirusTotal..."):
                    res = vt_lookup(vt_target.strip(), api_key=vt_api_key.strip())
                    st.json(res)

        # top file hashes
        sur_files_df = dfs.get("sur_files", pd.DataFrame())
        if isinstance(sur_files_df, pd.DataFrame) and not sur_files_df.empty:
            hashes = []
            for coln in ["sha256","sha1","md5"]:
                if coln in sur_files_df.columns:
                    hashes += [h for h in sur_files_df[coln].fillna("").tolist() if h]
            if hashes:
                hash_counts = pd.Series(hashes).value_counts().head(20)
                fig = px.bar(x=hash_counts.values, y=hash_counts.index, orientation='h', title="Top file hashes")
                st.plotly_chart(fig, use_container_width=True, key="vt_hashes")

        st.markdown("---")
        # 2) MITRE mapping (simple)
        st.markdown("### 2) MITRE ATT&CK (simple rule mapping)")
        mitre_map = {
            "exe_download": ("T1105","External file download executable"),
            "dns_tunneling": ("T1071.004","Possible DNS tunneling"),
            "suspicious_user_agent": ("T1056","Suspicious user-agent"),
            "beaconing": ("T1095","Beaconing")
        }
        findings = []
        # file rule
        if isinstance(sur_files_df, pd.DataFrame) and not sur_files_df.empty:
            for _,r in sur_files_df.iterrows():
                fn = str(r.get("filename","") or "")
                if Path(fn).suffix.lower() in SUSPICIOUS_EXTS:
                    findings.append({"rule":"exe_download","evidence":fn,"src":r.get("src_ip",""),"dst":r.get("dest_ip","")})
        # user-agent rule from zeek_http
        zhttp = dfs.get("zeek_http", pd.DataFrame())
        if isinstance(zhttp, pd.DataFrame) and "user_agent" in zhttp.columns:
            uas = zhttp["user_agent"].fillna("").astype(str)
            sus = uas[uas.str.contains("curl|wget|python|sliver|charon|powershell", case=False, na=False)]
            for ua in sus.head(10):
                findings.append({"rule":"suspicious_user_agent","evidence":ua})
        # dns tunneling: long answers in zeek dns
        zdns = dfs.get("zeek_dns", pd.DataFrame())
        if isinstance(zdns, pd.DataFrame) and "answers" in zdns.columns:
            long_ans = zdns[zdns["answers"].astype(str).str.len() > 200]
            for _, r in long_ans.iterrows():
                findings.append({"rule":"dns_tunneling","evidence": r.get("answers",""), "src": r.get("id.orig_h", r.get("src_ip",""))})
        # beaconing detection
        zconn = dfs.get("zeek_conn", pd.DataFrame())
        beacons = detect_beaconing(zconn)
        for b in beacons:
            findings.append({"rule":"beaconing","evidence": f"{b['src']}->{b['dst']}"})
        if findings:
            st.table(pd.DataFrame(findings))
            mitre_rows = []
            for f in findings:
                tech, desc = mitre_map.get(f["rule"], ("",""))
                mitre_rows.append({"rule": f["rule"], "technique": tech, "desc": desc, "evidence": f.get("evidence","")})
            st.table(pd.DataFrame(mitre_rows))
        else:
            st.info("No simple MITRE detections found.")

        st.markdown("---")
        # 3) Beaconing table
        st.markdown("### 3) Beaconing / C2 detection")
        if not beacons:
            st.info("No beaconing-like flows detected")
        else:
            st.table(pd.DataFrame(beacons))

        st.markdown("---")
        # 4) GeoIP
        st.markdown("### 4) GeoIP for external IPs")
        ips = set()
        for k in ["zeek_conn","zeek_http","zeek_dns","sur_alerts"]:
            df = dfs.get(k)
            if isinstance(df, pd.DataFrame) and not df.empty:
                for c in ["id.resp_h","id.orig_h","dest_ip","src_ip"]:
                    if c in df.columns:
                        vals = df[c].dropna().unique()
                        for ip in vals:
                            if isinstance(ip, str) and ip and not ip.startswith(("10.","192.","172.")):
                                ips.add(ip)
        ip_list = list(ips)[:200]
        if not ip_list:
            st.info("No external IPs found.")
        else:
            if st.button("Run GeoIP lookup"):
                with st.spinner("Querying ip-api.com ..."):
                    geo = geoip_batch(ip_list)
                    rows = []
                    for ip, info in geo.items():
                        if info:
                            rows.append({"ip": ip, "country": info.get("country"), "region": info.get("regionName"), "city": info.get("city"), "lat": info.get("lat"), "lon": info.get("lon")})
                    gdf = pd.DataFrame(rows)
                    if not gdf.empty:
                        st.map(gdf.rename(columns={"lat":"lat","lon":"lon"}).dropna(subset=["lat","lon"]))
                        st.dataframe(gdf)
                    else:
                        st.info("GeoIP results empty or failed.")

        st.markdown("---")
        # 5) Timeline (UTC-normalized)
        st.markdown("### 5) Event Timeline (UTC-normalized)")
        timeline_parts = []
        def norm_ts(v):
            try:
                return pd.to_datetime(v, utc=True)
            except Exception:
                try:
                    return pd.to_datetime(float(v), unit="s", utc=True)
                except Exception:
                    return pd.NaT
        for key in ["zeek_dns","zeek_http","zeek_ssl","zeek_conn","sur_alerts"]:
            df = dfs.get(key)
            if isinstance(df, pd.DataFrame) and not df.empty:
                tmp = df.copy()
                if "ts" in tmp.columns:
                    tmp["_ts"] = tmp["ts"].apply(norm_ts)
                elif "timestamp" in tmp.columns:
                    tmp["_ts"] = tmp["timestamp"].apply(norm_ts)
                elif "start" in tmp.columns:
                    tmp["_ts"] = tmp["start"].apply(norm_ts)
                else:
                    tmp["_ts"] = pd.NaT
                if "query" in tmp.columns:
                    tmp["event"] = "DNS: " + tmp["query"].astype(str)
                elif "host" in tmp.columns or "hostname" in tmp.columns:
                    hostcol = "host" if "host" in tmp.columns else "hostname"
                    tmp["event"] = "HTTP: " + tmp[hostcol].astype(str)
                elif "signature" in tmp.columns:
                    tmp["event"] = "ALERT: " + tmp["signature"].astype(str)
                else:
                    tmp["event"] = key
                tmp = tmp[["_ts","event"]].dropna(subset=["_ts"])
                if not tmp.empty:
                    timeline_parts.append(tmp)
        if timeline_parts:
            tl = pd.concat(timeline_parts, ignore_index=True)
            tl = tl.sort_values("_ts").head(500)
            tl["_ts"] = pd.to_datetime(tl["_ts"], utc=True)
            if not tl.empty:
                fig_tl = px.scatter(tl, x="_ts", y="event", title="Event timeline (sample)", height=600)
                st.plotly_chart(fig_tl, use_container_width=True, key="timeline_chart")
            else:
                st.info("No timeline events found.")
        else:
            st.info("No events to build timeline.")

        st.markdown("---")
        # 6) File analysis toolbox (zeek extracted)
        st.markdown("### 6) File Analysis Toolbox (Zeek extracted files)")
        zex = dfs.get("zeek_files", [])
        if not zex:
            st.info("No extracted files from Zeek.")
        else:
            names = [f.get("name") for f in zex]
            sel = st.selectbox("Choose a file to analyze", options=names, key="zeek_file_select")
            fo = next((x for x in zex if x.get("name")==sel), None)
            if fo:
                st.write("File:", fo.get("name"), "size:", fo.get("size"))
                if st.button("Analyze extracted file"):
                    with st.spinner("Analyzing..."):
                        res = analyze_file_path(fo.get("path"))
                        st.json(res)

        st.success("Advanced analysis ready.")
