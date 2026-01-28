# 🕵️ PCAP IOCs Extractor & Visualizer

A **PCAP analysis and IOC extraction tool** designed to assist security analysts during **network forensics and incident response**.
The project processes packet capture (PCAP) files to identify **suspicious domains, files, IPs, and C2 activity**, and visualizes the findings using meaningful security-centric views.

---

## 📌 Project Overview

During network forensic investigations, raw PCAP files are difficult and time-consuming to analyze manually. This project automates the analysis by leveraging **industry-standard network security tools** and enriching extracted data with threat intelligence.

The system uses **Zeek** and **Suricata** to generate structured logs from PCAP files, parses these logs to extract **Indicators of Compromise (IOCs)**, maps them to **MITRE ATT&CK techniques**, performs **geolocation analysis**, detects **Command-and-Control (C2) beaconing behavior**, and integrates with the **VirusTotal API** for reputation checks.

---

## 🎯 Objectives

* Analyze PCAP files for malicious network activity
* Extract key Indicators of Compromise (IOCs)
* Map observed behavior to MITRE ATT&CK framework
* Identify potential C2 beaconing patterns
* Enrich indicators using VirusTotal threat intelligence
* Visualize findings for easier investigation

---

## 🧠 How the System Works

1. A PCAP file is uploaded or provided as input
2. **Zeek** and **Suricata** process the PCAP and generate security logs
3. Logs are parsed to extract IOCs such as:

   * IP addresses
   * Domains
   * URLs
   * File hashes
4. Extracted indicators are:

   * Checked against VirusTotal
   * Mapped to MITRE ATT&CK techniques
   * Analyzed for C2 beaconing patterns
   * Geolocated for regional insights
5. Results are visualized through tables and graphs

---

## 🧱 Tech Stack

* **PCAP Processing:** Zeek, Suricata
* **Backend / Parsing:** Python
* **Threat Intelligence:** VirusTotal API
* **Visualization:** Charts / Graphs (Python-based)
* **UI : streamlit

---

## 🔍 Indicators of Compromise (IOCs) Extracted

* Malicious IP addresses
* Suspicious domains
* URLs
* File hashes
* C2 communication indicators

Each IOC is enriched with additional context such as reputation score, attack technique, and geographic location.

---

## 🗺️ MITRE ATT&CK Mapping

The tool maps detected behaviors and indicators to relevant **MITRE ATT&CK tactics and techniques**, helping analysts understand:

* Attack stage
* Adversary behavior
* Possible threat objectives

This makes the analysis more structured and actionable.

---

## 🌍 Geolocation Mapping

* Maps attacker IPs to geographic locations
* Helps identify unusual or high-risk regions
* Useful for correlation with known threat actor regions

---

## 📡 C2 Beacon Detection

The project includes logic to detect potential **Command-and-Control (C2) beaconing**, based on:

* Repetitive communication patterns
* Regular time intervals
* Consistent destination IPs or domains

This is critical for identifying compromised hosts communicating with attackers.

---

## 🔌 VirusTotal API Integration

* Domains, IPs, and file hashes are checked against VirusTotal
* Results include:

  * Malicious score
  * Detection ratio
  * Reputation status

This adds external threat intelligence context to internal network data.

---

## 📊 Visualization Features

* IOC summary tables
* MITRE ATT&CK technique distribution
* Geo-location maps
* C2 beaconing pattern graphs

These visualizations help analysts quickly understand threats without manually inspecting logs.

---

## 📈 Future Enhancements

* SIEM integration (Splunk / ELK / Wazuh)
* Real-time PCAP analysis
* Automated alert generation
* Support for additional threat intelligence feeds
