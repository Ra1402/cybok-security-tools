# CyBOK Security Tools

Three small Python security tools, one for each of my priority CyBOK knowledge areas.
No extra packages are needed. Requires Python 3.8 or newer.

| Tool | CyBOK knowledge area | Folder |
|---|---|---|
| SSH log analyser | Security Operations & Incident Management | `log_analyser/` |
| TCP port scanner | Network Security | `port_scanner/` |
| Static file scanner | Malware & Attack Technologies | `file_scanner/` |

## 1. SSH log analyser
Parses an OpenSSH log, counts failed logins per IP address and flags brute force
(MITRE ATT&CK T1110) when an IP has 10+ failures within 60 seconds.

```
cd log_analyser
python analyser.py
python analyser.py --threshold 5 --window 30
```
Writes `reports/ssh_report.txt` and `reports/ssh_report.csv`.
Dataset: `data/OpenSSH_2k.log` from Loghub (Zhu et al., 2023).

## 2. TCP port scanner
Threaded TCP connect scanner with banner grabbing. **Only scan machines you own.**

```
cd port_scanner
python scanner.py 127.0.0.1 --ports 1-1024
python scanner.py <your VM IP> --ports 1-1024
```
Compare with: `nmap -sT -p 1-1024 <same IP>`

## 3. Static file scanner
Hashes files, checks them against `bad_hashes.txt`, extracts URLs and IPs, and
looks for suspicious commands mapped to MITRE ATT&CK techniques.

```
cd file_scanner
python scanner.py samples
python scanner.py --eicar-test
```
`samples/suspicious_sample.txt` is a harmless text file written to look like a dropper.
The EICAR test is done in memory so Windows Defender does not quarantine anything.

## Limitations
- The log analyser only understands OpenSSH log lines.
- The port scanner does full TCP connects, so it is slower and noisier than Nmap's SYN scan.
- The file scanner is signature and keyword based, so it is easy to evade with obfuscation.
