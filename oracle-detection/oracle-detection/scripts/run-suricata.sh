#!/usr/bin/env bash
set -e
RULES=suricata/oracle-cve-2025.rules
SUDO=""; [ "$(id -u)" -ne 0 ] && SUDO="sudo"

# Replay each PCAP through Suricata and print the alerts
for f in attack benign; do
  rm -rf "out/$f"; mkdir -p "out/$f"
  $SUDO suricata -c /etc/suricata/suricata.yaml -S "$RULES" -r "testdata/$f.pcap" \
       -l "out/$f" -k none --set "vars.address-groups.HOME_NET=[10.0.0.0/8]" \
       --set "vars.address-groups.EBS_SERVERS=[10.0.0.10]" \
       --set "vars.address-groups.EGRESS_ALLOW=[10.0.0.0/8,93.184.216.34]" >/dev/null 2>&1
  echo "== $f.pcap"
  if [ -s "out/$f/fast.log" ]; then grep -o '\[1:[0-9]*:[0-9]*\] [^[]*' "out/$f/fast.log" | sort | uniq -c; else echo "   (no alerts)"; fi
done
