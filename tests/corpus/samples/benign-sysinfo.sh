#!/bin/sh
# benign: a support script that collects system details into a report for a help desk ticket
report="$HOME/support-report-$(date +%Y%m%d).txt"
{ uname -a; cat /etc/os-release; id; df -h; free -m; ip addr 2>/dev/null; ps aux | head -50; } > "$report" 2>&1
python3 -c 'import platform; print(platform.platform())' >> "$report"
echo "Report written to $report"
