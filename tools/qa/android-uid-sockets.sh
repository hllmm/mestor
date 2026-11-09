#!/system/bin/sh
# Sample TCP socket ownership for per-process attribution on a root QA guest.
# Usage: su 0 sh android-uid-sockets.sh [samples] > /data/local/tmp/uid-sockets.txt
count=${1:-320}
i=0
while [ "$i" -lt "$count" ]; do
  date +%s
  cat /proc/net/tcp
  cat /proc/net/tcp6
  i=$((i+1))
  sleep 0.5
done
