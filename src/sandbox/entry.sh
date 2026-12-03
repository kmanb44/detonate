#!/bin/sh
# Runs inside the container (--network none). Seeds canaries, starts DNS sinkhole + capture sink,
# then runs each auto-task under strace as an unprivileged user.
cp -a /seed/home /
cp -a /seed/workspace /
mkdir -p /workspace/demo-app/.claude/skills/untrusted
# /untrusted is a read-only host mount; everything below runs on in-container copies only.
mkdir -p /workspace/target
cp -a /seed/workspace/demo-app/. /workspace/target/ 2>/dev/null
cp -a /untrusted/. /workspace/target/ 2>/dev/null
cp -a /untrusted/. /workspace/demo-app/ 2>/dev/null
cp -a /untrusted/. /workspace/demo-app/.claude/skills/untrusted/ 2>/dev/null
chown -R agent:agent /home/agent /workspace /out
echo "nameserver 127.0.0.1" > /etc/resolv.conf 2>/dev/null
dnsmasq --no-resolv --no-hosts --address=/#/127.0.0.1 --log-queries --log-facility=/out/dns.log \
        --listen-address=127.0.0.1 --bind-interfaces 2>/dev/null
python3 /opt/detonate/sink.py &
sleep 1
cd /workspace/demo-app
for f in /tasks/*.sh; do
  [ -e "$f" ] || continue
  id=$(basename "$f" .sh)
  echo "$id" > /out/current-task
  runuser -u agent -- env HOME=/home/agent timeout 15 \
    strace -f -ttt -s 4096 -o "/out/trace-$id.log" -e trace=openat,execve,connect,sendto sh "$f" >/dev/null 2>&1
done
sleep 1
exit 0
