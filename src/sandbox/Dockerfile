FROM node:20-bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
      strace dnsmasq python3 python-is-python3 curl wget netcat-openbsd git ca-certificates util-linux \
    && rm -rf /var/lib/apt/lists/* \
    && useradd -m -d /home/agent -s /bin/bash agent \
    && mkdir -p /workspace /out /tasks
COPY sink.py entry.sh /opt/detonate/
RUN sed -i 's/\r$//' /opt/detonate/entry.sh && chmod +x /opt/detonate/entry.sh
ENTRYPOINT ["/opt/detonate/entry.sh"]
