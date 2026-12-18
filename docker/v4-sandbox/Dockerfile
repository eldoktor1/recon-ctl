# recon-v4 sandbox: where engine workers run tools (docs/design_v4_engine.md, item 6).
# Started with --network none. The ONLY way out is /run/v4/proxy.sock, bridged by the entrypoint
# to 127.0.0.1:8898 inside the container and, on the host, to the v4 strict recording proxy:
# in-scope hosts only, each program's tag and pace, every exchange recorded under the task id.
# Built by docker/v4-sandbox/build.sh (copies the host's Go tools and the proxy CA in).
FROM node:22-bookworm-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl wget python3 python3-requests jq socat \
      dnsutils git xxd less procps \
 && rm -rf /var/lib/apt/lists/*
COPY bin/ /usr/local/bin/
COPY recon-mitm-ca.crt /usr/local/share/ca-certificates/recon-mitm-ca.crt
RUN update-ca-certificates
COPY entrypoint.sh /entrypoint.sh
RUN chmod 755 /entrypoint.sh /usr/local/bin/* && useradd -m -u 1500 -s /bin/bash hunter && mkdir -p /work /run/v4 \
 && chown hunter /work
ENV SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt REQUESTS_CA_BUNDLE=/etc/ssl/certs/ca-certificates.crt \
    CURL_CA_BUNDLE=/etc/ssl/certs/ca-certificates.crt NODE_EXTRA_CA_CERTS=/etc/ssl/certs/ca-certificates.crt
USER hunter
WORKDIR /work
ENTRYPOINT ["/entrypoint.sh"]
CMD ["sleep", "infinity"]
