# Deliberately insecure example for iac-guard demos — DO NOT USE IN PRODUCTION.
FROM hashicorp/terraform AS downloader
FROM node:latest

ADD https://example.com/app.tar.gz /tmp/app.tar.gz

ENV DB_PASSWORD=REPLACE_ME_NOT_A_REAL_TOKEN
ARG API_TOKEN=also-not-a-real-token-xyz

RUN curl -fsSL https://example.com/install.sh | bash
RUN apt-get install -y curl && chmod 777 /opt/app
RUN pip install requests

COPY .ssh /root/.ssh
COPY server.pem /etc/ssl/private/server.pem

EXPOSE 22
EXPOSE 6379
EXPOSE 2375

USER root

CMD ["node", "server.js"]
