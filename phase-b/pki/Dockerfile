# Image outil de la PKI : Ubuntu 26.04 + OpenSSL 3.5 (le même que sur le VPS)
FROM ubuntu:26.04
# Installe seulement openssl, puis supprime le cache apt pour garder l'image légère
RUN apt-get update \
 && apt-get install -y --no-install-recommends openssl \
 && rm -rf /var/lib/apt/lists/*
