# Static file server for the Fulcrum Assurance site.
# Runs as the unprivileged nginx user (uid 101) on an internal-only network.
ARG NGINX_VERSION=1.28.0
FROM nginxinc/nginx-unprivileged:${NGINX_VERSION}-alpine

# Remove the stock welcome pages. Files below are root-owned and read-only to uid 101.
USER root
RUN rm -rf /usr/share/nginx/html/* /etc/nginx/conf.d/*
COPY web/nginx.conf /etc/nginx/nginx.conf
COPY web/default.conf /etc/nginx/conf.d/default.conf
COPY site/ /usr/share/nginx/html/
USER 101

EXPOSE 8080
