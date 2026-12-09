# TLS-terminating reverse proxy. The only container with published ports.
# Runs as the unprivileged nginx user (uid 101) and listens on 8080/8443 inside the
# container; the host maps 80 -> 8080 and 443 -> 8443, so no capabilities are needed.
ARG NGINX_VERSION=1.28.0
FROM nginxinc/nginx-unprivileged:${NGINX_VERSION}-alpine

USER root
RUN rm -rf /usr/share/nginx/html/* /etc/nginx/conf.d/*
COPY proxy/nginx.conf /etc/nginx/nginx.conf
COPY proxy/snippets/ /etc/nginx/snippets/
# Rendered by the stock entrypoint (envsubst) into /etc/nginx/conf.d at start-up.
COPY proxy/templates/ /etc/nginx/templates/
COPY --chmod=0755 proxy/entrypoint.d/16-fulcrum-resolvers.envsh /docker-entrypoint.d/
COPY --chmod=0755 proxy/entrypoint.d/40-reload-on-cert-change.sh /docker-entrypoint.d/
USER 101

# Only these variables are substituted in the templates; nginx's own $variables are left alone.
ENV NGINX_ENVSUBST_FILTER="DOMAIN|NGINX_LOCAL_RESOLVERS"

EXPOSE 8080 8443
