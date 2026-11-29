# Static site served by nginx (zcd recipe "static"). zcd wrote this file once, because the
# repository had no Dockerfile; it never overwrites it, so edit freely.
FROM nginx:1.29-alpine

COPY {{site_dir}}/ /usr/share/nginx/html/
COPY {{nginx_conf}} /etc/nginx/conf.d/default.conf
# The nginx config sits in the build context; never serve it (matters when the site is the
# build context root).
RUN rm -f /usr/share/nginx/html/{{nginx_conf}}

# zcd deploy passes the build time on every build (scheduled rebuilds included).
ARG ZCD_BUILD_DATE=unknown
LABEL org.opencontainers.image.created="${ZCD_BUILD_DATE}"

EXPOSE 80
