# zcd maintenance filter: nginx in front of the app while zcd moves its data. zcd builds this image
# itself, on a base pinned by digest; the tag is derived from these files.
FROM docker.io/library/nginx:1.29-alpine@sha256:5616878291a2eed594aee8db4dade5878cf7edcb475e59193904b198d9b830de
RUN rm -f /etc/nginx/conf.d/default.conf && install -d -m 0755 /zcd/page
COPY zcd-maintenance.conf /etc/zcd/zcd-maintenance.conf
COPY --chmod=0755 41-zcd-maintenance.sh /docker-entrypoint.d/41-zcd-maintenance.sh
COPY --chmod=0644 zcd-maintenance.html /zcd/page/page.html
CMD ["nginx", "-c", "/tmp/zcd/nginx.conf", "-g", "daemon off;"]
