# proxy-emu

Two nginx front proxies for local tests of path-prefix handling:

| Template | Emulates | The app sees |
|---|---|---|
| `strip.conf.template` | Coolify/Traefik `PathPrefix` + `StripPrefix` | `/01-post/` |
| `full.conf.template` | Firebase Hosting rewrite → Cloud Run | `/my-blog/01-post/` |

Run with the stock `nginx` image, which renders `/etc/nginx/templates/*.template` with `envsubst`:

```sh
docker run -d --network <net> -e UPSTREAM=<app-container>:80 -e PREFIX=/my-blog \
  -v "$PWD/strip.conf.template:/etc/nginx/templates/default.conf.template:ro" nginx:1.29-alpine
```

Compare the sites with `e2e/compare_sites.py`.
