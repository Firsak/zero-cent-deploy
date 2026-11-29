# Node.js app (zcd stack "node"). zcd wrote this file once, because the repository had no
# Dockerfile; it never overwrites it, so edit freely.
# The build stage installs the dependencies, runs the `build` script if package.json has one and
# then drops the devDependencies, so the start command must not need them. The app runs as the
# unprivileged user `node` and must listen on $PORT (Cloud Run sets it; 8080 elsewhere).
# .dockerignore keeps .env files and keys out of the image: pass secrets at run time.
FROM node:24-alpine AS build
WORKDIR /app
{{setup}}
COPY {{manifests}} ./
RUN {{install}}
COPY . .
RUN {{build}}
RUN {{prune}}

FROM node:24-alpine
ENV NODE_ENV=production \
    NPM_CONFIG_UPDATE_NOTIFIER=false \
    PORT=8080
WORKDIR /app
COPY --from=build --chown=node:node /app ./
USER node

# zcd deploy passes the build time on every build (scheduled rebuilds included).
ARG ZCD_BUILD_DATE=unknown
LABEL org.opencontainers.image.created="${ZCD_BUILD_DATE}"

EXPOSE 8080
CMD {{command}}
