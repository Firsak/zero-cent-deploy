# Go app (zcd stack "go"). zcd wrote this file once, because the repository had no Dockerfile;
# it never overwrites it, so edit freely.
# The build stage compiles the main package into a static binary (CGO_ENABLED=0); the runtime
# image is plain Alpine with that binary as `app`, run as the unprivileged user `app`. The app
# must listen on $PORT (Cloud Run sets it; 8080 elsewhere). If it loads time zones, add
# `RUN apk add --no-cache tzdata` to the runtime stage.
# .dockerignore keeps .env files and keys out of the image: pass secrets at run time.
FROM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod go.sum* ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/app {{package}}

FROM alpine:3.24
RUN adduser -D -H -u 10001 app
COPY --from=build /out/app /usr/local/bin/app
USER app
ENV PORT=8080

# zcd deploy passes the build time on every build (scheduled rebuilds included).
ARG ZCD_BUILD_DATE=unknown
LABEL org.opencontainers.image.created="${ZCD_BUILD_DATE}"

EXPOSE 8080
CMD {{command}}
