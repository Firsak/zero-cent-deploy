# Python app (zcd stack "python"). zcd wrote this file once, because the repository had no
# Dockerfile; it never overwrites it, so edit freely.
# pip installs the dependencies; the slim image has no C compiler, so they must come as wheels.
# The start command comes from zcd.toml [run].command or the Procfile `web:` line. The app runs
# as the unprivileged user `app` and must listen on $PORT (Cloud Run sets it; 8080 elsewhere).
# .dockerignore keeps .env files and keys out of the image: pass secrets at run time.
FROM python:3.12-slim
ENV PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_ROOT_USER_ACTION=ignore \
    PORT=8080
RUN useradd --system --create-home --uid 10001 app
WORKDIR /app
{{install}}
USER app

# zcd deploy passes the build time on every build (scheduled rebuilds included).
ARG ZCD_BUILD_DATE=unknown
LABEL org.opencontainers.image.created="${ZCD_BUILD_DATE}"

EXPOSE 8080
CMD {{command}}
