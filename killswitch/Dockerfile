# Kill switch image. `zcd init` builds it from the
# sources embedded in the zcd binary (crates/zcd-core/build.rs: this file, requirements.txt and
# zcd_killswitch/*.py), so nothing else may be COPY'd. Tests, fixtures and schema stay out.
FROM python:3.12-slim@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b

# PYTHONTZPATH empty: time zones come from the pinned `tzdata` wheel only, never from whatever
# the base image ships (the billing month is computed in America/Los_Angeles).
# XDG_RUNTIME_DIR: gunicorn (under functions-framework) puts its 0600 control socket there; the
# user has no home directory, and functions-framework offers no switch to disable the socket.
# FUNCTION_TARGET / FUNCTION_SOURCE: functions-framework reads them when no flag is given, so
# the dispatch service of scheduled rebuilds runs this image with FUNCTION_TARGET=dispatch.
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    FUNCTION_TARGET=handle \
    FUNCTION_SOURCE=zcd_killswitch/main.py \
    PYTHONPATH=/app \
    PYTHONTZPATH= \
    XDG_RUNTIME_DIR=/tmp \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_ROOT_USER_ACTION=ignore

WORKDIR /app

COPY requirements.txt ./
RUN pip install --no-cache-dir --require-hashes --only-binary=:all: -r requirements.txt

COPY zcd_killswitch/ ./zcd_killswitch/
RUN python -m compileall -q zcd_killswitch \
    && groupadd --gid 10001 zcd \
    && useradd --uid 10001 --gid 10001 --no-create-home --shell /usr/sbin/nologin zcd

USER 10001:10001

# functions-framework reads the port from $PORT (Cloud Run sets it; default 8080), the target and
# the source from the environment above (a command-line flag would override the environment).
CMD ["functions-framework"]
