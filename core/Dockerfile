# syntax=docker/dockerfile:1
FROM ubuntu:24.04 AS tools

RUN apt-get update && apt-get install -y --no-install-recommends \
      build-essential cmake libsqlite3-dev libssl-dev zlib1g-dev curl ca-certificates xz-utils \
      mingw-w64 \
    && rm -rf /var/lib/apt/lists/*

# Headers are vendored under core/third_party (cpp-httplib v0.70.0, nlohmann/json v3.12.0)
# so the image build does not depend on raw.githubusercontent.com reachability.
COPY core/third_party/httplib.h /usr/local/include/httplib.h
COPY core/third_party/json.hpp /usr/local/include/nlohmann/json.hpp

FROM tools AS agentbuild
WORKDIR /src
COPY agent ./agent
RUN cmake -S agent -B /abuild \
      -DCMAKE_TOOLCHAIN_FILE=/src/agent/cmake/mingw-toolchain.cmake \
      -DCMAKE_BUILD_TYPE=Release \
    && cmake --build /abuild -j"$(nproc)"

FROM tools AS corebuild
WORKDIR /src
COPY core ./core
RUN cmake -S core -B /build -DCMAKE_BUILD_TYPE=Release \
    && cmake --build /build -j"$(nproc)"

FROM ubuntu:24.04

RUN apt-get update && apt-get install -y --no-install-recommends \
      libsqlite3-0 libssl3t64 zlib1g ca-certificates curl \
    && rm -rf /var/lib/apt/lists/*

COPY --from=corebuild /build/c2core /usr/local/bin/c2core
COPY --from=agentbuild /abuild/strikehound-agent.exe /opt/templates/strikehound-agent.exe
COPY core/docker-entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod +x /usr/local/bin/entrypoint.sh \
    && useradd -r -u 10001 -m c2 && mkdir -p /data && chown c2:c2 /data

USER c2
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
