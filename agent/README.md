# strikehound-agent

Windows beacon for STRIKE HOUND C2. The agent is a static x64 PE built with
mingw-w64. A payload artifact is a copy of this executable with a configuration
slot patched in by the core payload builder.

## Build

```powershell
pwsh scripts/build-agent.ps1
# -> agent\dist\strikehound-agent.exe
```

The script builds inside an Ubuntu + mingw-w64 container and copies the static
exe out. To build the image directly:

```powershell
docker build -f agent\Dockerfile.build -t strikehound-agent-build agent
```

## Payloads

Do not run the raw template as an operator. Create payloads from the panel or
`POST /api/payloads`; the core patches the tag, PSK, endpoints, cadence, kill
date and TLS verification flag into the `RCCFG2!` config slot.

The beacon reads its settings from the patched `RCCFG2!` slot and speaks the
framed protocol in `docs/PROTOCOL.md` over HTTPS (and WSS) or raw TCP. A fresh
run performs the HELLO handshake and registers a new session with the core.

`--resume <sid>` is an internal flag used by the `resume` task to spawn a
detached agent that keeps an existing session id. It is not needed for normal
payloads.
