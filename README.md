<p align="center">
  <img src="panel/public/icon.png" width="160" alt="STRIKE HOUND">
</p>

STRIKE HOUND is a self-hosted command-and-control framework: a Windows beacon, a C++20 core with a REST API and SQLite store, a React operator panel with a local BloodHound-style AD graph (Hound Graph), and an MCP server for AI operators.

## Quick start

```powershell
pwsh scripts/bootstrap.ps1        # creates .env and prints ADMIN_USER / ADMIN_PASS
python tools/fetch.py             # optional: fetch pinned external toolbox artifacts (~104 MB)
docker compose up --build -d      # builds and starts core, panel and MCP
curl.exe http://127.0.0.1:8080/api/health
```

Open `http://127.0.0.1:8082` and log in with the credentials from `.env`. The first build compiles the agent with mingw-w64 and the core with CMake inside Docker, so it takes a few minutes.

## Components

| Path | Component |
|---|---|
| `agent/` | Windows beacon (C++20, Win32) |
| `core/` | API, listeners, payload builder, Hound Graph (C++20, SQLite, OpenSSL) |
| `panel/` | Operator panel (React, TypeScript, Vite) |
| `mcp/` | MCP server, 41 tools (Node, TypeScript) |
| `tools/` | Built-in AD helpers and toolbox fetch script |
| `docs/` | API, MCP, protocol and AI operator reference |

## Services

| Service | Address |
|---|---|
| Panel | `http://127.0.0.1:8082` |
| Core API | `http://127.0.0.1:8080` |
| MCP | `http://127.0.0.1:8081/mcp` |
| HTTPS / WSS listeners | `0.0.0.0:8443-8452` |
| Raw TCP listeners | `0.0.0.0:4445-4454` |

Operator API, SPA and MCP bind to `BIND_ADDR` (default `127.0.0.1`); listener ports use `LISTENER_BIND` (default `0.0.0.0`).

## Hound Graph

Open the `graph` tab, switch to **Hound Graph** and import a SharpHound `.zip` (v3/v4). Parsing and storage run in the core: objects, edges, findings and import history live in `c2.db`, with no Neo4j, Postgres or BloodHound service. Pick a `FROM` and `TO` node to search paths; selecting a path draws it in the graph with abuse/OPSEC notes on its edges. Viewport, selections, path state and node positions persist per operator in `localStorage`.

## Toolbox

Three helpers ship in `tools/` (`getuserspns`, `adinfo`, `adcs`). The 40 external tools are not committed; `python tools/fetch.py` downloads them with pinned URLs and SHA-256 checks into `tools/`, and the core mounts `tools/` read-only at `/opt/tools`. See `tools/README.md` for the catalog and provenance.

## Development

```powershell
pwsh scripts/build-agent.ps1                 # rebuild the agent via Docker + mingw-w64
cd panel; npm install; npm run build         # panel production build
cd ..\mcp; npm install; npm run build        # MCP build
pwsh scripts/e2e-test.ps1                    # smoke test: listener -> payload -> session
```

The MCP server exposes the REST API to MCP clients at `/mcp` (streamable HTTP) or over `--stdio` using `X-API-Key: $MCP_API_KEY`.

## Documentation

[API](docs/API.md) · [MCP](docs/MCP.md) · [Protocol](docs/PROTOCOL.md) · [AI operator](docs/AI-OPERATOR.md) · [Agent](agent/README.md) · [Toolbox](tools/README.md)
