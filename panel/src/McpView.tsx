import { useCallback, useEffect, useMemo, useState } from "react";
import { api, type McpBundle, type McpHealth } from "./api";

function saveJson(name: string, data: unknown): void {
  const blob = new Blob([`${JSON.stringify(data, null, 2)}\n`], {
    type: "application/json",
  });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

async function copyText(text: string): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    /* clipboard API blocked; fall back to the selection path */
  }
  try {
    const area = document.createElement("textarea");
    area.value = text;
    area.style.position = "fixed";
    area.style.opacity = "0";
    document.body.appendChild(area);
    area.select();
    const ok = document.execCommand("copy");
    area.remove();
    return ok;
  } catch {
    return false;
  }
}

export default function McpView() {
  const [health, setHealth] = useState<McpHealth | null>(null);
  const [healthErr, setHealthErr] = useState("");
  const [bundle, setBundle] = useState<McpBundle | null>(null);
  const [bundleErr, setBundleErr] = useState("");
  const [notice, setNotice] = useState("");
  const [checking, setChecking] = useState(true);

  const pullHealth = useCallback(async () => {
    try {
      const h = await api.mcpHealth();
      setHealth(h);
      setHealthErr("");
    } catch (ex) {
      setHealth(null);
      setHealthErr(ex instanceof Error ? ex.message : "unreachable");
    } finally {
      setChecking(false);
    }
  }, []);

  const pullBundle = useCallback(async () => {
    try {
      const b = await api.mcpBundle();
      setBundle(b);
      setBundleErr("");
    } catch (ex) {
      setBundleErr(ex instanceof Error ? ex.message : "bundle unavailable");
    }
  }, []);

  useEffect(() => {
    void pullHealth();
    void pullBundle();
    const t = window.setInterval(() => void pullHealth(), 5000);
    return () => window.clearInterval(t);
  }, [pullHealth, pullBundle]);

  const active = Boolean(health && health.ok);
  const httpConfig = useMemo(
    () => (bundle ? JSON.stringify(bundle.configs.http, null, 2) : ""),
    [bundle],
  );

  const downloadHttp = () => {
    if (!bundle) return;
    saveJson("strikehound-mcp.json", bundle.configs.http);
    setNotice("saved strikehound-mcp.json — merge mcpServers.strikehound into your agent's MCP config");
  };

  const downloadOpencode = () => {
    if (!bundle) return;
    saveJson("strikehound-opencode.json", bundle.configs.opencode);
    setNotice("saved strikehound-opencode.json — merge mcp.strikehound into opencode.json");
  };

  const downloadStdio = () => {
    if (!bundle) return;
    saveJson("strikehound-mcp-stdio.json", bundle.configs.stdio_docker);
    setNotice("saved strikehound-mcp-stdio.json — launches the container's stdio server");
  };

  const copyHttp = async () => {
    if (!bundle) return;
    const ok = await copyText(httpConfig);
    setNotice(ok ? "copied the HTTP MCP config to the clipboard" : "clipboard blocked by the browser");
  };

  return (
    <div className="page mcp-view">
      <section className="panel mcp-head">
        <div className="mcp-head-top">
          <div className="mcp-status">
            <span className={`mcp-status-dot${active ? " mcp-status-on" : ""}`} />
            <div>
              <div className="panel-title">mcp server</div>
              <div className={`mcp-state${active ? " mcp-state-on" : ""}`}>
                {active ? "active" : checking ? "checking..." : "inactive"}
              </div>
            </div>
          </div>
          <div className="mcp-head-actions">
            <button
              className="btn btn-sm"
              onClick={() => {
                void pullHealth();
                void pullBundle();
              }}
            >
              refresh
            </button>
          </div>
        </div>
        <div className="mcp-facts">
          <div className="mcp-fact">
            <span>service</span>
            <b>{health?.service ?? bundle?.service ?? "strikehound-mcp"}</b>
          </div>
          <div className="mcp-fact">
            <span>version</span>
            <b>{health?.version ? `v${health.version}` : bundle?.version ? `v${bundle.version}` : "—"}</b>
          </div>
          <div className="mcp-fact">
            <span>tools</span>
            <b>{health?.tools ?? health?.tool_names?.length ?? "—"}</b>
          </div>
          <div className="mcp-fact">
            <span>transport</span>
            <b>{bundle?.transport ?? "streamable-http"}</b>
          </div>
          <div className="mcp-fact mcp-fact-wide">
            <span>endpoint</span>
            <b className="mcp-mono">{bundle?.url ?? "http://127.0.0.1:8081/mcp"}</b>
          </div>
        </div>
        {healthErr && (
          <div className="banner banner-warn">
            strikehound-mcp is not answering /mcp-health ({healthErr}). The C2 stack still serves the
            panel; start the mcp container with <code>docker compose up -d mcp</code>.
          </div>
        )}
      </section>

      <div className="mcp-grid">
        <section className="panel">
          <div className="panel-title">install for another AI agent</div>
          <p className="mcp-copy">
            Download the config for the agent harness. The HTTP entry points the agent at this
            stack's streamable HTTP endpoint; OpenCode gets its own schema; the stdio entry
            launches the same MCP server through the running container with{" "}
            <code>docker exec</code>.
          </p>
          <div className="mcp-actions">
            <button className="btn btn-primary" disabled={!bundle} onClick={downloadHttp}>
              download mcp config
            </button>
            <button className="btn" disabled={!bundle} onClick={downloadOpencode}>
              download opencode config
            </button>
            <button className="btn" disabled={!bundle} onClick={downloadStdio}>
              download stdio config
            </button>
            <button className="btn" disabled={!bundle} onClick={() => void copyHttp()}>
              copy config
            </button>
          </div>
          {notice && <div className="mcp-notice">{notice}</div>}
          {bundleErr && <div className="form-error">bundle fetch failed: {bundleErr}</div>}
          <div className="mcp-code-label">strikehound-mcp.json · streamable HTTP</div>
          <pre className="mcp-code">{httpConfig || "loading config..."}</pre>
          <div className="mcp-note">
            The files carry no secret. The stdio variant relies on the container's existing{" "}
            <code>C2_URL</code> and <code>C2_API_KEY</code>; keep the MCP port bound to{" "}
            <code>127.0.0.1</code>.
          </div>
        </section>

        <section className="panel">
          <div className="panel-title">agent setup</div>
          <ol className="mcp-steps">
            <li>
              Download <b>strikehound-mcp.json</b> and merge{" "}
              <code>mcpServers.strikehound</code> into the agent's config — Claude Desktop{" "}
              <code>claude_desktop_config.json</code>, Cursor <code>mcp.json</code>, and other
              harnesses that read the <code>mcpServers</code> shape.
            </li>
            <li>
              For OpenCode, download <b>strikehound-opencode.json</b> and merge{" "}
              <code>mcp.strikehound</code> into <code>opencode.json</code>.
            </li>
            <li>
              Use the <b>stdio</b> file instead when the harness only speaks stdio; it runs{" "}
              <code>docker exec -i strikehound-mcp node dist/index.js --stdio</code> against the live
              container.
            </li>
            <li>Restart the agent harness so it reloads its MCP servers.</li>
            <li>
              Ask the agent to call <code>list_pcs</code>, then <code>run_shell</code>,{" "}
              <code>run_powershell</code>, <code>upload_file</code> / <code>download_file</code>,{" "}
              <code>run_mem_exec</code>, <code>list_toolbox</code> and <code>push_tool</code> to
              drive every online PC.
            </li>
          </ol>
          <div className="mcp-note">
            The REST API needs the <code>MCP_API_KEY</code> from <code>C2/.env</code> for{" "}
            <code>X-API-Key</code> when an agent calls the C2 directly; the MCP server already
            runs with that key.
          </div>
        </section>
      </div>

      <section className="panel">
        <div className="panel-title">tools exposed · {health?.tools ?? health?.tool_names?.length ?? "—"}</div>
        {!health?.tool_names || health.tool_names.length === 0 ? (
          <div className="empty">tool list appears when strikehound-mcp is active</div>
        ) : (
          <div className="mcp-tools">
            {health.tool_names.map((name) => (
              <span key={name} className="mcp-tool">
                {name}
              </span>
            ))}
          </div>
        )}
      </section>
    </div>
  );
}
