import { memo, useCallback, useEffect, useRef, useState } from "react";
import type { DirEntry, DirListing, Session, Task } from "./api";

const DOWNLOAD_CHUNK = 256 * 1024;
const UPLOAD_CHUNK = 192 * 1024;
const TREE_DIR_LIMIT = 500;
const ROW_STEP = 600;

type Drive = { root: string; kind: string; totalMb: number | null; freeMb: number | null };
type TreeDir = { name: string; path: string; hidden: boolean };
type TreeNode = {
  expanded: boolean;
  loaded: boolean;
  loading: boolean;
  error: string;
  dirs: TreeDir[];
  more: number;
};
type TreeMap = Record<string, TreeNode>;

type FileKind = "exe" | "lib" | "text" | "image" | "archive" | "script" | "doc" | "file";

function fmtBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  if (n < 1024 * 1024 * 1024) return `${(n / (1024 * 1024)).toFixed(1)} MB`;
  return `${(n / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

function fmtMb(mb: number | null): string {
  if (mb === null) return "?";
  return mb >= 1024 ? `${(mb / 1024).toFixed(1)} GB` : `${mb} MB`;
}

function fmtDate(ms: number): string {
  if (!ms) return "";
  const d = new Date(ms);
  return Number.isNaN(d.getTime())
    ? ""
    : d.toLocaleDateString(undefined, { year: "2-digit", month: "2-digit", day: "2-digit" });
}

function fmtDateTime(ms: number): string {
  if (!ms) return "";
  const d = new Date(ms);
  return Number.isNaN(d.getTime()) ? "" : d.toLocaleString();
}

function normPath(raw: string): string {
  let p = raw.trim().replace(/\//g, "\\");
  if (!p) return "";
  if (/^[A-Za-z]:$/.test(p)) p += "\\";
  if (/^[A-Za-z]:\\/.test(p)) {
    const tail = p.slice(3).replace(/\\+$/g, "");
    return `${p[0].toUpperCase()}:\\${tail}`;
  }
  return p.replace(/\\+$/g, "") || "\\";
}

function keyOf(p: string): string {
  return normPath(p).toLowerCase();
}

function joinPath(base: string, name: string): string {
  if (!base) return name;
  return base.endsWith("\\") || base.endsWith("/") ? base + name : `${base}\\${name}`;
}

function parentOf(p: string): string {
  const n = normPath(p);
  if (/^[A-Za-z]:\\$/.test(n)) return n;
  const i = n.lastIndexOf("\\");
  if (i < 0) return n;
  if (i === 2 && n[1] === ":") return n.slice(0, 3);
  return n.slice(0, i) || "\\";
}

// Folders that must be expanded in the tree so the target folder is visible.
function ancestorsOf(p: string): string[] {
  const n = normPath(p);
  if (!/^[A-Za-z]:\\/.test(n) || n.length <= 3) return [];
  const parts = n.slice(3).split("\\").filter(Boolean);
  const out: string[] = [];
  let acc = n.slice(0, 3);
  for (let i = 0; i < parts.length - 1; i += 1) {
    acc = joinPath(acc, parts[i]);
    out.push(acc);
  }
  return out;
}

function parseDrives(text: string): Drive[] {
  const out: Drive[] = [];
  for (const line of text.split(/\r?\n/)) {
    const parts = line.split("\t");
    if (parts.length < 2) continue;
    const root = normPath(parts[0]);
    if (!/^[A-Za-z]:\\$/.test(root)) continue;
    const m = /^([a-z]+)(?:\s+total=(\d+)MB\s+free=(\d+)MB)?/i.exec(parts[1].trim());
    out.push({
      root,
      kind: m ? m[1].toLowerCase() : "drive",
      totalMb: m?.[2] ? Number(m[2]) : null,
      freeMb: m?.[3] ? Number(m[3]) : null,
    });
  }
  return out;
}

function dirsFrom(listing: DirListing): { dirs: TreeDir[]; more: number } {
  const base = normPath(listing.path);
  const all = listing.entries.filter((e) => e.dir);
  const dirs = all.slice(0, TREE_DIR_LIMIT).map((e) => ({
    name: e.name,
    path: normPath(joinPath(base, e.name)),
    hidden: e.hidden,
  }));
  return { dirs, more: all.length - dirs.length };
}

function fileKind(name: string): FileKind {
  const dot = name.lastIndexOf(".");
  const ext = dot > 0 ? name.slice(dot + 1).toLowerCase() : "";
  if (["exe", "com", "msi", "scr"].includes(ext)) return "exe";
  if (["dll", "sys", "ocx", "drv", "so"].includes(ext)) return "lib";
  if (["txt", "md", "log", "ini", "cfg", "conf", "json", "xml", "csv", "yml", "yaml"].includes(ext))
    return "text";
  if (["png", "jpg", "jpeg", "gif", "bmp", "ico", "svg", "webp"].includes(ext)) return "image";
  if (["zip", "rar", "7z", "cab", "tar", "gz", "iso"].includes(ext)) return "archive";
  if (["ps1", "bat", "cmd", "vbs", "js", "py", "sh"].includes(ext)) return "script";
  if (["pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx"].includes(ext)) return "doc";
  return "file";
}

function markPath(kind: FileKind): string {
  switch (kind) {
    case "exe":
    case "script":
      return "M5 7.2l1.7 1.7L5 10.6M7.8 10.7h3";
    case "lib":
      return "M5.2 7.4h2.2v2.2H5.2zM8.6 7.4h2.2v2.2H8.6zM5.2 10.4h2.2v2.2H5.2z";
    case "text":
    case "doc":
      return "M5 7.3h6M5 9.3h6M5 11.3h4";
    case "image":
      return "M4.6 11.4l2-2.4 1.4 1.5 1.2-1.2 1.8 2.1";
    case "archive":
      return "M7.3 6.9v1.1h1.4V6.9zM7.3 8.9v1.1h1.4V8.9zM7.3 10.9v1.1h1.4v-1.1z";
    default:
      return "M5 7.5h6M5 9.6h4";
  }
}

function FolderIcon({ open }: { open?: boolean }) {
  return (
    <svg className="ic" viewBox="0 0 16 16" width="14" height="14" aria-hidden="true">
      {open ? (
        <>
          <path
            className="ic-folder-back"
            d="M1.4 3.1h4.3l1.3 1.4h6.4c.3 0 .5.2.5.5v1.9H1.4V3.1z"
          />
          <path
            className="ic-folder-front"
            d="M1.4 5.9h12.9c.4 0 .6.3.5.7l-1 5.2c-.1.3-.3.5-.6.5H1.9c-.3 0-.5-.2-.5-.5V5.9z"
          />
        </>
      ) : (
        <>
          <path
            className="ic-folder-back"
            d="M1.4 3.1h4.3l1.3 1.4h7.1c.3 0 .5.2.5.5v7c0 .3-.2.5-.5.5H1.9c-.3 0-.5-.2-.5-.5V3.1z"
          />
          <path
            className="ic-folder-front"
            d="M1.4 5.7h13.7v6.4c0 .3-.2.5-.5.5H1.9c-.3 0-.5-.2-.5-.5V5.7z"
          />
        </>
      )}
    </svg>
  );
}

function DriveIcon() {
  return (
    <svg className="ic ic-drive" viewBox="0 0 16 16" width="14" height="14" aria-hidden="true">
      <rect x="1.2" y="3.8" width="13.6" height="8.4" rx="1.4" />
      <line x1="1.2" y1="9.1" x2="14.8" y2="9.1" />
      <circle cx="12.1" cy="10.8" r="0.85" />
      <line x1="3.2" y1="10.8" x2="7.4" y2="10.8" />
    </svg>
  );
}

function FileIcon({ name }: { name: string }) {
  const kind = fileKind(name);
  return (
    <svg
      className={`ic ic-file ic-file-${kind}`}
      viewBox="0 0 16 16"
      width="14"
      height="14"
      aria-hidden="true"
    >
      <path
        className="ic-page"
        d="M3 1.6h6L12.4 5v9.3c0 .3-.2.5-.5.5H3c-.3 0-.5-.2-.5-.5V2.1c0-.3.2-.5.5-.5z"
      />
      <path className="ic-fold" d="M9 1.6V5h3.4" />
      <path className="ic-mark" d={markPath(kind)} />
    </svg>
  );
}

function bytesToB64(bytes: Uint8Array): string {
  let bin = "";
  const step = 0x8000;
  for (let i = 0; i < bytes.length; i += step) {
    const slice = bytes.subarray(i, Math.min(i + step, bytes.length));
    bin += String.fromCharCode.apply(null, Array.from(slice));
  }
  return btoa(bin);
}

function b64ToBytes(text: string): Uint8Array {
  const bin = atob(text);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) out[i] = bin.charCodeAt(i);
  return out;
}

function saveBlob(bytes: Uint8Array, name: string): void {
  const blob = new Blob([bytes as unknown as BlobPart], { type: "application/octet-stream" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  document.body.appendChild(a);
  a.click();
  a.remove();
  // Revoking in the same tick can abort the transfer in Chromium; let the
  // download claim the blob first.
  window.setTimeout(() => URL.revokeObjectURL(url), 10_000);
}

export default memo(FileManager, (a, b) => {
  // Session objects are replaced on every poll; only identity that affects the
  // browser contents matters here.
  return a.session.sid === b.session.sid && a.run === b.run && a.onToast === b.onToast;
});

function FileManager({
  session,
  run,
  onToast,
}: {
  session: Session;
  run: (type: string, args: Record<string, unknown>) => Promise<Task>;
  onToast: (msg: string) => void;
}) {
  const [drives, setDrives] = useState<Drive[]>([]);
  const [tree, setTree] = useState<TreeMap>({});
  const treeRef = useRef<TreeMap>({});
  const [cur, setCur] = useState("");
  const curRef = useRef("");
  curRef.current = cur;
  const [listing, setListing] = useState<DirListing | null>(null);
  const [pathInput, setPathInput] = useState("");
  const [listBusy, setListBusy] = useState(false);
  const [actionBusy, setActionBusy] = useState(false);
  const [newDir, setNewDir] = useState("");
  const [selectedName, setSelectedName] = useState("");
  const [rowLimit, setRowLimit] = useState(ROW_STEP);
  const [err, setErr] = useState("");
  const [progress, setProgress] = useState("");
  const fileRef = useRef<HTMLInputElement | null>(null);
  const reqSeq = useRef(0);

  const updateTree = useCallback((fn: (prev: TreeMap) => TreeMap) => {
    const next = fn(treeRef.current);
    treeRef.current = next;
    setTree(next);
  }, []);

  const fetchListing = useCallback(
    async (path: string): Promise<DirListing> => {
      const t = await run("lsjson", path ? { path } : {});
      if (t.status !== "done") throw new Error(t.error || "listing failed");
      return JSON.parse(t.result) as DirListing;
    },
    [run],
  );

  const loadNodeIntoTree = useCallback(
    async (path: string): Promise<void> => {
      const k = keyOf(path);
      const node = treeRef.current[k];
      if (node?.loaded) {
        if (!node.expanded) {
          updateTree((prev) => ({ ...prev, [k]: { ...prev[k], expanded: true } }));
        }
        return;
      }
      if (node?.loading) return;
      updateTree((prev) => ({
        ...prev,
        [k]: {
          expanded: false,
          loaded: false,
          loading: true,
          error: "",
          dirs: prev[k]?.dirs ?? [],
          more: prev[k]?.more ?? 0,
        },
      }));
      try {
        const parsed = await fetchListing(path);
        const { dirs, more } = dirsFrom(parsed);
        updateTree((prev) => ({
          ...prev,
          [k]: { expanded: true, loaded: true, loading: false, error: "", dirs, more },
        }));
      } catch (ex) {
        const msg = ex instanceof Error ? ex.message : "listing failed";
        updateTree((prev) => ({
          ...prev,
          [k]: { expanded: false, loaded: false, loading: false, error: msg, dirs: [], more: 0 },
        }));
        throw ex;
      }
    },
    [fetchListing, updateTree],
  );

  const applyListing = useCallback(
    (parsed: DirListing): string => {
      const full = normPath(parsed.path);
      setListing(parsed);
      setCur(full);
      setPathInput(full);
      setSelectedName("");
      setRowLimit(ROW_STEP);
      const k = keyOf(full);
      const { dirs, more } = dirsFrom(parsed);
      updateTree((prev) => ({
        ...prev,
        [k]: { expanded: true, loaded: true, loading: false, error: "", dirs, more },
      }));
      return full;
    },
    [updateTree],
  );

  const revealAncestors = useCallback(
    async (full: string, seq: number) => {
      for (const anc of ancestorsOf(full)) {
        if (seq !== reqSeq.current) return;
        try {
          await loadNodeIntoTree(anc);
        } catch {
          return;
        }
      }
    },
    [loadNodeIntoTree],
  );

  const goTo = useCallback(
    async (raw: string) => {
      const target = normPath(raw);
      if (!target) {
        setErr("path required");
        return;
      }
      const seq = ++reqSeq.current;
      setListBusy(true);
      setErr("");
      try {
        const parsed = await fetchListing(target);
        if (seq !== reqSeq.current) return;
        const full = applyListing(parsed);
        await revealAncestors(full, seq);
      } catch (ex) {
        if (seq !== reqSeq.current) return;
        setErr(ex instanceof Error ? ex.message : "listing failed");
      } finally {
        if (seq === reqSeq.current) setListBusy(false);
      }
    },
    [fetchListing, applyListing, revealAncestors],
  );

  useEffect(() => {
    let cancelled = false;
    const seq = ++reqSeq.current;
    treeRef.current = {};
    setTree({});
    setDrives([]);
    setListing(null);
    setCur("");
    setPathInput("");
    setNewDir("");
    setSelectedName("");
    setErr("");
    setProgress("");
    setListBusy(true);
    const boot = async () => {
      try {
        // Queue both at once so the drives list and C:\ land in the same beacon round.
        const [dt, ct] = await Promise.all([
          run("drives", {}),
          run("lsjson", { path: "C:\\" }),
        ]);
        if (cancelled || seq !== reqSeq.current) return;
        let list: Drive[] = [];
        if (dt.status === "done") list = parseDrives(dt.result);
        if (list.length === 0 && ct.status === "done") {
          list = [{ root: "C:\\", kind: "fixed", totalMb: null, freeMb: null }];
        }
        if (list.length === 0) throw new Error(dt.error || "drive list failed");
        setDrives(list);
        const root = list.find((d) => d.kind === "fixed")?.root ?? list[0].root;
        if (root === "C:\\" && ct.status === "done") {
          applyListing(JSON.parse(ct.result) as DirListing);
        } else {
          await goTo(root);
        }
      } catch (ex) {
        if (!cancelled && seq === reqSeq.current) {
          setErr(ex instanceof Error ? ex.message : "file system load failed");
        }
      } finally {
        if (!cancelled && seq === reqSeq.current) setListBusy(false);
      }
    };
    void boot();
    return () => {
      cancelled = true;
    };
  }, [session.sid, run, applyListing, goTo]);

  const toggleNode = useCallback(
    async (path: string) => {
      const k = keyOf(path);
      const node = treeRef.current[k];
      if (node?.expanded) {
        updateTree((prev) => ({ ...prev, [k]: { ...prev[k], expanded: false } }));
        return;
      }
      if (node?.loaded) {
        updateTree((prev) => ({ ...prev, [k]: { ...prev[k], expanded: true, error: "" } }));
        return;
      }
      try {
        await loadNodeIntoTree(path);
      } catch {
        /* failure is kept on the tree node and shown as a marker */
      }
    },
    [loadNodeIntoTree, updateTree],
  );

  const refreshAfter = useCallback(
    async (dropPath?: string) => {
      const here = curRef.current;
      if (!here) return;
      const parsed = await fetchListing(here);
      const full = normPath(parsed.path);
      setListing(parsed);
      setCur(full);
      setPathInput(full);
      const { dirs, more } = dirsFrom(parsed);
      updateTree((prev) => {
        const next = { ...prev };
        if (dropPath) {
          const dk = keyOf(dropPath);
          const prefix = dk.endsWith("\\") ? dk : `${dk}\\`;
          for (const key of Object.keys(next)) {
            if (key === dk || key.startsWith(prefix)) delete next[key];
          }
        }
        next[keyOf(full)] = { expanded: true, loaded: true, loading: false, error: "", dirs, more };
        return next;
      });
    },
    [fetchListing, updateTree],
  );

  const act = async (
    fn: () => Promise<void>,
    label: string,
    opts?: { drop?: string; refresh?: boolean },
  ) => {
    setActionBusy(true);
    setErr("");
    try {
      await fn();
      onToast(label);
      if (opts?.refresh !== false) await refreshAfter(opts?.drop);
    } catch (ex) {
      setErr(ex instanceof Error ? ex.message : `${label} failed`);
    } finally {
      setActionBusy(false);
      setProgress("");
    }
  };

  const mkdir = () => {
    const here = cur;
    const name = newDir.trim();
    if (!here) {
      setErr("no folder selected");
      return;
    }
    if (!name) {
      setErr("folder name required");
      return;
    }
    void act(async () => {
      const t = await run("mkdir", { path: joinPath(here, name) });
      if (t.status !== "done") throw new Error(t.error || "mkdir failed");
      setNewDir("");
    }, "folder created");
  };

  const rename = (e: DirEntry) => {
    const here = cur;
    const to = window.prompt(`rename ${e.name} to`, e.name);
    if (!to || to === e.name) return;
    const from = joinPath(here, e.name);
    void act(
      async () => {
        const t = await run("mv", { from, to: joinPath(here, to) });
        if (t.status !== "done") throw new Error(t.error || "rename failed");
      },
      "renamed",
      { drop: e.dir ? from : undefined },
    );
  };

  const remove = (e: DirEntry) => {
    const here = cur;
    const target = joinPath(here, e.name);
    if (!window.confirm(`delete ${target}${e.dir ? " (directory)" : ""}?`)) return;
    void act(
      async () => {
        const t = await run("rm", { path: target });
        if (t.status !== "done") throw new Error(t.error || "delete failed");
      },
      "deleted",
      { drop: e.dir ? target : undefined },
    );
  };

  const download = (e: DirEntry) => {
    const here = cur;
    const path = joinPath(here, e.name);
    if (e.size === 0) {
      saveBlob(new Uint8Array(0), e.name);
      onToast(`downloaded ${e.name} (0 B)`);
      return;
    }
    void act(
      async () => {
        const parts: Uint8Array[] = [];
        let got = 0;
        for (;;) {
          setProgress(`downloading ${e.name} ${fmtBytes(got)} / ${fmtBytes(e.size)}`);
          const t = await run("download", { path, offset: got, len: DOWNLOAD_CHUNK });
          if (t.status !== "done") {
            if (got >= e.size) break;
            throw new Error(t.error || "download failed");
          }
          const chunk = b64ToBytes(t.result.startsWith("b64:") ? t.result.slice(4) : t.result);
          if (chunk.length === 0) break;
          parts.push(chunk);
          got += chunk.length;
          if (got >= e.size || chunk.length < DOWNLOAD_CHUNK) break;
        }
        const out = new Uint8Array(got);
        let off = 0;
        for (const p of parts) {
          out.set(p, off);
          off += p.length;
        }
        saveBlob(out, e.name);
      },
      `downloaded ${e.name}`,
      { refresh: false },
    );
  };

  const uploadFiles = (files: FileList | null) => {
    const here = cur;
    if (fileRef.current) fileRef.current.value = "";
    if (!files || files.length === 0 || !here) return;
    const list = Array.from(files);
    void act(async () => {
      for (const file of list) {
        if (file.size === 0) {
          setErr(`skipped empty file ${file.name}`);
          continue;
        }
        const buf = new Uint8Array(await file.arrayBuffer());
        const dest = joinPath(here, file.name);
        let sent = 0;
        while (sent < buf.length) {
          const slice = buf.subarray(sent, Math.min(sent + UPLOAD_CHUNK, buf.length));
          setProgress(`uploading ${file.name} ${fmtBytes(sent)} / ${fmtBytes(buf.length)}`);
          const t = await run("upload", {
            path: dest,
            data: bytesToB64(slice),
            offset: sent,
            append: sent === 0 ? 0 : 1,
          });
          if (t.status !== "done") throw new Error(t.error || `upload failed for ${file.name}`);
          sent += slice.length;
        }
      }
    }, `uploaded ${list.length} file(s)`);
  };

  const parentPath = listing
    ? normPath(listing.parent || parentOf(cur))
    : cur
      ? parentOf(cur)
      : "";
  const canUp = !!cur && !!parentPath && keyOf(parentPath) !== keyOf(cur);
  const curKey = keyOf(cur);

  const renderNode = (
    path: string,
    label: string,
    depth: number,
    drive?: Drive,
    hidden?: boolean,
  ) => {
    const k = keyOf(path);
    const node = tree[k];
    const expanded = !!node?.expanded;
    const selected = k === curKey;
    const driveTitle = drive
      ? `${drive.kind} · ${fmtMb(drive.freeMb)} free of ${fmtMb(drive.totalMb)}`
      : path;
    return (
      <div key={k} className="tnode">
        <div
          className={`trow${selected ? " trow-on" : ""}${hidden ? " trow-hidden" : ""}`}
          style={{ paddingLeft: 3 + depth * 13 }}
          onClick={() => void goTo(path)}
          title={driveTitle}
        >
          <button
            type="button"
            className={`tcaret${expanded ? " tcaret-open" : ""}`}
            onClick={(ev) => {
              ev.stopPropagation();
              void toggleNode(path);
            }}
            aria-label={expanded ? "collapse" : "expand"}
          >
            {node?.loading ? "·" : "▸"}
          </button>
          {drive ? <DriveIcon /> : <FolderIcon open={expanded} />}
          <span className="tlabel">{label}</span>
          {drive && <span className="tkind">{drive.kind}</span>}
          {node?.error && (
            <span className="terr" title={node.error}>
              !
            </span>
          )}
        </div>
        {expanded &&
          node?.dirs.map((d) => renderNode(d.path, d.name, depth + 1, undefined, d.hidden))}
        {expanded && (node?.more ?? 0) > 0 && (
          <div className="tmore" style={{ paddingLeft: 20 + depth * 14 }}>
            … {node.more} more folders
          </div>
        )}
      </div>
    );
  };

  return (
    <div className="fm">
      <div className="fm-toolbar">
        <button
          className="btn btn-sm"
          disabled={listBusy || !canUp}
          title="parent folder"
          onClick={() => void goTo(parentPath)}
        >
          up
        </button>
        <input
          className="fm-path"
          value={pathInput}
          spellCheck={false}
          placeholder="C:\Windows\System32"
          onChange={(e) => setPathInput(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "Enter") void goTo(pathInput);
          }}
        />
        <button
          className="btn btn-sm"
          disabled={listBusy || !pathInput.trim()}
          onClick={() => void goTo(pathInput)}
        >
          go
        </button>
        <button
          className="btn btn-sm"
          disabled={listBusy || !cur}
          title="refresh folder"
          onClick={() => void goTo(cur)}
        >
          ↻
        </button>
        <button
          className="btn btn-sm"
          disabled={actionBusy || !cur}
          title="upload into this folder"
          onClick={() => fileRef.current?.click()}
        >
          upload
        </button>
        <input
          ref={fileRef}
          type="file"
          multiple
          hidden
          onChange={(e) => uploadFiles(e.target.files)}
        />
      </div>

      <div className="fm-tools">
        <input
          value={newDir}
          placeholder="new folder"
          spellCheck={false}
          onChange={(e) => setNewDir(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "Enter") mkdir();
          }}
        />
        <button
          className="btn btn-sm"
          disabled={actionBusy || !cur || !newDir.trim()}
          onClick={mkdir}
        >
          mkdir
        </button>
        <span className="fm-status" title={progress}>
          {progress ||
            (listBusy
              ? "reading..."
              : listing?.truncated
                ? `first ${listing.entries.length} of ${listing.total ?? "?"} entries`
                : "")}
        </span>
      </div>

      {err && <div className="form-error">{err}</div>}

      <div className="fm-split">
        <div className="fm-tree" role="tree">
          {drives.length === 0 && (
            <div className="fm-note">{listBusy ? "reading drives..." : "no drives"}</div>
          )}
          {drives.map((d) => renderNode(d.root, d.root, 0, d))}
        </div>

        <div className="fm-main">
          <div className="fm-list">
            <table className="grid grid-dense fm-table">
              <thead>
                <tr>
                  <th>name</th>
                  <th className="fm-size">size</th>
                  <th className="fm-mod">modified</th>
                </tr>
              </thead>
              <tbody>
                {!listing && (
                  <tr>
                    <td colSpan={3} className="empty">
                      {listBusy ? "reading folder..." : cur ? "not loaded" : "select a drive"}
                    </td>
                  </tr>
                )}
                {listing && listing.entries.length === 0 && (
                  <tr>
                    <td colSpan={3} className="empty">
                      empty folder
                    </td>
                  </tr>
                )}
                {listing?.entries.slice(0, rowLimit).map((e) => (
                  <tr
                    key={e.name}
                    className={`${e.hidden ? "fm-hidden" : ""}${
                      !e.dir && selectedName === e.name ? " fm-row-on" : ""
                    }`}
                    onClick={() =>
                      e.dir ? void goTo(joinPath(cur, e.name)) : setSelectedName(e.name)
                    }
                  >
                    <td
                      className={`fm-namecell${e.dir ? " fm-dir" : ""}`}
                      title={`${e.name}${e.mtime ? `\n${fmtDateTime(e.mtime)}` : ""}`}
                    >
                      <span className="fm-name">
                        <span className="fm-ic">
                          {e.dir ? <FolderIcon /> : <FileIcon name={e.name} />}
                        </span>
                        <span className="fm-name-text">{e.name}</span>
                      </span>
                      <span className="fm-rowact" onClick={(ev) => ev.stopPropagation()}>
                        {!e.dir && (
                          <button
                            className="btn btn-sm fm-actbtn"
                            disabled={actionBusy}
                            title={`download ${e.name}`}
                            aria-label={`download ${e.name}`}
                            onClick={() => download(e)}
                          >
                            ↓
                          </button>
                        )}
                        <button
                          className="btn btn-sm fm-actbtn"
                          disabled={actionBusy}
                          title={`rename ${e.name}`}
                          aria-label={`rename ${e.name}`}
                          onClick={() => rename(e)}
                        >
                          ✎
                        </button>
                        <button
                          className="btn btn-sm btn-danger fm-actbtn"
                          disabled={actionBusy}
                          title={`delete ${e.name}`}
                          aria-label={`delete ${e.name}`}
                          onClick={() => remove(e)}
                        >
                          ×
                        </button>
                      </span>
                    </td>
                    <td className="cell-mono fm-size">{e.dir ? "" : fmtBytes(e.size)}</td>
                    <td className="cell-mono fm-mod" title={fmtDateTime(e.mtime)}>
                      {fmtDate(e.mtime)}
                    </td>
                  </tr>
                ))}
                {listing && listing.entries.length > rowLimit && (
                  <tr>
                    <td colSpan={3} className="fm-morecell">
                      <button
                        type="button"
                        className="btn btn-sm"
                        onClick={() => setRowLimit((n) => n + ROW_STEP)}
                      >
                        show {Math.min(ROW_STEP, listing.entries.length - rowLimit)} more of{" "}
                        {listing.entries.length}
                      </button>
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </div>
  );
}
