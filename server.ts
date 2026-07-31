import express from "express";
import { createServer as createViteServer } from "vite";
import path from "path";
import os from "os";
import fs from "fs/promises";
import { constants as fsConstants } from "fs";
import { execFile } from "child_process";
import { promisify } from "util";
import { fileURLToPath } from "url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const execFileAsync = promisify(execFile);

type ProcessInfo = {
  id: number;
  name: string;
  cpu: number;
  mem: number;
  user: string;
  status: string;
  suspicious?: boolean;
};

type JunkFile = {
  path: string;
  size: string;
  bytes: number;
  type: string;
};

const homeDir = os.homedir();
const allowedRoots = [
  path.resolve(homeDir, "Documents"),
  path.resolve(homeDir, "Downloads"),
  path.resolve("C:\\"),
];
const sensitiveBlocked = [
  path.resolve("C:\\Windows"),
  path.resolve("C:\\Program Files"),
  path.resolve("C:\\Program Files (x86)"),
];

const toMB = (bytes: number) => Number((bytes / (1024 * 1024)).toFixed(1));
const formatSize = (bytes: number) => {
  if (bytes >= 1024 ** 3) return `${(bytes / (1024 ** 3)).toFixed(2)} GB`;
  if (bytes >= 1024 ** 2) return `${(bytes / (1024 ** 2)).toFixed(1)} MB`;
  return `${(bytes / 1024).toFixed(1)} KB`;
};

const isSubPath = (candidate: string, parent: string) => {
  const rel = path.relative(parent, candidate);
  return rel === "" || (!rel.startsWith("..") && !path.isAbsolute(rel));
};

const isAllowedPath = (requestedPath: string) => {
  const normalized = path.resolve(requestedPath);
  const allowed = allowedRoots.some((root) => isSubPath(normalized, root));
  const blocked = sensitiveBlocked.some((root) => isSubPath(normalized, root));
  return allowed && !blocked;
};

async function getCpuPercent(): Promise<number> {
  try {
    const { stdout } = await execFileAsync("powershell", [
      "-NoProfile",
      "-Command",
      "(Get-CimInstance Win32_Processor | Measure-Object -Property LoadPercentage -Average).Average",
    ]);
    const value = Number(stdout.trim());
    return Number.isFinite(value) ? Math.round(value) : 0;
  } catch {
    return 0;
  }
}

async function getSystemStats() {
  const totalMem = os.totalmem();
  const freeMem = os.freemem();
  const usedMem = totalMem - freeMem;
  const cpuUsage = await getCpuPercent();
  return {
    cpuUsage,
    memoryUsage: Math.round((usedMem / totalMem) * 100),
    totalMemory: (totalMem / (1024 ** 3)).toFixed(2) + " GB",
    freeMemory: (freeMem / (1024 ** 3)).toFixed(2) + " GB",
    uptime: Math.round(os.uptime()),
    platform: os.platform(),
    arch: os.arch(),
  };
}

async function getProcesses(): Promise<ProcessInfo[]> {
  const script =
    "Get-Process | Sort-Object CPU -Descending | Select-Object -First 30 Id,ProcessName,CPU,WS,Responding | ConvertTo-Json -Compress";
  const { stdout } = await execFileAsync("powershell", ["-NoProfile", "-Command", script], {
    maxBuffer: 1024 * 1024 * 5,
  });
  if (!stdout.trim()) return [];
  const parsed = JSON.parse(stdout) as any[] | any;
  const list = Array.isArray(parsed) ? parsed : [parsed];
  return list.map((p) => {
    const rawCpu = typeof p.CPU === "number" ? p.CPU : 0;
    const name = String(p.ProcessName || "unknown");
    const suspicious = /\.(ps1|bat|cmd|vbs|js)$/i.test(name);
    return {
      id: Number(p.Id || 0),
      name,
      cpu: Number(rawCpu.toFixed(2)),
      mem: toMB(Number(p.WS || 0)),
      user: "N/A",
      status: p.Responding === false ? "not-responding" : "running",
      suspicious,
    };
  });
}

async function scanJunkFiles(): Promise<JunkFile[]> {
  const temp = process.env.TEMP || path.join(homeDir, "AppData", "Local", "Temp");
  const targets = [
    { dir: temp, label: "User Temp" },
    { dir: "C:\\Windows\\Temp", label: "Windows Temp" },
  ];
  const junkExtensions = new Set([".tmp", ".temp", ".log", ".old", ".bak", ".cache", ".dmp"]);
  const results: JunkFile[] = [];

  for (const target of targets) {
    try {
      const entries = await fs.readdir(target.dir, { withFileTypes: true });
      for (const entry of entries.slice(0, 400)) {
        if (!entry.isFile()) continue;
        const filePath = path.join(target.dir, entry.name);
        const ext = path.extname(entry.name).toLowerCase();
        if (!junkExtensions.has(ext) && !entry.name.startsWith("~")) continue;
        try {
          const stat = await fs.stat(filePath);
          results.push({
            path: filePath,
            size: formatSize(stat.size),
            bytes: stat.size,
            type: target.label,
          });
        } catch {
          // Skip inaccessible entries.
        }
      }
    } catch {
      // Skip inaccessible directories.
    }
  }

  return results.sort((a, b) => b.bytes - a.bytes).slice(0, 200);
}

async function startServer() {
  const app = express();
  const PORT = 3000;

  app.use(express.json());

  app.get("/api/stats", async (_req, res) => {
    res.json(await getSystemStats());
  });

  app.get("/api/processes", async (_req, res) => {
    try {
      res.json(await getProcesses());
    } catch {
      res.status(500).json({ error: "Failed to fetch process list." });
    }
  });

  app.post("/api/kill-process", (_req, res) => {
    res.status(403).json({
      success: false,
      message: "Process termination is disabled by policy for safety.",
    });
  });

  app.get("/api/junk-files", async (_req, res) => {
    try {
      const junk = await scanJunkFiles();
      res.json(junk);
    } catch {
      res.status(500).json({ error: "Failed to scan junk files." });
    }
  });

  app.post("/api/delete-junk", async (req, res) => {
    const rawPath = String(req.body?.path || "");
    if (!rawPath) {
      res.status(400).json({ success: false, message: "Path is required." });
      return;
    }
    const target = path.resolve(rawPath);
    if (!isAllowedPath(target)) {
      res.status(403).json({ success: false, message: "Deletion denied for this path." });
      return;
    }
    try {
      await fs.access(target, fsConstants.F_OK);
      await fs.unlink(target);
      res.json({ success: true, message: `Deleted: ${target}` });
    } catch {
      res.status(500).json({ success: false, message: "Failed to delete file." });
    }
  });

  app.get("/api/files", async (req, res) => {
    const requestedRaw = String(req.query.path || homeDir);
    const requestedPath = path.resolve(requestedRaw);
    if (!isAllowedPath(requestedPath)) {
      res.status(403).json({ error: "Access denied. Path is not in approved scope." });
      return;
    }
    try {
      const entries = await fs.readdir(requestedPath, { withFileTypes: true });
      const items = await Promise.all(
        entries.slice(0, 300).map(async (entry) => {
          const fullPath = path.join(requestedPath, entry.name);
          try {
            const stat = await fs.stat(fullPath);
            return {
              name: entry.name,
              path: fullPath,
              is_dir: entry.isDirectory(),
              size: stat.size,
              mtime: stat.mtime.toISOString(),
            };
          } catch {
            return null;
          }
        })
      );
      res.json({ path: requestedPath, items: items.filter(Boolean) });
    } catch {
      res.status(500).json({ error: "Failed to list files." });
    }
  });

  if (process.env.NODE_ENV !== "production") {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: "spa",
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.join(process.cwd(), "dist");
    app.use(express.static(distPath));
    app.get("*", (_req, res) => {
      res.sendFile(path.join(distPath, "index.html"));
    });
  }

  app.listen(PORT, "0.0.0.0", () => {
    console.log(`Server running on http://localhost:${PORT}`);
  });
}

startServer();
