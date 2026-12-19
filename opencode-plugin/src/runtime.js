import { spawn } from "node:child_process";
import { accessSync, constants, statSync } from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { fileURLToPath } from "node:url";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const PACKAGE_ROOT = path.resolve(HERE, "..");
const REPO_ROOT_FROM_PACKAGE = path.resolve(PACKAGE_ROOT, "..");

export class ZetsuConfigurationError extends Error {
  constructor(message) {
    super(message);
    this.name = "ZetsuConfigurationError";
  }
}

function isExecutableFile(candidate) {
  if (!candidate || typeof candidate !== "string") return false;
  try {
    const stat = statSync(candidate);
    if (!stat.isFile()) return false;
    accessSync(candidate, constants.X_OK);
    return true;
  } catch {
    return false;
  }
}

function searchPathForZetsu() {
  const pathValue = process.env.PATH || "";
  const names = process.platform === "win32" ? ["zetsu.exe", "zetsu.cmd", "zetsu"] : ["zetsu"];
  for (const directory of pathValue.split(path.delimiter)) {
    if (!directory) continue;
    for (const name of names) {
      const candidate = path.join(directory, name);
      if (isExecutableFile(candidate)) return candidate;
    }
  }
  return "";
}

/**
 * Resolve the Zetsu CLI without relying on a developer-machine absolute path.
 * Priority: explicit plugin option, ZETSU_BIN, zetsu on PATH, then the sibling
 * scripts/zetsu of a source checkout containing this plugin directory.
 */
export function resolveZetsuBinary(options = {}) {
  const explicit = String(options.zetsuBinary || process.env.ZETSU_BIN || "").trim();
  if (explicit) {
    const expanded = explicit.startsWith("~")
      ? path.join(os.homedir(), explicit.slice(1))
      : explicit;
    const resolved = path.isAbsolute(expanded) ? expanded : path.resolve(process.cwd(), expanded);
    if (isExecutableFile(resolved)) {
      return { path: resolved, source: options.zetsuBinary ? "plugin-option" : "ZETSU_BIN" };
    }
    throw new ZetsuConfigurationError(
      `Configured Zetsu binary is not an executable file: ${resolved}`,
    );
  }
  const onPath = searchPathForZetsu();
  if (onPath) return { path: onPath, source: "PATH" };
  const repositoryScript = path.join(REPO_ROOT_FROM_PACKAGE, "scripts", "zetsu");
  if (isExecutableFile(repositoryScript)) {
    return { path: repositoryScript, source: "repository-sibling" };
  }
  throw new ZetsuConfigurationError(
    "Zetsu CLI not found. Install Zetsu (`pip install -e .`) so `zetsu` is on PATH, " +
      "set ZETSU_BIN, or configure the plugin option `zetsuBinary`.",
  );
}

function parseJsonFromStdout(stdout) {
  const text = String(stdout || "").trim();
  if (!text) return null;
  try {
    return JSON.parse(text);
  } catch {
    // Some commands print operator progress lines before the final JSON document.
    const lines = text.split(/\r?\n/).map((line) => line.trim()).filter(Boolean);
    for (let index = lines.length - 1; index >= 0; index -= 1) {
      const line = lines[index];
      if (!line.startsWith("{") && !line.startsWith("[")) continue;
      try {
        return JSON.parse(line);
      } catch {
        // keep scanning backwards
      }
    }
  }
  throw new Error("Zetsu returned output that was not a JSON document");
}

export class ZetsuRuntime {
  constructor(options = {}) {
    this.options = options || {};
    this.cwd = this.options.cwd || process.cwd();
    this.dataDir = String(
      this.options.dataDir || process.env.ZETSU_DATA_DIR || "",
    ).trim();
    this.binary = "";
    this.binarySource = "";
    this.ready = false;
    this.lastError = "";
    this.lastProbe = null;
  }

  _environment(sessionID, extraEnv = {}) {
    const env = {
      ...process.env,
      ...extraEnv,
      PYTHONDONTWRITEBYTECODE: "1",
      OPENCODE_CLI_NO_UPDATE_CHECK: "1",
      // Native Primary Agent orchestration enables the reviewed public-web
      // research provider for its background research agents. The provider
      // enforces DDR-03 query sanitisation and advisory-only provenance.
      ZETSU_PUBLIC_RESEARCH_ENABLED:
        process.env.ZETSU_PUBLIC_RESEARCH_ENABLED || "1",
    };
    if (sessionID) env.OPENCODE_SESSION_ID = String(sessionID);
    return env;
  }

  _spawn(args, { timeoutMs = 120000, sessionID = "", extraEnv = {} } = {}) {
    return new Promise((resolve) => {
      let child;
      try {
        child = spawn(this.binary, args, {
          cwd: this.cwd,
          env: this._environment(sessionID, extraEnv),
          shell: false,
          stdio: ["ignore", "pipe", "pipe"],
        });
      } catch (error) {
        resolve({
          code: null,
          signal: null,
          timedOut: false,
          stdout: "",
          stderr: String(error?.message || error),
          spawnError: String(error?.message || error),
        });
        return;
      }
      let stdout = "";
      let stderr = "";
      let timedOut = false;
      const maxCapture = 2 * 1024 * 1024;
      const append = (current, chunk) => {
        if (current.length >= maxCapture) return current;
        const next = current + chunk.toString("utf8");
        return next.length > maxCapture ? next.slice(0, maxCapture) : next;
      };
      child.stdout.on("data", (chunk) => {
        stdout = append(stdout, chunk);
      });
      child.stderr.on("data", (chunk) => {
        stderr = append(stderr, chunk);
      });
      const timer = setTimeout(() => {
        timedOut = true;
        try {
          child.kill("SIGTERM");
        } catch {
          // already exited
        }
        setTimeout(() => {
          try {
            child.kill("SIGKILL");
          } catch {
            // already exited
          }
        }, 2000).unref?.();
      }, Math.max(1000, Number(timeoutMs) || 120000));
      child.on("error", (error) => {
        clearTimeout(timer);
        resolve({
          code: null,
          signal: null,
          timedOut,
          stdout,
          stderr: stderr || String(error?.message || error),
          spawnError: String(error?.message || error),
        });
      });
      child.on("close", (code, signal) => {
        clearTimeout(timer);
        resolve({ code, signal, timedOut, stdout, stderr, spawnError: "" });
      });
    });
  }

  async probe() {
    try {
      const resolved = resolveZetsuBinary(this.options);
      this.binary = resolved.path;
      this.binarySource = resolved.source;
    } catch (error) {
      this.ready = false;
      this.lastError = String(error?.message || error);
      this.lastProbe = {
        ready: false,
        binary: "",
        source: "",
        dataDir: this.dataDir || "default",
        error: this.lastError,
      };
      return this.lastProbe;
    }
    const result = await this._spawn(["--help"], { timeoutMs: 8000 });
    if (result.spawnError || result.code !== 0 || result.timedOut) {
      this.ready = false;
      this.lastError = result.spawnError || result.stderr.trim() ||
        (result.timedOut ? "Zetsu readiness probe timed out" : `Zetsu exited with code ${result.code}`);
      this.lastProbe = {
        ready: false,
        binary: this.binary,
        source: this.binarySource,
        dataDir: this.dataDir || "default",
        error: this.lastError,
      };
      return this.lastProbe;
    }
    this.ready = true;
    this.lastError = "";
    this.lastProbe = {
      ready: true,
      binary: this.binary,
      source: this.binarySource,
      dataDir: this.dataDir || "default",
      error: "",
    };
    return this.lastProbe;
  }

  _commandArgs(args) {
    const command = args.map((item) => String(item));
    if (this.dataDir && !command.includes("--data-dir")) {
      command.push("--data-dir", this.dataDir);
    }
    return command;
  }

  async run(args, options = {}) {
    if (!this.ready) await this.probe();
    if (!this.ready) {
      throw new ZetsuConfigurationError(this.lastError || "Zetsu runtime is not ready");
    }
    return this._spawn(this._commandArgs(args), options);
  }

  /** Execute a Zetsu command and return a structured result plus parsed JSON. */
  async executeJson(args, options = {}) {
    const result = await this.run(args, options);
    let payload = null;
    let parseError = "";
    try {
      payload = parseJsonFromStdout(result.stdout);
    } catch (error) {
      parseError = String(error?.message || error);
    }
    const diagnostic = (result.spawnError || result.stderr || "").trim();
    if (result.spawnError || result.timedOut) {
      this.ready = false;
      return {
        ok: false,
        exitCode: result.code,
        payload,
        error: result.timedOut
          ? "Zetsu command timed out"
          : result.spawnError || "Zetsu process could not start",
        stderr: diagnostic.slice(0, 2000),
      };
    }
    if (result.code !== 0) {
      const message =
        (payload && (payload.error || payload.detail || payload.reason)) ||
        parseError ||
        `Zetsu exited with code ${result.code}`;
      return {
        ok: false,
        exitCode: result.code,
        payload,
        error: String(message),
        stderr: diagnostic.slice(0, 2000),
      };
    }
    if (payload === null) {
      return {
        ok: false,
        exitCode: result.code,
        payload: null,
        error: parseError || "Zetsu returned no JSON output",
        stderr: diagnostic.slice(0, 2000),
      };
    }
    return {
      ok: true,
      exitCode: 0,
      payload,
      error: "",
      stderr: diagnostic ? diagnostic.slice(0, 2000) : "",
    };
  }
}
