// Shared helpers for the scripts in this folder.
// Zero dependencies — uses only Node built-ins.

import { spawn } from "node:child_process";
import { readFile, writeFile } from "node:fs/promises";
import { existsSync } from "node:fs";
import { createInterface } from "node:readline/promises";
import { stdin, stdout } from "node:process";
import { fileURLToPath } from "node:url";
import { dirname, resolve } from "node:path";

const here = dirname(fileURLToPath(import.meta.url));
export const ROOT = resolve(here, "..");

const useColor = process.stdout.isTTY && !process.env.NO_COLOR;
const wrap = (open, close) => (s) => (useColor ? `\x1b[${open}m${s}\x1b[${close}m` : String(s));
export const c = {
  bold: wrap(1, 22),
  dim: wrap(2, 22),
  red: wrap(31, 39),
  green: wrap(32, 39),
  yellow: wrap(33, 39),
  blue: wrap(34, 39),
  cyan: wrap(36, 39),
  gray: wrap(90, 39),
};

export const log = {
  info: (msg) => console.log(`${c.cyan(">")} ${msg}`),
  ok: (msg) => console.log(`${c.green("v")} ${msg}`),
  warn: (msg) => console.log(`${c.yellow("!")} ${msg}`),
  fail: (msg) => console.error(`${c.red("x")} ${msg}`),
  step: (msg) => console.log(`\n${c.bold(c.blue("->"))} ${c.bold(msg)}`),
  hr: () => console.log(c.gray("-".repeat(60))),
};

// On Windows, Node concatenates an args array into a cmd.exe command line without
// quoting, letting the shell re-split tokens that contain spaces. Build a single
// properly-quoted string instead, which also eliminates the DEP0190 warning (which
// fires only when a non-empty args array is combined with shell: true).
function quoteForCmd(arg) {
  const s = String(arg);
  if (s.length === 0) return '""';
  if (/[\s"&|<>^()%!]/.test(s)) {
    return '"' + s.replace(/"/g, '""') + '"';
  }
  return s;
}

export function run(cmd, args, opts = {}) {
  const { silent = false, cwd = ROOT, env = process.env, allowFail = false } = opts;
  const isWin = process.platform === "win32";
  const spawnCmd = isWin ? [cmd, ...args].map(quoteForCmd).join(" ") : cmd;
  const spawnArgs = isWin ? [] : args;
  return new Promise((resolveCmd, rejectCmd) => {
    const child = spawn(spawnCmd, spawnArgs, {
      cwd,
      env,
      stdio: silent ? "pipe" : "inherit",
      shell: isWin,
    });
    let stdoutBuf = "";
    let stderrBuf = "";
    if (silent) {
      child.stdout?.on("data", (d) => (stdoutBuf += d.toString()));
      child.stderr?.on("data", (d) => (stderrBuf += d.toString()));
    }
    child.on("close", (code) => {
      if (code === 0 || allowFail) {
        resolveCmd({ code, stdout: stdoutBuf, stderr: stderrBuf });
      } else {
        const err = new Error(`Command failed (${code}): ${cmd} ${args.join(" ")}`);
        err.code = code;
        err.stdout = stdoutBuf;
        err.stderr = stderrBuf;
        rejectCmd(err);
      }
    });
    child.on("error", rejectCmd);
  });
}

export const git = {
  capture: async (...args) => (await run("git", args, { silent: true })).stdout.trim(),
  status: () => git.capture("status", "--porcelain"),
  branch: () => git.capture("rev-parse", "--abbrev-ref", "HEAD"),
  remote: () => git.capture("remote", "get-url", "origin"),
  isClean: async () => (await git.status()) === "",
  fetch: () => run("git", ["fetch", "origin", "--prune"]),
  push: (...args) => run("git", ["push", ...args]),
  ahead: async (a, b) => (await git.capture("rev-list", "--count", `${b}..${a}`)) | 0,
  behind: async (a, b) => (await git.capture("rev-list", "--count", `${a}..${b}`)) | 0,
};

let pkgCache;
export async function readPkg() {
  if (pkgCache) return pkgCache;
  const text = await readFile(resolve(ROOT, "package.json"), "utf8");
  pkgCache = { json: JSON.parse(text), text };
  return pkgCache;
}

// npm itself writes the version, so package.json and both version fields of
// package-lock.json stay in step. No commit and no tag: release:tag creates the
// tag, on main. --allow-same-version makes a repeated run harmless.
export async function setPackageVersion(version, cwd = ROOT) {
  await run("npm", ["version", version, "--no-git-tag-version", "--allow-same-version"], {
    cwd,
    silent: true,
  });
  pkgCache = undefined;
}

export async function readChangelog() {
  const path = resolve(ROOT, "CHANGELOG.md");
  if (!existsSync(path)) return null;
  return readFile(path, "utf8");
}

export async function writeChangelog(content) {
  await writeFile(resolve(ROOT, "CHANGELOG.md"), content, "utf8");
}

export function changelogStub(version, title, date) {
  return `## v${version} - ${title} (${date})\n\n_(fill in the changelog body before merging)_`;
}

// Put the stub directly under the `# Changelog` title, which is added when it is
// missing, with exactly one blank line on each side (format:check rejects more).
export function insertChangelogStub(changelog, stub) {
  const title = /^# Changelog[ \t]*$/m.exec(changelog);
  const titleEnd = title ? title.index + title[0].length : 0;
  const head = title ? changelog.slice(0, titleEnd) : "# Changelog";
  const rest = changelog.slice(titleEnd).replace(/^\s*\n/, "");
  return `${head}\n\n${stub}\n${rest && `\n${rest}`}`;
}

// Ctrl+C, Ctrl+D and a script without a terminal close the input without an answer.
// The pending question would then never settle, and Node would end the half-finished
// script with exit code 0.
async function prompt(text) {
  const rl = createInterface({ input: stdin, output: stdout });
  const closed = new Promise((_, reject) => {
    rl.once("close", () => reject(new Error("No answer: the input was closed.")));
  });
  try {
    return (await Promise.race([rl.question(text), closed])).trim();
  } finally {
    rl.close();
  }
}

const SKIP_PROMPTS = process.argv.includes("--yes") || process.argv.includes("-y");
export async function confirm(question, defaultYes = true) {
  if (SKIP_PROMPTS) return true;
  const hint = defaultYes ? "[Y/n]" : "[y/N]";
  const ans = (await prompt(`${c.cyan("?")} ${question} ${hint} `)).toLowerCase();
  if (!ans) return defaultYes;
  return ans === "y" || ans === "yes";
}

export async function ask(question, defaultValue = "") {
  if (SKIP_PROMPTS) return defaultValue;
  const hint = defaultValue ? c.dim(` (${defaultValue})`) : "";
  const ans = await prompt(`${c.cyan("?")} ${question}${hint} `);
  return ans || defaultValue;
}

export function bumpVersion(version, type) {
  const m = /^(\d+)\.(\d+)\.(\d+)/.exec(version);
  if (!m) throw new Error(`Invalid semver: ${version}`);
  const major = +m[1];
  const minor = +m[2];
  const patch = +m[3];
  switch (type) {
    case "major":
      return `${major + 1}.0.0`;
    case "minor":
      return `${major}.${minor + 1}.0`;
    case "patch":
      return `${major}.${minor}.${patch + 1}`;
    default:
      throw new Error(`Unknown bump type: ${type}`);
  }
}

export function today() {
  const d = new Date();
  const yyyy = d.getUTCFullYear();
  const mm = String(d.getUTCMonth() + 1).padStart(2, "0");
  const dd = String(d.getUTCDate()).padStart(2, "0");
  return `${yyyy}-${mm}-${dd}`;
}

// Escape every RegExp metacharacter so an arbitrary string can be safely
// interpolated into a `new RegExp(...)` source. Partial escapes (e.g. only `.`)
// trip CodeQL's incomplete-sanitization rule even when input is constrained.
export function escapeRegex(s) {
  return String(s).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

export function usage(text, exitCode = 0) {
  console.log(text.trim());
  process.exit(exitCode);
}

// An exit code is one byte: 256 would wrap to 0, which means success. An error of
// a command that cannot start has a string code such as "ENOENT" instead.
function exitCodeFor(err) {
  return Number.isInteger(err.code) && err.code >= 1 && err.code <= 255 ? err.code : 1;
}

export function main(fn) {
  fn().catch((err) => {
    log.fail(err.message || String(err));
    // A silent command showed none of its output: say why it failed.
    const reason = String(err.stderr ?? "").trim();
    if (reason) console.error(reason);
    if (process.env.DEBUG) console.error(err.stack);
    process.exit(exitCodeFor(err));
  });
}
