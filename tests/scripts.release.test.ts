import { spawnSync } from "node:child_process";
import {
  copyFileSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";

// scripts/_lib.mjs is an ES module; Jest (ts-jest, CommonJS) runs it in a child
// process, as tests/scripts.run.test.ts does. The child imports a COPY in
// <temp>/project/scripts/: the module takes the folder above its own as the
// repository root, so a defect in setPackageVersion can never bump this repository.
const root = resolve(__dirname, "..");
let temp = "";
let project = "";

beforeEach(() => {
  temp = mkdtempSync(join(tmpdir(), "hppx-release-"));
  project = join(temp, "project");
  mkdirSync(join(project, "scripts"), { recursive: true });
  for (const name of ["_lib.mjs", "verify.mjs"]) {
    copyFileSync(join(root, "scripts", name), join(project, "scripts", name));
  }
});

afterEach(() => {
  rmSync(temp, { recursive: true, force: true });
});

interface Outcome {
  status: number | null;
  stdout: string;
  stderr: string;
}

/** Runs node in the temporary project and returns how the process ended. */
function runNode(args: string[], env: Record<string, string> = {}, input = ""): Outcome {
  const child = spawnSync(process.execPath, args, {
    cwd: project,
    encoding: "utf8",
    input,
    timeout: 120_000, // ends a hang; nothing is asserted about the duration
    env: {
      ...process.env,
      DEBUG: "",
      NODE_OPTIONS: "",
      GIT_CEILING_DIRECTORIES: temp,
      npm_config_cache: join(temp, "npm-cache"),
      npm_config_userconfig: join(temp, "npmrc"),
      npm_config_update_notifier: "false",
      // npm's defaults, so that no setting of the host can stand in for a missing flag.
      npm_config_git_tag_version: "true",
      npm_config_allow_same_version: "false",
      ...env,
    },
  });
  if (child.error) throw child.error;
  return { status: child.status, stdout: child.stdout, stderr: child.stderr };
}

/** Runs `body` in a child process with the library as `lib` and `input` on its standard input. */
function runChild(body: string, input = "", env: Record<string, string> = {}): Outcome {
  const libUrl = pathToFileURL(join(project, "scripts", "_lib.mjs")).href;
  const script = `import * as lib from ${JSON.stringify(libUrl)};\n${body}`;
  return runNode(["--input-type=module", "-e", script], env, input);
}

/** Evaluates the body of an async function in a child process and returns its result. */
function evaluate<T>(body: string): T {
  const child = runChild(
    `const result = await (async () => {\n${body}\n})();\nprocess.stdout.write(JSON.stringify(result));`,
  );
  expect(child).toEqual({ status: 0, stdout: expect.any(String), stderr: "" });
  return JSON.parse(child.stdout) as T;
}

const STUB = "## v1.3.0 - Next (2026-02-03)\n\n_(fill in the changelog body before merging)_";
const RELEASES = [
  "## v1.2.3 - Previous (2026-01-01)",
  "",
  "### Fixed",
  "",
  "- One.",
  "",
  "## v1.2.2 (Older heading style)",
  "",
  "- Two.",
  "",
].join("\n");

function insert(changelog: string, stub = STUB): string {
  return evaluate<string>(
    `return lib.insertChangelogStub(${JSON.stringify(changelog)}, ${JSON.stringify(stub)});`,
  );
}

describe("scripts/_lib.mjs: CHANGELOG stub of a new release", () => {
  // release-prepare.mjs finds a section by these patterns. The awk pattern in release.yml
  // leaves the dots of the version unescaped, so it accepts these headings as well.
  it.each([
    ["1.3.0", /^## v1\.3\.0( |$)/],
    ["1.3.0-beta.1", /^## v1\.3\.0-beta\.1( |$)/],
  ])(
    "writes the v%s heading with a hyphen, in the form the release workflow looks for",
    (version, sectionHeading) => {
      const stub = evaluate<string>(
        `return lib.changelogStub(${JSON.stringify(version)}, "Next", "2026-02-03");`,
      );
      expect(stub).toBe(
        `## v${version} - Next (2026-02-03)\n\n_(fill in the changelog body before merging)_`,
      );
      expect(stub).not.toContain("\u2014");
      expect(stub).toMatch(sectionHeading);
    },
  );

  it.each([
    ["no blank line", "# Changelog\n"],
    ["one blank line", "# Changelog\n\n"],
    ["three blank lines", "# Changelog\n\n\n\n"],
  ])(
    "goes above the previous release, one blank line on each side, when %s followed the title",
    (_name, title) => {
      expect(insert(title + RELEASES)).toBe(`# Changelog\n\n${STUB}\n\n${RELEASES}`);
    },
  );

  it("recognizes a title with blanks at its end, and adds no second one", () => {
    expect(insert(`# Changelog \t\n\n${RELEASES}`)).toBe(
      `# Changelog \t\n\n${STUB}\n\n${RELEASES}`,
    );
  });

  it("keeps text before and after the title, and the indentation of the line it lands above", () => {
    expect(insert("<!-- note -->\n\n# Changelog\n\n    indented\n\n" + RELEASES)).toBe(
      `<!-- note -->\n\n# Changelog\n\n${STUB}\n\n    indented\n\n${RELEASES}`,
    );
  });

  it.each([
    ["the file starts with a release", RELEASES],
    [
      "only prose and a lower heading mention it",
      `See # Changelog.\n\n## Changelog\n\n${RELEASES}`,
    ],
  ])("adds the missing title, and splits no existing section, when %s", (_name, changelog) => {
    expect(insert(changelog)).toBe(`# Changelog\n\n${STUB}\n\n${changelog}`);
  });

  it.each(["# Changelog", "# Changelog\n", "# Changelog\n\n"])(
    "ends with one newline when the file is only a title (%j)",
    (changelog) => {
      expect(insert(changelog)).toBe(`# Changelog\n\n${STUB}\n`);
    },
  );

  it("keeps replacement patterns in a release title literally", () => {
    const stub = evaluate<string>(
      `return lib.changelogStub("1.3.0", "Costs $& and $1 and $\`", "2026-02-03");`,
    );
    expect(stub.split("\n")[0]).toBe("## v1.3.0 - Costs $& and $1 and $` (2026-02-03)");
    expect(insert(`# Changelog\n\n${RELEASES}`, stub)).toBe(
      `# Changelog\n\n${stub}\n\n${RELEASES}`,
    );
  });

  it("produces a file that the format gate accepts", () => {
    const prettierUrl = pathToFileURL(require.resolve("prettier")).href;
    const results = evaluate<Record<string, boolean>>(`
      const { default: prettier } = await import(${JSON.stringify(prettierUrl)});
      const config = await prettier.resolveConfig(${JSON.stringify(join(root, "CHANGELOG.md"))});
      const check = (text) => prettier.check(text, { ...config, parser: "markdown" });
      const stub = lib.changelogStub("1.3.0", "Next", "2026-02-03");
      const releases = ${JSON.stringify(RELEASES)};
      const titled = lib.insertChangelogStub("# Changelog\\n\\n" + releases, stub);
      return {
        titled: await check(titled),
        untitled: await check(lib.insertChangelogStub(releases, stub)),
        titleOnly: await check(lib.insertChangelogStub("# Changelog\\n", stub)),
        extraBlankLine: await check(titled.replace("\\n\\n## v1.2.3", "\\n\\n\\n## v1.2.3")),
      };
    `);
    // The last one is what release:prepare used to write: the check must be able to fail.
    expect(results).toEqual({
      titled: true,
      untitled: true,
      titleOnly: true,
      extraBlankLine: false,
    });
  });
});

/** Manifests in npm's own layout. A dependency shares the old version number on purpose. */
function manifests(version: string): Record<"package.json" | "package-lock.json", string> {
  const toText = (value: unknown) => `${JSON.stringify(value, null, 2)}\n`;
  return {
    "package.json": toText({
      name: "sample",
      version,
      description: "was 1.2.3 once",
      type: "module",
      dependencies: { left: "1.2.3" },
    }),
    "package-lock.json": toText({
      name: "sample",
      version,
      lockfileVersion: 3,
      requires: true,
      packages: {
        "": { name: "sample", version, dependencies: { left: "1.2.3" } },
        "node_modules/left": {
          version: "1.2.3",
          resolved: "https://registry.npmjs.org/left/-/left-1.2.3.tgz",
          license: "MIT",
        },
      },
    }),
  };
}

function writeManifests(dir: string, version: string): void {
  mkdirSync(dir, { recursive: true });
  for (const [name, text] of Object.entries(manifests(version))) {
    writeFileSync(join(dir, name), text);
  }
}

function readManifests(dir: string): Record<string, string> {
  return {
    "package.json": readFileSync(join(dir, "package.json"), "utf8"),
    "package-lock.json": readFileSync(join(dir, "package-lock.json"), "utf8"),
  };
}

describe("scripts/_lib.mjs: setPackageVersion()", () => {
  let other = "";
  beforeEach(() => {
    other = join(temp, "other");
    writeManifests(project, "1.2.3");
    writeManifests(other, "1.2.3");
  });

  const setVersion = (version: string, dir: string) =>
    evaluate<{ message: string; code: unknown } | null>(`
      try { await lib.setPackageVersion(${JSON.stringify(version)}, ${JSON.stringify(dir)}); }
      catch (err) { return { message: err.message, code: err.code }; }
      return null;
    `);

  it("changes the three version fields in the given folder and nothing else, also when repeated", () => {
    for (let run = 1; run <= 2; run++) {
      expect(setVersion("9.9.9", other)).toBeNull();
      expect(readManifests(other)).toEqual(manifests("9.9.9"));
      expect(readdirSync(other).sort()).toEqual(["package-lock.json", "package.json"]);
      expect(readManifests(project)).toEqual(manifests("1.2.3"));
    }
  });

  it("bumps the repository root by default, and readPkg() then returns the new version", () => {
    const versions = evaluate<string[]>(`
      const before = (await lib.readPkg()).json.version;
      await lib.setPackageVersion("2.0.0");
      return [before, (await lib.readPkg()).json.version];
    `);
    expect(versions).toEqual(["1.2.3", "2.0.0"]);
    expect(readManifests(project)).toEqual(manifests("2.0.0"));
    expect(readManifests(other)).toEqual(manifests("1.2.3"));
  });

  it("never commits or tags: that is what release:tag is for", () => {
    // An empty .git folder is enough for npm to treat the folder as a repository:
    // with tagging on, it runs git here, which fails.
    mkdirSync(join(other, ".git"));
    expect(setVersion("2.0.0", other)).toBeNull();
    expect(readManifests(other)).toEqual(manifests("2.0.0"));
    expect(readdirSync(join(other, ".git"))).toEqual([]);
  });

  it("rejects an invalid version and leaves both files as they were", () => {
    expect(setVersion("not-a-version", other)).toEqual({
      message: expect.stringContaining("npm version not-a-version"),
      code: 1,
    });
    expect(readManifests(other)).toEqual(manifests("1.2.3"));
  });
});

describe("scripts/_lib.mjs: exit code of a failed script", () => {
  const failWith = (code: string) =>
    runChild(
      `lib.main(() => Promise.reject(Object.assign(new Error("boom"), { code: ${code} })));`,
    );

  it.each([1, 3, 255])("passes on the exit code %i of a failed command", (code) => {
    expect(failWith(String(code))).toEqual({ status: code, stdout: "", stderr: "x boom\n" });
  });

  // 0 means success, and so does 256, which wraps to 0; the others are no exit codes at all.
  it.each(['"ENOENT"', '"3"', "0", "256", "-1", "1.5", "null", "undefined"])(
    "exits with 1 and prints only the original message when the error's code is %s",
    (code) => {
      expect(failWith(code)).toEqual({ status: 1, stdout: "", stderr: "x boom\n" });
    },
  );

  it("fails with one line that names the command when a command does not exist", () => {
    const child = runChild(
      `lib.main(() => lib.run("hppx-no-such-command", ["--flag"], { silent: true }));`,
    );
    expect(child.status).toBe(1);
    expect(child.stderr).toMatch(/^x .*hppx-no-such-command.*\n$/);
  });

  // A silent command shows none of its output, so main() has to pass on why it failed.
  it.each([
    ["with what it wrote to stderr", "\nreason 1\n  reason 2\n\n", "reason 1\n  reason 2\n"],
    ["and adds no empty line when it wrote nothing", "", ""],
    ["and adds no empty line when it wrote only line breaks", "\n\n", ""],
  ])("names the silent command that failed, %s", (_name, written, reason) => {
    // The text travels in the environment: as data, it needs no quoting inside the code.
    const code = "process.stderr.write(process.env.WRITTEN); process.exitCode = 3";
    const child = runChild(
      `lib.main(() => lib.run(process.execPath, ["-e", "${code}"], { silent: true }));`,
      "",
      { WRITTEN: written },
    );
    expect(child).toEqual({
      status: 3,
      stdout: "",
      stderr: `x Command failed (3): ${process.execPath} -e ${code}\n${reason}`,
    });
  });

  it("names the command when npm cannot start under `npm run verify`", () => {
    const empty = join(temp, "empty");
    mkdirSync(empty);
    const child = runNode([join(project, "scripts", "verify.mjs"), "--only", "lint"], {
      PATH: empty,
      Path: empty,
    });
    expect(child.status).toBe(1);
    expect(child.stdout).not.toContain("All checks passed");
    expect(child.stderr).toContain("npm");
  });

  it("prints the usage with exit code 0 on request and with 1 after a wrong call", () => {
    expect(runChild(`lib.usage("\\nHelp\\n");`)).toEqual({
      status: 0,
      stdout: "Help\n",
      stderr: "",
    });
    expect(runChild(`lib.usage("\\nHelp\\n", 1);`)).toEqual({
      status: 1,
      stdout: "Help\n",
      stderr: "",
    });
  });
});

describe("scripts/_lib.mjs: prompts", () => {
  const CONFIRM = 'lib.confirm("Push?")';
  const CONFIRM_NO = 'lib.confirm("Push?", false)';
  const ASK = 'lib.ask("Title?", "Release")';
  const PROMPT: Record<string, string> = {
    [CONFIRM]: "? Push? [Y/n] ",
    [CONFIRM_NO]: "? Push? [y/N] ",
    [ASK]: "? Title? (Release) ",
  };

  it.each([
    [CONFIRM, ""],
    [CONFIRM, "yes"], // typed, but never sent with Enter
    [ASK, ""],
  ])("%s fails when the input closes after %j, instead of ending as a success", (call, input) => {
    const child = runChild(
      `lib.main(async () => { await ${call}; console.log("went on"); });`,
      input,
    );
    expect(child).toEqual({
      status: 1,
      stdout: PROMPT[call],
      stderr: "x No answer: the input was closed.\n",
    });
  });

  it("fails at the second question when the input closed after the first answer", () => {
    // release-prepare.mjs asks twice: for the title, then before the push.
    const child = runChild(
      `lib.main(async () => { console.log("\\n" + (await ${ASK})); await ${CONFIRM}; console.log("pushed"); });`,
      "Next\n",
    );
    expect(child).toEqual({
      status: 1,
      stdout: `${PROMPT[ASK]}\nNext\n${PROMPT[CONFIRM]}`,
      stderr: "x No answer: the input was closed.\n",
    });
  });

  it.each([
    [CONFIRM, "\n", true],
    [CONFIRM, "n\n", false],
    [CONFIRM_NO, "\n", false],
    [CONFIRM_NO, "y\n", true],
    [CONFIRM, "YES\n", true],
    [ASK, "\n", "Release"],
    [ASK, "  Safer callbacks \n", "Safer callbacks"],
  ])("%s with the input %j returns %j", (call, input, answer) => {
    const child = runChild(
      `lib.main(async () => { console.log("\\n" + JSON.stringify(await ${call})); });`,
      input,
    );
    expect(child).toEqual({
      status: 0,
      stdout: `${PROMPT[call]}\n${JSON.stringify(answer)}\n`,
      stderr: "",
    });
  });
});
