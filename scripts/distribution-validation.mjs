#!/usr/bin/env node
import { execFileSync, spawnSync } from "node:child_process";
import { lstat, mkdtemp, readFile, readdir, realpath, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join, relative, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { parseArgs } from "node:util";

const NAMES = new Set(["endpoint", "private-runner", "private-deployment", "api", "examples", "plugins", "capobara", "borg", "witness", "ts-rs", "corpus", "guardrails"]);
const SHA = /^[0-9a-f]{40}$/;
const HEX = /^[0-9a-f]{64}$/;
// `toolDigest` is the one provenance field with two legitimate shapes. Node
// hashes the contents of its own TOOL_INPUTS script list, giving a 64-hex
// SHA-256; Capobara embeds the git tree id of `rust/tools/capobara`, giving a
// 40-hex object name. Both are valid "the tool that ran this matches the tool
// committed at this revision" proofs, and the Rust side's
// `git::is_tree_id_or_digest` accepts both widths for exactly this reason --
// this predicate is its twin and must stay in step with it. A receipt written
// by either implementation has to validate here, or a clone of
// `dx-corp/capobara` fails `invalid provenance toolDigest` against a
// perfectly correct tree.
const TOOL_DIGEST = /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/;
const PROTO = ["deixicpublic/v1/sdk.proto"];
const SKILLS = [
  "doc-coauthoring", "frontend-design", "incident-triage", "install-code-review", "mcp-builder",
  "openai-agent-browser-verify", "pr-review", "release-verification", "security-review", "skill-creator",
  "webapp-testing",
].sort();

function requireValue(condition, reason) { if (!condition) throw new Error(reason); }
function exactKeys(value, expected, label) {
  requireValue(value && typeof value === "object" && !Array.isArray(value), `${label} must be an object`);
  requireValue(JSON.stringify(Object.keys(value).sort()) === JSON.stringify([...expected].sort()), `${label} has unexpected or missing keys`);
}
function run(command, args, cwd, env = {}) {
  return execFileSync(command, args, {
    cwd, env: { ...process.env, ...env }, encoding: "utf8", timeout: 300000, maxBuffer: 64 * 1024 * 1024,
  });
}

export async function treeFiles(root) {
  const files = [];
  async function visit(directory) {
    for (const entry of await readdir(directory, { withFileTypes: true })) {
      const path = join(directory, entry.name);
      requireValue(!entry.isSymbolicLink(), `symlinks are forbidden: ${relative(root, path)}`);
      if (entry.isDirectory()) await visit(path);
      else if (entry.isFile()) files.push(relative(root, path).split("\\").join("/"));
      else throw new Error(`special files are forbidden: ${relative(root, path)}`);
    }
  }
  await visit(root);
  return files.sort();
}

export async function validateSafeTree(name, root) {
  const files = await treeFiles(root);
  requireValue(files.includes("LICENSE"), "projected source license is missing");
  const forbidden = [
    /(^|\/)AGENTS\.md$/, /(^|\/)\.env(?:\.|$)/, /(^|\/)(?:id_rsa|id_ed25519|gha-creds-[^/]+\.json)$/,
    /(^|\/)tools\/session-history(?:\/|$)/, /(^|\/)config\/maestro-product-template(?:\/|$)/,
  ];
  for (const path of files) {
    for (const pattern of forbidden) requireValue(!pattern.test(path), `forbidden public path: ${path}`);
    if (path.startsWith(".agents/")) requireValue(name === "plugins" && path === ".agents/plugins/marketplace.json", `forbidden .agents path: ${path}`);
    if (/\.(?:json|ya?ml|toml|md|mjs|js|ts|py|rs|sh|proto|swift|plist)$/i.test(path)) {
      const bytes = await readFile(join(root, path));
      if (bytes.length <= 8 * 1024 * 1024) {
        const text = bytes.toString("utf8");
        requireValue(!/^-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/m.test(text), `private key found: ${path}`);
        requireValue(!/(?:ghp|github_pat)_[A-Za-z0-9_]{20,}/.test(text), `GitHub token found: ${path}`);
      }
    }
  }
  return files;
}

export async function validateApiDocLinks(root, files) {
  for (const file of files.filter(path => path.endsWith(".md"))) {
    const source = await readFile(join(root, file), "utf8");
    const links = [...source.matchAll(/\]\(([^\s)]+)(?:\s+"[^"]*")?\)/g)]
      .map(match => ({ target: match[1], base: dirname(join(root, file)) }));
    const sourcePaths = [...source.matchAll(/(?<![A-Za-z0-9_./-])(?:sdk\/deixic|contracts|proto)\/[A-Za-z0-9_./-]+/g)]
      .map(match => ({ target: match[0], base: root }));
    for (const { target, base } of [...links, ...sourcePaths]) {
      if (/^(?:[a-z][a-z0-9+.-]*:|\/|#)/i.test(target)) continue;
      const pathname = decodeURIComponent(target.split(/[?#]/, 1)[0]);
      const resolved = resolve(base, pathname);
      const path = relative(root, resolved).split("\\").join("/");
      requireValue(path && !path.startsWith("../") && path !== ".." && files.includes(path),
        `broken API documentation link: ${file} -> ${target}`);
    }
  }
}

export async function validateProvenance(name, root) {
  const provenance = JSON.parse(await readFile(join(root, ".repository-projection.json"), "utf8"));
  exactKeys(provenance, [
    "schemaVersion", "projection", "projectionSchemaVersion", "sourceRepository", "sourceSha",
    "destinationRepository", "priorProjectedBase", "definitionDigest", "toolDigest", "contentDigest",
    "publicationEligible",
  ], "projection provenance");
  requireValue(provenance.schemaVersion === 1 && provenance.projectionSchemaVersion === 1, "unsupported provenance schema");
  requireValue(provenance.projection === name && provenance.sourceRepository === "dx-corp/mono"
    && provenance.destinationRepository === `dx-corp/${name}`, "projection provenance identity mismatch");
  requireValue(SHA.test(provenance.sourceSha) && SHA.test(provenance.priorProjectedBase), "projection SHAs are invalid");
  for (const key of ["definitionDigest", "contentDigest"]) requireValue(HEX.test(provenance[key]), `invalid provenance ${key}`);
  requireValue(TOOL_DIGEST.test(provenance.toolDigest), "invalid provenance toolDigest");
  requireValue(typeof provenance.publicationEligible === "boolean", "invalid publication eligibility");
  return provenance;
}

export function validateEndpointWorkspace(metadata) {
  const expected = new Set(["merlin", "merlin-common", "deixic-wsl-plugin"]);
  const names = metadata.packages.map(pkg => pkg.name);
  requireValue(
    metadata.workspace_members.length === expected.size && names.length === expected.size
      && new Set(names).size === expected.size && names.every(name => expected.has(name)),
    "endpoint Cargo workspace closure changed",
  );
}

async function validateEndpoint(root, files) {
  for (const required of ["Cargo.toml", "Cargo.lock", "merlin/Cargo.toml", "merlin-common/Cargo.toml",
    "merlin-ebpf/Cargo.toml", "packaging/linux/test-packaging.sh", "rules/block-demo.yaml",
    "packs/sigma-linux.yaml", "macos/Package.swift", "collection-manifest.d/settings.toml",
    "collection-manifest.d/ai_locations.toml", "windows/wsl-plugin/Cargo.toml"]) {
    requireValue(files.includes(required), `endpoint is missing ${required}`);
  }
  for (const path of files) requireValue(!/^(?:server|admin-ui|tools)(?:\/|$)|^Dockerfile$|^macos\/docs\//.test(path), `endpoint contains an internal surface: ${path}`);
  const metadata = JSON.parse(run("cargo", ["metadata", "--no-deps", "--locked", "--format-version", "1"], root));
  validateEndpointWorkspace(metadata);
  const ebpf = await readFile(join(root, "merlin-ebpf", "Cargo.toml"), "utf8");
  requireValue(/merlin-common\s*=\s*\{\s*path\s*=\s*"\.\.\/merlin-common"\s*\}/.test(ebpf), "endpoint eBPF path closure changed");
  run("cargo", ["test", "--locked", "-p", "merlin-common"], root);
  if (process.platform === "linux") run("sh", ["packaging/linux/test-packaging.sh"], root);
  else {
    for (const script of ["build-package.sh", "install.sh", "merlin-launcher.sh", "test-packaging.sh", "uninstall.sh"]) {
      run("sh", ["-n", `packaging/linux/${script}`], root);
    }
    run("python3", ["packaging/linux/release-attestation.py", "--help"], root);
  }
}

async function validateRunner(root, files) {
  for (const required of ["render.mjs", "runner-host-contract.json", "verify-image.sh", "examples/profile.json", "tests/render.test.mjs"]) requireValue(files.includes(required), `private runner is missing ${required}`);
  run("node", ["--test", "tests/render.test.mjs"], root);
  run("node", ["render.mjs", "--profile", "examples/profile.json"], root);
  run("sh", ["-n", "verify-image.sh"], root);
}

async function validateDeployment(root, files) {
  for (const required of ["verify-bundle.mjs", "import-bundle.mjs", "validate-charts.mjs", "tests/bundle.test.mjs"]) requireValue(files.includes(required), `private deployment is missing ${required}`);
  run("node", ["validate-charts.mjs"], root);
  run("node", ["--test", "tests/bundle.test.mjs"], root);
}

async function validateApi(root, files) {
  await validateApiDocLinks(root, files);
  requireValue(files.includes("scripts/contracts/normalize-openapi-generated.py"), "API OpenAPI normalizer is missing");
  const actualProto = files.filter(path => path.startsWith("proto/") && path.endsWith(".proto")).map(path => path.slice(6)).sort();
  requireValue(JSON.stringify(actualProto) === JSON.stringify(PROTO), "API protobuf allowlist differs from the public SDK closure");
  const expectedOpenapi = PROTO.map(path => path.replace(/\.proto$/, ".openapi.yaml"));
  const actualOpenapi = files.filter(path => path.startsWith("openapi/") && path.endsWith(".openapi.yaml")).map(path => path.slice(8)).sort();
  requireValue(JSON.stringify(actualOpenapi) === JSON.stringify(expectedOpenapi), "API OpenAPI allowlist differs from the protobuf closure");
  const projectedOpenapi = new Map(await Promise.all(expectedOpenapi.map(async path =>
    [path, await readFile(join(root, "openapi", path))]
  )));
  for (const path of actualProto) {
    const text = await readFile(join(root, "proto", path), "utf8");
    for (const match of text.matchAll(/^import\s+"([^"]+)";/gm)) {
      const imported = match[1];
      if (imported.startsWith("google/") || imported === "buf/validate/validate.proto") continue;
      requireValue(PROTO.includes(imported), `unresolved local protobuf import: ${path} -> ${imported}`);
    }
  }
  const surface = JSON.parse(await readFile(join(root, "contracts", "public-surface.json"), "utf8"));
  requireValue(surface.service === "deixicpublic.v1.DeixicPublicService" && surface.operations?.length === 9, "Deixic public facade contract changed");
  const rpcs = surface.operations.map(item => item.rpc).sort();
  requireValue(new Set(rpcs).size === 9 && surface.operations.filter(item => item.kind === "mutation").every(item => item.requiresIdempotencyKey), "Deixic public operations are invalid");
  const generation = await readFile(join(root, "buf.gen.yaml"), "utf8");
  requireValue(generation.includes("sudorandom-connect-openapi:v0.19.1") && !generation.includes("./scripts/"), "public codegen config is not pinned or is private");
  run("buf", ["build"], root);
  run("buf", ["lint"], root);
  const generatedRoot = await mkdtemp(join(tmpdir(), "api-openapi-validation-"));
  try {
    run("buf", ["generate", "--output", generatedRoot], root);
    const generatedOpenapiRoot = join(generatedRoot, "openapi");
    run("python3", ["scripts/contracts/normalize-openapi-generated.py", generatedOpenapiRoot], root);
    const generatedOpenapi = await treeFiles(generatedOpenapiRoot);
    requireValue(JSON.stringify(generatedOpenapi) === JSON.stringify(expectedOpenapi), "Buf generation output differs from the public API closure");
    for (const path of expectedOpenapi) {
      const generated = await readFile(join(generatedOpenapiRoot, path));
      requireValue(generated.equals(projectedOpenapi.get(path)), `projected OpenAPI is stale: ${path}`);
    }
  } finally {
    await rm(generatedRoot, { recursive: true, force: true });
  }
}

async function validateExamples(root, files) {
  for (const required of ["examples/account-brief.mjs", "examples/account-brief-result.mjs",
    "python/deixic_examples/account_brief.py", "python/deixic_examples/account_brief_result.py",
    "test/account-brief-result.test.mjs", "test/test_python_result.py"]) requireValue(files.includes(required), `examples is missing ${required}`);
  const pkg = JSON.parse(await readFile(join(root, "package.json"), "utf8"));
  requireValue(pkg.private === true && !pkg.dependencies, "examples package must not claim an unavailable registry dependency");
  const versions = JSON.parse(await readFile(join(root, "sdk-versions.json"), "utf8"));
  exactKeys(versions, ["typescript", "python"], "example SDK versions");
  exactKeys(versions.typescript, ["package", "version"], "example TypeScript SDK version");
  exactKeys(versions.python, ["package", "version"], "example Python SDK version");
  const exactVersion = /^(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;
  requireValue(versions.typescript.package === "@evalops/deixic-sdk" && exactVersion.test(versions.typescript.version)
    && versions.python.package === "deixic-sdk" && exactVersion.test(versions.python.version), "example SDK versions are not exact pins");
  run("node", ["--test", "test/account-brief-result.test.mjs"], root);
  run("node", ["--check", "examples/account-brief.mjs"], root);
  run("python3", ["-m", "unittest", "discover", "-s", "test", "-p", "test_*.py"], root, { PYTHONDONTWRITEBYTECODE: "1" });
  run("python3", ["-c", "import ast,pathlib; [ast.parse(p.read_text(), filename=str(p)) for p in pathlib.Path('python').rglob('*.py')]"], root, { PYTHONDONTWRITEBYTECODE: "1" });
  const nodePackage = process.env.DEIXIC_EXAMPLES_NODE_PACKAGE;
  const pythonWheel = process.env.DEIXIC_EXAMPLES_PYTHON_WHEEL;
  requireValue(nodePackage && pythonWheel, "examples validation requires exact SDK package artifacts from the Mono SDK projections");
  requireValue((await lstat(nodePackage)).isFile() && nodePackage.endsWith(".tgz"), "invalid Deixic Node package artifact");
  requireValue((await lstat(pythonWheel)).isFile() && pythonWheel.endsWith(".whl"), "invalid Deixic Python wheel artifact");
  run("npm", ["install", "--ignore-scripts", "--no-audit", "--no-fund", "--no-save", "--package-lock=false", nodePackage], root);
  run("node", ["--input-type=module", "-e",
    `import { readFile } from "node:fs/promises"; const p=JSON.parse(await readFile("node_modules/@evalops/deixic-sdk/package.json")); if(p.version!==${JSON.stringify(versions.typescript.version)}) process.exit(1);`], root);
  const cleanEnvironment = { ...process.env };
  for (const key of ["DEIXIC_API_KEY", "DEIXIC_ORGANIZATION_ID", "DEIXIC_WORKSPACE_ID", "DEIXIC_BASE_URL"])
    delete cleanEnvironment[key];
  const nodeCheck = spawnSync("node", ["examples/account-brief.mjs", "check"], {
    cwd: root, env: cleanEnvironment, encoding: "utf8", timeout: 30000,
  });
  requireValue(nodeCheck.status === 1, "TypeScript example no-credential check did not fail closed");
  const nodeResult = JSON.parse(nodeCheck.stdout);
  requireValue(nodeResult.status === "error" && nodeResult.kind === "configuration", "TypeScript example returned an unexpected check result");
  const virtualEnvironment = join(root, ".example-validation-venv");
  run("python3", ["-m", "venv", virtualEnvironment], root);
  const installedPython = join(virtualEnvironment, process.platform === "win32" ? "Scripts/python.exe" : "bin/python");
  run(installedPython, ["-m", "pip", "install", "--disable-pip-version-check", pythonWheel], root);
  run(installedPython, ["-c", `import importlib.metadata as m; assert m.version("deixic-sdk") == ${JSON.stringify(versions.python.version)}`], root);
  const pythonCheck = spawnSync(installedPython, ["-m", "python.deixic_examples.account_brief", "check"], {
    cwd: root, env: { ...cleanEnvironment, PYTHONDONTWRITEBYTECODE: "1", PYTHONPATH: root }, encoding: "utf8", timeout: 30000,
  });
  requireValue(pythonCheck.status === 1, "Python example no-credential check did not fail closed");
  const pythonResult = JSON.parse(pythonCheck.stdout);
  requireValue(pythonResult.status === "error" && pythonResult.kind === "configuration", "Python example returned an unexpected check result");
}

// The `deixic` package is one directory read by three clients. Each client
// has its own manifest; all of them must name the same plugin, the same
// version and the same single tokenless server, so a release cannot ship a
// Cursor or ChatGPT entry that points somewhere the Claude entry does not.
const WORKSPACE_PLUGIN = "deixic";
const WORKSPACE_MCP_URL = "https://app.deixic.com/mcp/workspace";
const LISTING_URL = /^https:\/\/www\.deixic\.com\/[a-z][a-z/-]*$/;

async function validateWorkspacePluginClients(root, files, claudeManifest) {
  const pluginRoot = join(root, "plugins", WORKSPACE_PLUGIN);
  const prefix = `plugins/${WORKSPACE_PLUGIN}/`;
  const json = async path => JSON.parse(await readFile(join(pluginRoot, path), "utf8"));
  const packaged = path => typeof path === "string" && !path.includes("..")
    && files.includes(prefix + path.replace(/^\.\//, ""));
  // One server file, the name Claude requires; Cursor and ChatGPT name it.
  requireValue(JSON.stringify((await json(".mcp.json")).mcpServers)
    === JSON.stringify({ [WORKSPACE_PLUGIN]: { type: "http", url: WORKSPACE_MCP_URL } })
    && !files.includes(`${prefix}mcp.json`), "workspace plugin clients do not share one tokenless MCP server");
  const cursor = await json(".cursor-plugin/plugin.json");
  const codex = await json(".codex-plugin/plugin.json");
  for (const manifest of [cursor, codex]) {
    requireValue(manifest.name === claudeManifest.name && manifest.version === claudeManifest.version
      && manifest.license === claudeManifest.license && manifest.mcpServers === "./.mcp.json"
      && manifest.skills === "./skills/", "workspace plugin manifests disagree");
  }
  requireValue(cursor.commands === "./commands/" && packaged(cursor.logo), "Cursor plugin manifest is invalid");
  const listing = codex.interface ?? {};
  requireValue(typeof listing.displayName === "string" && listing.displayName.length > 0 && listing.displayName.length <= 30
    && typeof listing.longDescription === "string" && listing.longDescription.length > 0
    && listing.longDescription.length <= 4000 && typeof listing.category === "string" && listing.category.length > 0
    && packaged(listing.logo), "ChatGPT plugin listing is invalid");
  for (const url of [listing.websiteURL, listing.privacyPolicyURL, listing.termsOfServiceURL,
    claudeManifest.documentationUrl, claudeManifest.privacyPolicyUrl, claudeManifest.termsOfServiceUrl]) {
    requireValue(url === "https://www.deixic.com" || LISTING_URL.test(url ?? ""), "workspace plugin listing URL is invalid");
  }
  requireValue(packaged(claudeManifest.icon) && files.includes(`${prefix}README.md`), "workspace plugin listing files are missing");
  const cursorCatalog = JSON.parse(await readFile(join(root, ".cursor-plugin", "marketplace.json"), "utf8"));
  requireValue(cursorCatalog.name === "deixic" && typeof cursorCatalog.owner?.name === "string"
    && cursorCatalog.plugins?.length === 1 && cursorCatalog.plugins[0].name === WORKSPACE_PLUGIN
    && cursorCatalog.plugins[0].source === `plugins/${WORKSPACE_PLUGIN}`, "Cursor marketplace is invalid");
}

async function validatePlugins(root, files) {
  const catalog = JSON.parse(await readFile(join(root, ".agents", "plugins", "marketplace.json"), "utf8"));
  exactKeys(catalog, ["name", "interface", "plugins"], "marketplace");
  requireValue(catalog.name === "deixic" && catalog.interface?.displayName === "Deixic"
    && Array.isArray(catalog.plugins) && catalog.plugins.length > 0, "invalid marketplace identity");
  const pluginNames = new Set();
  for (const entry of catalog.plugins) {
    exactKeys(entry, ["name", "source", "policy", "category"], "marketplace plugin");
    requireValue(typeof entry.name === "string" && /^[a-z][a-z0-9-]*$/.test(entry.name)
      && !pluginNames.has(entry.name), "invalid or duplicate marketplace plugin name");
    pluginNames.add(entry.name);
    exactKeys(entry.source, ["source", "path"], "marketplace source");
    requireValue(entry.source.source === "local" && entry.source.path === `./plugins/${entry.name}`,
      "marketplace source is invalid");
    requireValue(entry.policy?.installation === "AVAILABLE" && entry.policy?.authentication === "ON_INSTALL"
      && Object.keys(entry.policy).length === 2 && typeof entry.category === "string" && entry.category.length > 0,
      "marketplace policy is invalid");
    const pluginRoot = join(root, "plugins", entry.name);
    const manifest = JSON.parse(await readFile(join(pluginRoot, ".codex-plugin", "plugin.json"), "utf8"));
    requireValue(manifest.name === entry.name && /^\d+\.\d+\.\d+$/.test(manifest.version)
      && manifest.skills === "./skills/" && typeof manifest.license === "string" && manifest.license.length > 0,
      "plugin manifest is invalid");
    requireValue(Array.isArray(manifest.interface?.defaultPrompt) && manifest.interface.defaultPrompt.length <= 3
      && manifest.interface.defaultPrompt.every(item => typeof item === "string" && item.length <= 128),
      "plugin starter prompts are invalid");
    const skillDirectories = (await readdir(join(pluginRoot, "skills"), { withFileTypes: true }))
      .filter(value => value.isDirectory()).map(value => value.name).sort();
    requireValue(skillDirectories.length > 0, "plugin has no skills");
    if (entry.name === "deixic-code-skills") {
      requireValue(entry.category === "Developer Tools" && manifest.license === "BUSL-1.1", "code plugin metadata changed");
      requireValue(JSON.stringify(skillDirectories) === JSON.stringify(SKILLS), "plugin skill allowlist changed");
    } else if (entry.name === WORKSPACE_PLUGIN) {
      // The one package that connects to a service. Its server entry is
      // checked below, once, for every client's manifest.
      requireValue(manifest.mcpServers === "./.mcp.json", "workspace plugin does not name its MCP server file");
    } else {
      const native = JSON.parse(await readFile(join(pluginRoot, ".plugin", "plugin.json"), "utf8"));
      exactKeys(native, ["name", "version", "description", "skills"], "native skill-only manifest");
      requireValue(native.name === manifest.name && native.version === manifest.version
        && native.skills === "./skills/" && typeof native.description === "string" && native.description.length > 0,
        "native plugin manifest is invalid");
      const topLevel = await readdir(pluginRoot);
      requireValue(topLevel.every(path => ["LICENSE", ".plugin", ".codex-plugin", "skills"].includes(path)),
        "executable or undeclared plugin surface at package root");
      const prefix = `plugins/${entry.name}/`;
      for (const path of files.filter(value => value.startsWith(prefix))) {
        const suffix = path.slice(prefix.length);
        requireValue(suffix === "LICENSE" || suffix === ".plugin/plugin.json" || suffix === ".codex-plugin/plugin.json"
          || suffix.startsWith("skills/"), `executable or undeclared plugin surface: ${path}`);
      }
      const metadataKeys = new Set(["name", "version", "description", "author", "homepage", "repository", "license", "keywords", "skills", "interface"]);
      requireValue(Object.keys(manifest).every(key => metadataKeys.has(key)), "executable or unknown plugin declaration");
    }
    const declaredSkillNames = new Set();
    for (const skill of skillDirectories) {
      const text = await readFile(join(pluginRoot, "skills", skill, "SKILL.md"), "utf8");
      const declared = text.match(/^name:\s*([a-z][a-z0-9-]*)\s*$/m)?.[1];
      requireValue(text.startsWith("---\n") && declared && !declaredSkillNames.has(declared)
        && /^description:\s*\S/m.test(text), `invalid skill metadata: ${skill}`);
      declaredSkillNames.add(declared);
    }
    requireValue(files.includes(`plugins/${entry.name}/LICENSE`), "plugin license is missing");
  }
  requireValue(pluginNames.has("deixic-code-skills"), "existing code plugin is missing");
  const pluginDirectories = (await readdir(join(root, "plugins"), { withFileTypes: true }))
    .filter(value => value.isDirectory()).map(value => value.name).sort();
  requireValue(pluginNames.has(WORKSPACE_PLUGIN)
    && JSON.stringify(pluginDirectories) === JSON.stringify([...pluginNames].sort()), "uncataloged plugin directory");
  const claudeCatalog = JSON.parse(await readFile(join(root, ".claude-plugin", "marketplace.json"), "utf8"));
  requireValue(claudeCatalog.name === "deixic" && claudeCatalog.plugins?.length === 1
    && claudeCatalog.plugins[0].name === "deixic" && claudeCatalog.plugins[0].source === "./plugins/deixic", "Claude marketplace is invalid");
  const claudeManifest = JSON.parse(await readFile(join(root, "plugins", "deixic", ".claude-plugin", "plugin.json"), "utf8"));
  const claudeServers = JSON.parse(await readFile(join(root, "plugins", "deixic", ".mcp.json"), "utf8")).mcpServers;
  requireValue(claudeManifest.name === "deixic" && /^\d+\.\d+\.\d+$/.test(claudeManifest.version)
    && JSON.stringify(Object.keys(claudeServers)) === '["deixic"]' && claudeServers.deixic.type === "http"
    && claudeServers.deixic.url === "https://app.deixic.com/mcp/workspace" && !claudeServers.deixic.headers, "Claude plugin is invalid");
  requireValue(files.includes("plugins/deixic/LICENSE"), "Claude plugin license is missing");
  await validateWorkspacePluginClients(root, files, claudeManifest);
  for (const path of files) requireValue(!/(?:prompt-audit|session-history|product-kit)/i.test(path), `private plugin surface: ${path}`);
}

// `capobara` is admitted here like every other catalog entry: `validate.mjs`
// admits any name the catalog holds, and the `sync` job validates every
// prepared projection between Capobara's dry run and its real run, so a
// catalog entry with no validator here fails its publication on
// `unsupported distribution: capobara`.
//
// The compile proof for the projected crate lives in the crate's own
// `tests/standalone_build.rs`, which copies it out of the workspace and runs
// `cargo build --locked`. Repeating that here would add a full dependency
// build to every catalog verification, so this checks the standalone
// closure without compiling: the manifest, the crate-root lockfile and the
// single-package workspace that the projection has to produce, plus the
// internal surfaces it must not carry.
async function validateCapobara(root, files) {
  for (const required of ["Cargo.toml", "Cargo.lock", "README.md", "build.rs", "src/main.rs", "src/lib.rs"]) {
    requireValue(files.includes(required), `capobara is missing ${required}`);
  }
  for (const path of files) {
    requireValue(!/^scripts\//.test(path), `capobara contains an internal surface: ${path}`);
    requireValue(!/^tests\/fixtures\/definitions\//.test(path), `capobara contains an excluded fixture: ${path}`);
  }
  const manifest = await readFile(join(root, "Cargo.toml"), "utf8");
  requireValue(!/\bworkspace\s*=\s*true/.test(manifest), "capobara Cargo.toml still inherits from the Mono workspace");
  // Resolution must include dependencies here: with `--no-deps` nothing is
  // resolved, so `--locked` has nothing to compare and a stale lockfile
  // passes. With the full graph, `--locked` fails when the projected
  // crate-root lockfile does not match the projected manifest, which is the
  // failure this projection is most exposed to -- the standalone lockfile is
  // generated separately from the workspace one and can go stale without any
  // Mono build noticing.
  //
  // This resolves all 178 locked packages, so on a cold runner it fetches the
  // crates.io index and downloads every `.crate`. That is a network-dependent
  // step in the component's CI gate; the component already declares `rust` in
  // `ci.test.tools`, and nothing cheaper discriminates (see above).
  const metadata = JSON.parse(run("cargo", ["metadata", "--locked", "--format-version", "1"], root));
  requireValue(metadata.workspace_members.length === 1, "capobara standalone workspace gained a member");
  const member = metadata.packages.find(pkg => pkg.id === metadata.workspace_members[0]);
  requireValue(member?.name === "capobara", "capobara standalone workspace member is not the crate");
}

// `borg` is a self-projection of `rust/tools/borg`, like `capobara`: the crate
// must stand alone (its own manifest and lockfile, no workspace inheritance)
// and carry nothing internal. The compile proof is the public repository's own
// CI; this checks the standalone closure without compiling.
const BORG_INTERNAL = [
  [/evalops/i, "an internal organization name"],
  [/\.ts\.net\b/i, "a tailnet hostname"],
  [/\bdesktop-[a-z0-9]{6,}\b/i, "an internal host name"],
  [/\b(?:10\.\d{1,3}|192\.168|172\.(?:1[6-9]|2\d|3[01]))\.\d{1,3}\.\d{1,3}\b/, "a private IP address"],
];

export async function validatePublicToolText(name, root, files) {
  for (const path of files.filter(f => /^(?:src\/|tests\/|docs\/|deploy\/|README\.md$|Cargo\.toml$)/.test(f))) {
    const text = await readFile(join(root, path), "utf8");
    for (const [pattern, what] of BORG_INTERNAL) requireValue(!pattern.test(text), `${name} ${path} contains ${what}`);
  }
}

export async function validateBorgPublicText(root, files) {
  return validatePublicToolText("borg", root, files);
}

export function validateLocalDependencies(root, metadata) {
  for (const pkg of metadata.packages) {
    for (const dependency of pkg.dependencies) {
      if (!dependency.path) continue;
      const path = relative(resolve(root), resolve(dependency.path));
      requireValue(path === "" || (!path.startsWith("../") && path !== ".." && !path.startsWith("/")),
        `witness path dependency escapes projected crate: ${dependency.name}`);
    }
  }
}

export async function validateWitness(root, files) {
  for (const required of ["Cargo.toml", "Cargo.lock", "README.md", "LICENSE", "docs/format.md", "src/main.rs", "src/lib.rs"]) {
    requireValue(files.includes(required), `witness is missing ${required}`);
  }
  for (const path of files) requireValue(!/^scripts\//.test(path), `witness contains an internal surface: ${path}`);
  const manifest = await readFile(join(root, "Cargo.toml"), "utf8");
  requireValue(!/\bworkspace\s*=\s*true/.test(manifest), "witness manifest inherits workspace settings");
  await validatePublicToolText("witness", root, files);
  const metadata = JSON.parse(run("cargo", ["metadata", "--locked", "--format-version", "1"], root));
  requireValue(metadata.workspace_members.length === 1, "witness standalone workspace gained a member");
  requireValue(metadata.packages.find(pkg => pkg.id === metadata.workspace_members[0])?.name === "witness", "witness standalone member is not the crate");
  validateLocalDependencies(root, metadata);
}

async function validateBorg(root, files) {
  for (const required of ["Cargo.toml", "Cargo.lock", "README.md", "LICENSE", "src/main.rs", "src/lib.rs"]) {
    requireValue(files.includes(required), `borg is missing ${required}`);
  }
  for (const path of files) requireValue(!/^scripts\//.test(path), `borg contains an internal surface: ${path}`);
  const manifest = await readFile(join(root, "Cargo.toml"), "utf8");
  requireValue(!/\bworkspace\s*=\s*true/.test(manifest), "borg Cargo.toml still inherits from the Mono workspace");
  await validateBorgPublicText(root, files);
  const metadata = JSON.parse(run("cargo", ["metadata", "--locked", "--format-version", "1"], root));
  requireValue(metadata.workspace_members.length === 1, "borg standalone workspace gained a member");
  const member = metadata.packages.find(pkg => pkg.id === metadata.workspace_members[0]);
  requireValue(member?.name === "borg", "borg standalone workspace member is not the crate");
}

async function validateGuardrails(root, files) {
  for (const required of ["go.mod", "go.sum", "cmd/code-guardrails/main.go", "cmd/code-guardrails-server/main.go",
    "cmd/code-guardrails-mcp/main.go", "cmd/roomctl/main.go", "cmd/roomd/main.go",
    "internal/auth/deixic.go", "proto/room/v1/rules.proto", "gen/go/room/v1/rules.pb.go"]) {
    requireValue(files.includes(required), `guardrails is missing ${required}`);
  }
  for (const path of files) {
    requireValue(!/(?:^|\/)(?:\.(?:room|code-guardrails)\/|room-credentials\.json$|.*\.(?:db|token)(?:$|-))/.test(path),
      `guardrails contains local state: ${path}`);
  }
  const manifest = await readFile(join(root, "go.mod"), "utf8");
  requireValue(!/^\s*replace\s/m.test(manifest), "guardrails must build without module replacements");
}

// `corpus` is the Mono-owned Corpus service source published back to
// dx-corp/corpus. The tree must stay a standalone Cargo workspace with its own
// lockfile, migrations and container build, and must not carry Mono-only
// surfaces. Destination-owned `.github/**` is legitimately present. The destination's own CI and image publisher own compile proof.
const CORPUS_MEMBERS = ["corpus-agent", "corpus-core", "corpus-scanner", "corpus-server", "corpusctl"];

async function validateCorpus(root, files) {
  for (const required of ["Cargo.toml", "Cargo.lock", "Dockerfile", "LICENSE", "README.md", "rustfmt.toml"]) {
    requireValue(files.includes(required), `corpus is missing ${required}`);
  }
  requireValue(files.some(path => /^migrations\/[^/]+\.sql$/.test(path)), "corpus is missing its migrations");
  for (const path of files) {
    requireValue(!/(?:^|\/)hawk\.toml$/.test(path), `corpus contains a Mono-only path: ${path}`);
  }
  for (const manifest of files.filter(path => /(^|\/)Cargo\.toml$/.test(path))) {
    const text = await readFile(join(root, manifest), "utf8");
    requireValue(!/\bpath\s*=\s*"\.\.\/\.\.\/\.\./.test(text), `corpus ${manifest} reaches outside the projected tree`);
  }
  const metadata = JSON.parse(run("cargo", ["metadata", "--locked", "--format-version", "1", "--no-deps"], root));
  const members = metadata.workspace_members
    .map(id => metadata.packages.find(pkg => pkg.id === id)?.name)
    .sort();
  requireValue(JSON.stringify(members) === JSON.stringify(CORPUS_MEMBERS),
    `corpus standalone workspace members changed: ${members.join(", ")}`);
}

// The projected macro is standalone, without a committed Cargo.lock. Resolve
// its manifest and check the applied repair here; destination CI owns compile
// proof, which alone does not prove deterministic macro expansion.
async function validateTsRs(root, files) {
  for (const required of ["README.md", "macros/Cargo.toml", "macros/Cargo.toml.orig",
    "macros/.cargo_vcs_info.json", "macros/src/lib.rs", "macros/src/deps.rs",
    "macros/ts-rs-macros-12.0.1.patch"]) {
    requireValue(files.includes(required), `ts-rs is missing ${required}`);
  }
  const manifest = await readFile(join(root, "macros/Cargo.toml"), "utf8");
  requireValue(!/\bworkspace\s*=\s*true/.test(manifest), "ts-rs Cargo.toml still inherits from the Mono workspace");
  run("git", ["apply", "--check", "--reverse", "ts-rs-macros-12.0.1.patch"], join(root, "macros"));
  // Resolution includes dependencies. validate.mjs uses a disposable copy so
  // Cargo's generated lockfile cannot become part of the publication tree.
  const metadata = JSON.parse(run("cargo", ["metadata", "--format-version", "1", "--manifest-path", "macros/Cargo.toml"], root));
  requireValue(metadata.workspace_members.length === 1, "ts-rs standalone workspace gained a member");
  const member = metadata.packages.find(pkg => pkg.id === metadata.workspace_members[0]);
  requireValue(member?.name === "ts-rs-macros" && member.version === "12.0.1",
    "ts-rs standalone workspace member is not the projected crate");
  requireValue(member.targets.some(target => target.name === "ts_rs_macros"
    && target.kind.includes("proc-macro") && target.crate_types.includes("proc-macro")),
    "ts-rs standalone crate is not a proc-macro");
  requireValue(await realpath(member.manifest_path) === await realpath(join(root, "macros/Cargo.toml")),
    "ts-rs standalone manifest is not macros/Cargo.toml");
  const canonicalRoot = await realpath(root);
  for (const pkg of metadata.packages.filter(pkg => pkg.source === null)) {
    const path = relative(canonicalRoot, await realpath(pkg.manifest_path)).split("\\").join("/");
    requireValue(files.includes(path), `ts-rs standalone dependency is outside the projected closure: ${pkg.name}`);
    for (const target of pkg.targets) {
      const source = relative(canonicalRoot, await realpath(target.src_path)).split("\\").join("/");
      requireValue(files.includes(source), `ts-rs standalone target is outside the projected closure: ${pkg.name}/${target.name}`);
    }
  }
}

export async function validateDistribution({ name, target }) {
  requireValue(NAMES.has(name), `unsupported distribution: ${name}`);
  const root = resolve(target);
  requireValue((await lstat(root)).isDirectory(), "target must be a directory");
  const files = await validateSafeTree(name, root);
  await validateProvenance(name, root);
  const validators = {
    endpoint: validateEndpoint, "private-runner": validateRunner, "private-deployment": validateDeployment,
    api: validateApi, examples: validateExamples, plugins: validatePlugins, capobara: validateCapobara, borg: validateBorg, witness: validateWitness, "ts-rs": validateTsRs, corpus: validateCorpus, guardrails: validateGuardrails,
  };
  await validators[name](root, files);
  return { name, target: root, files: files.length, valid: true };
}

async function main() {
  const { values, positionals } = parseArgs({ options: { name: { type: "string" }, target: { type: "string" } }, allowPositionals: true });
  requireValue(positionals.length === 0 && values.name && values.target,
    "usage: node scripts/projections/distribution-validation.mjs --name <name> --target <prepared destination>");
  process.stdout.write(JSON.stringify(await validateDistribution({ name: values.name, target: values.target })) + "\n");
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? "").href) {
  try { await main(); }
  catch (error) { console.error(error.message); process.exitCode = 1; }
}
