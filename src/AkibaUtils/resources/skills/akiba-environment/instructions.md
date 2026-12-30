# Akiba Environment

Read this skill before exploring the filesystem, project/binary storage, plan or module
internals, or Akiba framework source. Most "where is this file?" questions are answered here;
do not write probe scripts or read whole framework files to rediscover these paths.

## 1. Mental model

An **instance** has its own databases, Ghidra projects, binary store, and workspaces.
Inside an instance, a **project** holds Ghidra programs and their shared workspaces.

```
~/.akiba/
  binaries/<instance>/
    original/<binaryId>.bin       immutable stored upload (read-only)
    processed/                    tool-processed copies
  workspace/<instance>/<project>/
    programs/<program-path>/      shared workspace for one Ghidra program
      binary                      copy/link of that program's stored binary
      ...                         module outputs, unpacked files, notes
    sessions/<sessionId>/         this conversation's private workspace
      binary                      link to the current program's binary
      program-workspace -> ...    link to the current program's shared workspace
      scripts/                    run_script sources
      plans/                      run_plan scripts
      modules/                    compile_module sources and modules/build/*.jar
      tool-outputs/               redirected tool output files
      functions/                  export_function_analysis output
      framework-src -> ...        after link_framework_sources (read-only)
```

The server's **Ghidra project files** live under the framework home
(`/home/akiba/akiba_framework/ghidra_projects/<instance>/<project>/`). Do not inspect or edit
them directly; use `manage_program`, `programs()`, and the plan verbs.

## 2. Paths and working directories

- Workspace tools (`read_workspace_file`, `write_workspace_file`, `list_workspace_dir`,
  `grep_workspace`) take paths **relative to the session workspace** unless an absolute path
  is approved by the user. Use `program-workspace/...` for shared program files and plain
  relative paths for conversation-private files.
- **JVM CWD is the framework home, not the workspace**, for both `run_script` and `run_plan`.
  `File("program-workspace/...")` and relative shell paths do not resolve to the workspace.
- In `run_script`: `programWorkspaceRoot` is the shared program workspace;
  `workspaceDir` is this run's output directory. For an external process use
  `ProcessBuilder(...).directory(programWorkspaceRoot.toFile())` or absolute paths.
- In a plan: the session workspace is `System.getenv("AKIBA_PLAN_WORKSPACE_ROOT")`;
  `program-workspace` under it is the shared program workspace. A plan's own workspace helpers
  resolve relative paths against that session workspace.
- The `binary` and `program-workspace` names at the session workspace root are managed links.
- The `shared/` directory contains links to other sessions' workspaces that the user has shared with this session. Each link is `shared/<source-session-id>/`. Read-only shares reject writes/deletes/moves; R/W shares allow them. Never create, delete, or replace `shared/` or its links — only the user's Workspace panel controls sharing.
  Do not replace or create entries with those names.

## 3. Binary store, database rows, and project index

Do **not** use `binaries.original_path` as a readable file path: it records the import-time
path (for uploads often `/tmp/akiba_upload_<taskId>/...`, which is deleted after import).
The authoritative file for a binary id is:

```
~/.akiba/binaries/<instance>/original/<binaryId>.bin
```

- `usingFile: File` in a module, `programWorkspaceRoot/binary`, and the workspace `binary`
  link refer to that stored copy; treat it as read-only. Copy it into the workspace before
  transforming or unpacking.
- Prefer `binaryId` or `usingFile` over reconstructing paths. If you must address the store
  from a plan, include the **instance** directory. Never pick the first matching
  `~/.akiba/binaries/*/original/<id>.bin` — sibling instances use the same ids.

There are two different catalogs:

| Source | Scope | What it gives you |
|---|---|---|
| `binaries(filter)` / `binaries` table | instance DB | Binary rows: `id`, `original_path` (import-time path), size, checksum, recorded `arch`/`format`, and the stored-file identity. Use this for binary metadata and file-library work. |
| `programs(filter)` / `project_entries` | server DB project index | Programs in projects: `project_dir`, `path`, `name`, `program_id`, size, `binary_id`. Path/name filters and project scoping; **no loaded-program metadata**. |

Important details:

- `ProgramHandle.arch` is currently **always null** in `programs()` because the project index
  has no arch column. Do not conclude the program has no language from it. For recorded
  metadata use `binaries()`; for the actual loaded language/compiler/memory use
  `manage_program { action: "status", path: ... }` or a read-only module/plan probe.
- `project_dir` in the index is the absolute project directory under
  `/home/akiba/akiba_framework/ghidra_projects/...`; filter it to scope a plan to one
  project, e.g. `programs("project_dir LIKE '%/basic_info_test' AND path LIKE 'bins/%'")`.
- `binaries()` rows can also have null/`n/a` arch until import metadata is recorded; use the
  paired ELF/original file when the target architecture must be known.
- A program may have no binary row (`binaryId == null`) and a binary may never have been
  imported as a program; use `createPrograms` only when you intend to create programs.

## 4. Common lookups (check here before searching)

| Need | Where / how |
|---|---|
| Current program's shared files | `program-workspace/...` with workspace tools |
| Current program's stored binary | `binary` link or `usingFile` |
| A binary by database id | `~/.akiba/binaries/<instance>/original/<id>.bin`; prefer `usingFile` |
| A specific project's programs | `programs("project_dir LIKE '%/<project>' AND ...")` or `manage_program list` |
| Program language/compiler/format | `manage_program status`, `manage_program list`, or `binaries()` for recorded metadata |
| Existing analysis scripts | `script_library` (`action: "list"`); pass `programPath` for a sibling program |
| Saved plans | `plans/` in the session workspace; edit the saved file and re-run with `path` |
| Script sources | `scripts/` |
| Workspace-built module jars | `modules/` (sources) and `modules/build/` (jars) |
| Redirected tool output | `tool-outputs/` (paths are also printed in tool results) |
| Framework Kotlin APIs | `link_framework_sources` then read specific files under `framework-src/` |
| Ghidra APIs | `query_ghidra_api`; do not guess class/method names |

## 5. Which execution surface to use

- **Current program, standard analysis**: `script_library` (also supports `programPath` for
  another program in the same project). Do not compile a module for disassembly, decompilation,
  xrefs, strings, comments, signatures, data types, or memory reads.
- **Current program, custom one-off query/edit**: `run_script` with Kotlin. Pass `programPath`
  or the target id for a sibling program.
- **Many programs / batch / project-wide**: `run_plan`. Read the `plan-dsl` skill for verbs,
  program/binary handles, progress, and background behaviour. A background plan releases the
  conversation's project handle while it runs; do not poll it in a tight loop.
- **Reusable logic, configurable analysis, result table, cross-module API**: a module. Read
  `module-dev` before writing or compiling one; workspace-built jars run through
  `run_module { jarPath: ... }` or `ModuleSpec(..., jarPath = ...)` without being installed.

Use `run_plan` with `path` to re-run or edit one saved plan; passing `code` again creates a
new timestamped file in `plans/`.

## 6. Plan handles and reimport

- `ProgramHandle`: `id`, `name`, `arch` (unpopulated; see above), `sizeBytes`, `path`,
  `project`, `binaryId`.
- `BinaryHandle`: `id`, `path` (import-time `original_path`), `sizeBytes`, `checksum`,
  `arch`, `format`.
- `reimportPrograms(programs, languageId = null, compilerSpecId = null, format = null,
  baseAddress = null, syncMetadata = true, baseAddressFor = null)` rebuilds programs **in
  place** from their stored binary; it keeps program id and workspace and loses annotations.
  - `baseAddress` applies one base to the whole batch.
  - `baseAddressFor = { handle -> ... }` returns a base per program and takes precedence.
  - `ProgramHandle` does not expose a base address; derive the target base from the paired
    ELF or known load data, not from the current raw program's image base.
  - `syncMetadata = true` updates the binary row's `arch`/`format`/`compiler_spec`; pass
    `false` to leave the database row untouched.

## 7. Inspecting framework source without wasting turns

1. Use this skill, the task skill (`plan-dsl`, `module-dev`, `binary-vuln-audit`), and tool
   descriptions first. For Ghidra API details use `query_ghidra_api`.
2. Call `link_framework_sources` once only when you need an Akiba framework class/behaviour
   that those references do not answer. Then use `grep_workspace` to locate the one symbol and
   `read_workspace_file` with `startLine`/`endLine` for that section.
3. Do not read whole framework files, write exploratory modules, or launch plans merely to
   find paths, field names, or standard API signatures. If an answer is not here, check the
   relevant skill/tool description, then the specific framework file.

## 8. Good working rules

- Before running a shell/plan script to "search for a file", check this skill's lookup table
  and the tool result paths; known locations should be used directly.
- Keep conversation-private scratch files in the session workspace root or a named
  subdirectory; keep shared artifacts in `program-workspace/`.
- Do not modify the stored binary or Ghidra project files directly; copy before transforming.
- Only call tools that are offered in the current tool list.
