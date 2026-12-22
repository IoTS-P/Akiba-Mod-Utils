# Plan DSL — batch tasks

## When to use

Use a plan when the work is over **many** binaries or programs: create a Ghidra project, import
a batch of binaries as programs in it, run a module over all of them, and keep the results
worth keeping. A plan runs inside one JVM, opens the project once for the whole batch, and
survives single-program failures.

Do **not** use a plan for one program you are already looking at — `run_module` / `run_script`
run on the current program directly. For another program in the same project (such as an
imported firmware component), prefer `script_library` or `run_script` with `programPath`
over launching a plan; write a custom module only when no library script covers the work.
`programPath` only works inside the conversation's project: if extracted components were
imported into a different project, use a conversation bound to that project (or import them
into this project) instead of creating a plan/module just to reach them.

## What a plan is

A `.kts` Kotlin script. Its verbs are called bare (`programs(...)`, `runAll(...)`, `createProject(...)`)
because the script is compiled with `org.iotsplab.akiba.plan.PlanScope` as its implicit receiver
and `org.iotsplab.akiba.plan.*` imported. Every verb runs immediately; there is no plan object
and no dry-run. Add `import kotlin.system.exitProcess` only if you need it.

Every verb returns an `Outcome<T>`:

| Call | Meaning |
|---|---|
| `outcome.expect()` | the value, or throws the `PlanException` |
| `outcome.getOrNull()` | value or null |
| `outcome.map { … }` | transform a success |
| `outcome.onFailure { e -> … }` | observe a failure, pass the outcome through |
| `outcome.recover { … }` | supply a value for a failure |

## Running a plan — always with the `run_plan` tool

**Preferred way: call the `run_plan` tool. Do not try to launch the CLI through `run_shell`
and do not reimplement its verbs.** The tool runs the plan in its own JVM, so it never
disturbs the program this conversation has open.

```
run_plan { "code": "<the whole .kts script>" }
run_plan { "path": "plans/trim.kts" }
```

- Pass `code` (full script source) **or** `path` (a `.kts` already in the workspace), not both.
- `code` is saved to the conversation workspace under the fixed directory **`plans/`**
  (e.g. `plans/plan-20261215-161230.kts`) before it runs; the tool result starts with
  `Plan saved to workspace file: plans/<name>.kts` — quote that path when telling the user
  where the plan is, and use it as `path` to re-run or edit the same plan.
- The result carries the exit code and the plan's console output. The journal `run.jsonl` is
  written beside the script (`plans/run.jsonl`): one line per verb with `kind`, `ms`, `status`,
  `value`/`error`, `args`.

### Long-running plans: use background execution

**When the plan is expected to take a long time** — importing many files, running a module
over thousands of programs, anything beyond a minute — **run it in the background**:

```
run_plan { "code": "...", "background": true }
run_plan { "path": "plans/import-all.kts", "background": true }
```

The call then returns immediately with a task id and the line "Started 'run_plan' in the
background (task …)". The plan keeps running when this turn ends; when it finishes its result
arrives as a message in this conversation (a running agent reads it on its next iteration, a
parked one is woken). Do not wait for it, do not call `run_plan` again with the same script,
and do not poll in a tight loop.

### Watching a background run — `background_tasks`

While a background run (plan or any other tool) is going, check on it with the
`background_tasks` tool:

```
background_tasks { }                        # every task: id, tool, status, elapsed, args, output file
background_tasks { "taskId": "ab12cd34" }   # that task's status, elapsed, output file and preview
```

`run_plan` streams its console output while it runs, so the preview grows as the plan prints.
The preview is capped at **10 lines or 1024 bytes, whichever is shorter**; the full output is
in the task's `output_file` (shown in the result, workspace-relative — read it with `read_file`).
Finished tasks stay readable for 10 minutes. Other tools report their output only when they
finish — for those, while running you see status and elapsed only.

Every tool call's output is saved to `tool-outputs/<tool>-<timestamp>-<id>.log` in this
conversation's workspace (or to `outputFile` when you pass that parameter); the result's
`output_file:` line names the file. Only the newest 50 output files are kept — older ones are
deleted automatically, so read what you need or copy what matters elsewhere.

Long outputs: an ordinary tool observation shows at most 8000 characters. Longer outputs show
only the first 2000 and the last 6000 characters, with a `⚠️ TRUNCATED for context` marker; the
middle is still in the output file. The file itself holds at most the first 300 KiB and the last
700 KiB of a larger output (the middle is dropped and a marker says so). Reference reads
(`read_skill` 20k, `read_workspace_file` 32k) get a larger view, so a skill document arrives
whole in one call. A background `run_plan` starts writing its output file immediately, so the
file can be read (or previewed with `background_tasks`) while the plan is still running.

## Verbs

### Projects

| Verb | Result |
|---|---|
| `createProject(name, overwrite = false)` | `Outcome<ProjectRef>`; fails (`ProjectExistsException`) if the name exists and `overwrite` is false |
| `createOrOpenProject(name)` | `Outcome<ProjectRef>` — open if present, create if not (resumable scripts) |
| `openProject(name)` | `Outcome<ProjectRef>`; fails (`ProjectMissingException`) if absent |

`ProjectRef` names a project; `project / "raw"` makes `ImportTarget(project, "raw")`.
Passing the `ProjectRef` itself as a target means the project root.

### Programs

| Verb | Result |
|---|---|
| `programs(filter = "")` | `Outcome<List<ProgramHandle>>` from the project index |
| `createPrograms(binaries, target)` | `Outcome<Int>` — programs created now or already present in the target |
| `importAll(programs, target)` | `Outcome<Int>` — copies existing programs into the target folder |

`ProgramHandle`: `id`, `name`, `arch`, `sizeBytes`, `path`, `project`, `binaryId`.
`target` is a `ProjectRef` (root) or an `ImportTarget`.

`createPrograms` behaviour, worth knowing before relying on it:

- one program per binary, named `<binaryId>-<fileName>` (unique even when two directories hold
  the same file name);
- binaries whose `arch` is empty/`n/a` are read as `Raw Binary` at `DATA:LE:64:default`;
- if the recorded language/format fails and auto-detection fails too, the binary is retried once
  as raw data; a binary that still fails is reported and skipped, the rest of the batch goes on;
- a program whose name is already in the folder is counted, not rebuilt — re-running the script
  resumes a batch instead of restarting it;
- the project is opened once for the batch and the index is rebuilt once at the end.

### Binaries

| Verb | Result |
|---|---|
| `binaries(filter = "")` | `Outcome<List<BinaryHandle>>` — rows of the `binaries` table |
| `importBinary(path)` | `Outcome<BinaryHandle>`; duplicate checksum → `BinaryExistsException` |
| `importBinaries(paths)` | `Outcome<List<BinaryHandle>>`; stops at the first file that fails |

`BinaryHandle`: `id`, `path`, `sizeBytes`, `checksum`, `arch`, `format`.
Registering a binary copies the file into the store and assigns an id; it does **not** create a
Ghidra program — `createPrograms` does.

### Running modules

| Verb | Result |
|---|---|
| `runAll(programs, spec)` | `Outcome<Map<programId, ModuleRun>>` — same spec for every program |
| `runAll(programs, specFor)` | the same, `specFor: (ProgramHandle) -> ModuleSpec` picks a spec per program |
| `saveResult(spec, run)` | `Outcome<Boolean>` — stores `run.result` in the module's table against `run.binaryId` |

```kotlin
val spec = ModuleSpec("org.iotsplab.akiba.process.ZeroTrimmer")
    .withTimeout(600)                      // seconds; null or <= 0 = no limit
    .withConfig(mapOf("minRun" to 0x10000))
    .writable()                            // open for writing; saved only if the module changed it
val runs = runAll(programs("project_dir LIKE '%/my_project'"), spec).expect()
val failed = runs.filterValues { it.statusName != "SUCCESS" }
println("trimmed ${runs.size - failed.size}/${runs.size}, failed ${failed.size}")
failed.entries.take(10).forEach { (id, run) -> println("  $id: ${run.result}") }
```

- `ModuleSpec(className, timeoutSeconds = null, config = null, writable = false, jarPath = null)`;
  `config` is a plain map, turned into the module's declared config class.
  For a jar built in the workspace by `compile_module`, pass
  `.jar("modules/build/amod-MyModule-1.0.jar")` (or named `jarPath`); relative paths
  resolve against the conversation workspace, and the jar does not need to be loaded
  into the module library first.
- A failing program does **not** stop the batch: a program that cannot be opened or whose module
  throws/times out gets a `ModuleRun` whose `statusName` is not `SUCCESS` and whose `result` has
  `error`; the stack trace goes to the log.
- With `writable: true` a program is saved only when the module changed it; an unchanged program
  is skipped, so re-running a pass is cheap.
- `ModuleRun`: `result: Map<String, Any?>?`, `status: Int`, `statusName: String`, `durationMs`,
  `programId`, `binaryId`, `columns`, `isSuccess`.
- Module result keys must be columns the module declared; `saveResult` returns `false` when the
  module returned nothing or the program has no `binaryId`.

## Filters

Both filters are **bare SQL conditions** spliced into a `WHERE`; empty = everything. They are
SQL: do not paste untrusted text into them.

- `programs(filter)` → `project_entries`: `project_dir` (absolute project dir, e.g.
  `/home/akiba/akiba_framework/ghidra_projects/my_project`), `path`, `name`, `folder`, `size`,
  `updated_at`, `program_id`, `binary_id`.
  Example: `project_dir LIKE '%/my_project' AND name LIKE '703-%'`.
- `binaries(filter)` → `binaries`: `id`, `original_path`, `size`, `format`, `arch`, `checksum`.
  Example: `arch = 'DATA:LE:64:default'`.

## Examples

```kotlin
// Import every registered binary into one project and run a module over the programs.
val project = createOrOpenProject("my_project").expect()
val all = binaries().expect()
println("binaries: ${all.size}")
println("programs in project: ${createPrograms(all, project).expect()}")

val progs = programs("project_dir LIKE '%/my_project'").expect()
val runs = runAll(progs, ModuleSpec("org.example.Module").writable()).expect()
val failed = runs.filterValues { it.statusName != "SUCCESS" }
println("ok ${runs.size - failed.size}/${runs.size}, failed ${failed.size}")
```

A complete, read-only batch example ships inside this skill: read `examples/readonly-probe.kts`
with `read_skill` (selects the first 1000 programs of a project, runs `ReadOnlyProbe` in
batches of 100 and prints a progress line per batch).
