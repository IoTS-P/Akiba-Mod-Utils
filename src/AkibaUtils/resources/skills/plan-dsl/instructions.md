# Plan DSL — batch tasks

## When to use

Use a plan when the work is over **many** binaries or programs: create a Ghidra project, import
a batch of binaries as programs in it, run a module over all of them, and keep the results
worth keeping. A plan runs inside one JVM, opens the project once for the whole batch, and
survives single-program failures.

Do **not** use a plan for one program you are already looking at — `run_module` / `run_script`
run on the current program directly.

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

## Running a plan from a shell

```shell
cd /home/akiba/akiba_framework        # `ghidra_projects` is resolved from the working directory
bin/akiba -c <config>@/main --db-password "$(cat ~/.akiba/db_password)" -p /path/to/plan.kts
```

- `-c`: the main configuration (daemon identity + `usingInstance` + `sqlSource` + `withGhidraProject`).
  The agent worker process was started with such a config; read its path from the parent
  process's command line:
  `CFG=$(tr '\0' '\n' < /proc/$PPID/cmdline | sed -n '/^-c$/{n;p;}')`
  then pass `-c "$CFG"`. If that is empty, ask the user which config file to use — never invent
  credentials.
- `--db-password "$(cat ~/.akiba/db_password)"`: the Postgres password for the project index.
  Without it project verbs still work but `programs()` / `runAll()` fail with "the project index
  is not available".
- A journal `run.jsonl` is written **beside the script**: one line per verb with `kind`, `ms`,
  `status`, `value`/`error`, `args`.
- Long plans: run the shell command in the background (`background: true` on the shell tool);
  the result comes back when it finishes.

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

- `ModuleSpec(className, timeoutSeconds = null, config = null, writable = false)`;
  `config` is a plain map, turned into the module's declared config class.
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

More scripts live in `examples/`: `plan-trim.kts` (small), `plan-blackbox-import-trim.kts`
(import + module over a whole corpus), `plan-blackbox-trim.kts` (resume the module pass only).
