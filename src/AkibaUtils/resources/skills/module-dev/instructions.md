# Akiba Module Development

Modules and scripts solve different problems and cannot replace each other.

| | Module (`AkibaModule`) | Script (`AkibaScript`, `run_script`) |
|---|---|---|
| Form | Kotlin class packaged as a jar; built in the workspace or loaded under `modules/` | Single Kotlin file, compiled per `run_script` call in an isolated loader |
| Identity | Fully-qualified class name, reusable by the UI, `run_module`, other modules, and the Plan DSL | `scripts/<ClassName>.kts` in the conversation workspace |
| Config | `@WithConfigClass` + data class, passed as JSON/map | Hard-coded arguments in source |
| Results | `result()` + declared `@WithTableColumn` table, writable to the database; `updateData` | `appendLine()` text output, no result table |
| Composition | Can depend on other modules, `callModule(...)`, `@TaskInterface`/`callTaskAPI`, `importFile` | One program, no cross-script/module API contract, not a `ModuleSpec` target |
| Batch use | `run_plan` → `ModuleSpec("org.example.MyModule")`, `runAll(...)` | Only through `run_script` one invocation at a time |
| Best for | Reusable analysis, batch/pipeline work, configurable behaviour, DB tables, APIs used by other modules | Quick probes, one-off queries/edits, experiments, prototypes |

## Before writing code

0. Check `script_library` first: standard operations (disassembly, decompilation, xrefs, strings, dangerous-call search, comments, signatures, data types, memory reads) already exist as scripts. Run them with `script_library action="run"`; to target another program in the same project (such as an imported firmware component), pass `programPath` instead of writing a module. Only build a module for genuinely new reusable logic, batch/pipeline behaviour, or result tables a script cannot provide.
1. `search_skill {"query": "module-dev"}` / `read_skill {"skillId": "module-dev"}` (this document).
2. Inspect existing module APIs: `list_modules` returns `className` and `jarFile`. Call `export_module_sources` to copy embedded module sources into the workspace, then read them with `read_workspace_file`/`grep_workspace` (see "Inspecting module APIs" below). For framework APIs (`AkibaModule`, `AkibaScript`, annotations, loaders), call `link_framework_sources` once and read the read-only `framework-src/` link with workspace tools.
3. Write the source in the workspace (recommended `modules/<ClassName>.kt` with `write_workspace_file`), or pass source text to `compile_module`.
4. Compile with `compile_module` (writes a workspace jar under `modules/build/`, does NOT load it into the module library); run it directly with `run_module {className, jarPath}` or `ModuleSpec(..., jarPath = ...)`; iterate by editing the workspace file and compiling again. The user can right-click a jar in the workspace and choose **Load into module library** when it should be globally available.
5. If the module is for the repository's official module set, add it to `subprojects/akiba_modules` as described below and build the Gradle module jar on the host.

## Minimal module — read-only, no table

```kotlin
package org.iotsplab.akiba.process

import ghidra.program.model.listing.Program
import org.apache.logging.log4j.Level
import org.iotsplab.akiba.module.AkibaModule
import org.iotsplab.akiba.utils.DoNotCreateTable

@DoNotCreateTable
class CountFunctions(
    id: Int,
    program: Program?,
    consoleLogLevel: Level = Level.INFO,
    fileLogLevel: Level = Level.INFO,
    tableName: String? = null,
) : AkibaModule(
    id = id,
    program = program,
    consoleLogLevel = consoleLogLevel,
    fileLogLevel = fileLogLevel,
    tableName = tableName,
) {
    override suspend fun startProcess() {
        val prog = requireNotNull(program) { "CountFunctions needs a program" }
        val count = prog.functionManager.functionCount
        logger.info("CountFunctions: {} has {} function(s)", prog.name, count)
    }
}
```

Rules for the constructor:

- Override `startProcess()` (`suspend`, returns `Unit`); this is the entry point.
- Keep the standard primary-constructor parameters `id`, `program`, `consoleLogLevel`, `fileLogLevel`, `tableName` and forward them to `AkibaModule(...)`. `callModule` constructs the module by matching constructor parameter names; the framework supplies `id`, `program`, `consoleLogLevel`, `fileLogLevel`, `tableName`, `configPath`, `runtimeReport`, `skipDbWrite`, `dbClient`. Do not add required constructor parameters that the framework cannot supply.
- `program` is nullable; check it or use `program!!`/`requireNotNull`. `id` is the binary id (may be `-1` for an unimported binary).
- A module that only works on one architecture can declare `@RequiresLanguage("ARM:.*:Cortex")` (full regex matched against the Ghidra language id). The framework checks the opened program before `startProcess` on every run path and refuses a mismatch with a clear error.
- Use `logger.info/warn/error` for diagnostics. `println` is not captured reliably.
- `@DoNotCreateTable` means **no result table**. Do not override `result()` to return a non-null map for such a module: the framework validates results and rejects it with `ModuleContractViolation`. A no-table module normally returns `null` from `result()` and communicates through logs, hooks, or work it performs on the program/workspace.
- Clean up external resources in `close()`/hooks; avoid `exitProcess`.

## Result-returning module (table columns)

To return structured data (and optionally write a result row), declare every result field on the **class** with `@WithTableColumn`. The annotation package is `org.iotsplab.akiba.utils` and its target is the class only.

```kotlin
import org.iotsplab.akiba.utils.WithTableColumn

@WithTableColumn("functions", "bigint")
@WithTableColumn("blocks", "bigint")
class CountFunctions(
    id: Int,
    program: Program?,
    consoleLogLevel: Level = Level.INFO,
    fileLogLevel: Level = Level.INFO,
    tableName: String? = null,
) : AkibaModule(...) {
    private var functions = 0
    private var blocks = 0

    override suspend fun startProcess() {
        val prog = requireNotNull(program)
        functions = prog.functionManager.functionCount
        blocks = prog.memory.blocks.toList().size
        updateData(mapOf("functions" to functions, "blocks" to blocks))
    }

    override fun result(): Map<String, Any?> = mapOf(
        "functions" to functions,
        "blocks" to blocks,
    )
}
```

Contract details:

- `result()` keys must all be declared as columns with `@WithTableColumn(name, sqlType)`; keys not declared, or values whose Kotlin type does not fit the SQL type, are a contract violation.
- `@WithTableColumn` is repeatable and goes on the class. It is **not** valid on `result()` or a member function.
- Supported column types (case-insensitive): `integer`, `bigint`, `double precision` (`INTEGER`, `BIGINT`, `DOUBLE PRECISION` are used in existing modules), `text`, `timestamptz`, `interval`, `boolean`, `jsonb`, `bytea`.
  - `integer`: Int/Short/Byte; `bigint`: Int/Long/Short/Byte; `double precision`: Number;
  - `text`/`timestamptz`/`interval`: String; `boolean`: Boolean; `jsonb`: String/Map/List; `bytea`: ByteArray.
- `null` is accepted for any declared column.
- A module with a table normally writes the row with `updateData(map)` during `startProcess` when the framework is running it in table mode (`skipDbWrite=false`). With `skipDbWrite=true`, `updateData` only mirrors into the in-memory runtime report and does not touch the DB; `result()` is still collected and validated.
- The default table name is the snake_case class name plus `_results` (e.g. `CountFunctions` → `count_functions_results`); a constructor `tableName` can override it.
- A module returning `null` from `result()` is fine even with a declared table.
- Do not use both `@DoNotCreateTable` and a non-null result map. If you want a result map, use `@WithTableColumn` and do not add `@DoNotCreateTable`.

## Configurable module

Config is a normal Kotlin class (usually a `data class` with mutable `var` fields and defaults) and is attached with `@WithConfigClass` (also in `org.iotsplab.akiba.utils`):

```kotlin
import org.iotsplab.akiba.utils.WithConfigClass
import org.iotsplab.akiba.utils.WithTableColumn

data class CountConfig(
    var includeBlocks: Boolean = true,
    var maxFunctions: Int = 0, // 0 = unlimited
)

@WithConfigClass(CountConfig::class)
@WithTableColumn("functions", "bigint")
class CountFunctions(
    id: Int,
    program: Program?,
    consoleLogLevel: Level = Level.INFO,
    fileLogLevel: Level = Level.INFO,
    tableName: String? = null,
) : AkibaModule(...) {
    override suspend fun startProcess() {
        val cfg = (config as? CountConfig) ?: CountConfig()
        val prog = requireNotNull(program)
        val count = prog.functionManager.functionCount
        if (cfg.maxFunctions > 0 && count > cfg.maxFunctions) {
            logger.info("CountFunctions: count {} exceeds maxFunctions={}", count, cfg.maxFunctions)
        }
        updateData(mapOf("functions" to count))
    }

    override fun result(): Map<String, Any?> = mapOf("functions" to program?.functionManager?.functionCount ?: 0)
}
```

- Callers pass config with `run_module {"className": "...CountFunctions", "configJson": "{\"maxFunctions\": 1000}"}` or `ModuleSpec(...).withConfig(mapOf("maxFunctions" to 1000))` in the Plan DSL.
- `configPath`/`defaultConfig` constructor parameters are optional; `callModule` applies the config object/JSON after construction with `replaceConfig`.
- Unsupported custom JSON types need `@WithConfigDeserializer(MyDeserializer::class)` / `@WithConfigSerializer` in the same `org.iotsplab.akiba.utils` package.
- Missing JSON fields use Kotlin defaults if the config class has default values; keep defaults for optional options.
- Never mutate `config` after `startProcess` begins.

## Program access, transactions, workspace, dynamic imports

- Read-only inspection: `program.functionManager`, `program.listing`, `program.memory`, `program.symbolTable`, `program.referenceManager`, etc. This is the loaded Ghidra `Program` for the target binary.
- Modifying the program: use a Ghidra transaction (`val tx = prog.startTransaction("my-module")`; call `prog.endTransaction(tx, true)` on success, `false` on failure). Such modules must run writable: `ModuleSpec("...").writable()` in Plan DSL; interactive runs save changed programs. Test mutations on a copied program.
- Stored binary file: `usingFile: File` is the immutable stored original (`<binariesRoot>/original/<id>.bin`); treat it as **read-only**. `usingFile` requires `id > 0`. Copy into workspace before transforming.
- Workspace: `workspaceDir: Path` (per program/module), `resolveWorkspacePath(relative)`, `writeWorkspaceFile(rel, text)`, `readWorkspaceFile(rel)`, `listWorkspaceFiles()`. `binary` inside the workspace is a copy/symlink of the binary, safe for read-only helpers.
- Run another module: `callModule(program = prog, mainClassName = "org.example.Other", configJson = "{\"x\":1}", targetId = id, timeout = 120, skipDbWrite = true)`; inspect `failureSign == SUCCESS`, `runtimeReportView`, `result()`. If a module's `@TaskInterface` method is needed, call it via `callTaskAPI(Other::method)` after `callModule` registers it in the shared `ModuleContext`.
- Task data sharing within a parent/child chain: `setTaskData(key, value)` / `getTaskData(key)`. `getMetadata()` returns `BinaryMetadata`.
- Import a generated/unpacked binary at runtime: `importFile(path: Path, arch: Language? = null): Int` returns the new binary id usable as `targetId` for `callModule`; provenance is recorded from the calling module. Duplicate checksums throw `ImportManager.DuplicateChecksumException`.
- Timeouts: framework default `AkibaModule.DEFAULT_TIMEOUT`; `run_module` accepts `timeout`; `@IgnoreRuntimeTimeout` disables timeout for modules that are safe to close; `@FailOnCancelled` makes cancellation fail the task. Override `timeoutHandler()` if partial cleanup is needed.

## Annotations quick reference (all in `org.iotsplab.akiba.utils`)

- `@WithConfigClass(MyConfig::class)` — attach config class to a module.
- `@WithConfigDeserializer(...)` / `@WithConfigSerializer(...)` — custom JSON (de)serializer for config.
- `@WithTableColumn("name", "TYPE")` — repeatable class annotation; declares result-table columns; required for every `result()` key.
- `@DoNotCreateTable` — no result table; never return a non-null result map.
- `@WithView` — optional DB view created for table results.
- `@TaskInterface` — callable via `callTaskAPI` only from a parent that invoked the provider module via `callModule`, or in a pipeline where that provider ran earlier. Standalone `run_module` and Plan runs do not register provider task interfaces; do not rely on `ProgramServer`-style cross-module providers there — call the API directly or build your own index.
- `@RequiresLanguage` — class annotation (full regex against the Ghidra language id); checked before `startProcess` on every run path.
- `@RequireProperty`, `@NoNeedToClose`, `@PureDependency`, `@FailOnCancelled`, `@IgnoreRuntimeTimeout` — pipeline/timeout annotations.

`@DoNotCreateTable` and `@WithTableColumn` are on `AkibaModule` subclasses; do not put them on `AkibaScript` helpers that use `appendLine` instead of the module lifecycle.

## Using `compile_module` and `run_module`

`compile_module` compiles one Kotlin source file, a whole directory of `.kt` files (`sourceDir`), or inline source with the embedded compiler, verifies the class extends `AkibaModule`, and writes the jar to the workspace at `modules/build/amod-<SimpleName>-<version>.jar`. It does **not** install the jar into the module library. Every source file is embedded in the jar under `sources/<SimpleName>/<relative path>.kt`.

```
compile_module {
  "sourcePath": "modules/CountFunctions.kt",
  "className": "org.iotsplab.akiba.process.CountFunctions",
  "version": "1.0",
  "description": "Counts functions/blocks in a program"
}
```

For a multi-file module, put its files under one workspace directory and pass `sourceDir`; all `.kt` files below it are compiled together and relative paths are preserved in `sources/`:

```
compile_module { "sourceDir": "modules/MyModule-src" }
```

Then run the workspace jar directly (no library install needed):

```
run_module {
  "className": "org.iotsplab.akiba.process.CountFunctions",
  "jarPath": "modules/build/amod-CountFunctions-1.0.jar",
  "configJson": "{\"maxFunctions\": 1000}",
  "skipDbWrite": true
}
```

- `compile_module` parameters: exactly one of `sourcePath` (one file), `sourceDir` (directory of `.kt` files), or `source` (inline); optional `className`, `version`, `description`. If `className` is omitted, the first class extending `AkibaModule`/`AgentModule` is detected; pass the fully-qualified name when the package is ambiguous. The result includes workspace-relative `jarPath`, `sourceFiles`, and `sourceEntry`.
- Compilation errors are returned with the workspace file and line; edit the saved file and call `compile_module` again.
- `run_module` accepts `jarPath` (workspace-relative). With `jarPath`, it loads the class and its `META-INF/module-deps` dependencies from that jar using a fresh class loader, so a rebuilt workspace jar takes effect immediately without installing it. `className` may be omitted when the jar's manifest has `Main-Class`.
- `run_module` defaults: current program, timeout 180s, `skipDbWrite=false`. Use `skipDbWrite=true` for quick tests with no DB table creation/writes. `run_module` returns JSON with `success`, `failureSign`, `error`, `traceback`, `data`, `result` (serialized result map; large results are written to a file and the path is returned), and `executionTimeMs`.
- For table modules in tests, `skipDbWrite=true` still validates `result()` against the declared columns. To test persistence, omit `skipDbWrite`, ensure the module is run on a binary id and inspect the table.
- Compile classpath: framework/Ghidra/Kotlin stdlib plus all installed module jars under `modules/` (public and the current user's private jars). External Gradle/Maven dependencies are not bundled by `compile_module`; unresolved references on a dependency module usually mean its jar is missing from `modules/` — install it first or build with the Gradle module project.
- Loading into the module library is a user action: right-click the jar in the workspace and choose **Load into module library**. Only then does it appear in `list_modules` and become callable by `run_module` without `jarPath`. Do not copy jars into `modules/` yourself to bypass that choice.

## Cross-module references

There are two levels:

### 1. Runtime call (works for any installed module)

A module can invoke another installed module without a compile-time import:

```kotlin
val child = callModule(
    program = program,
    mainClassName = "org.iotsplab.akiba.process.AkibaExample1",
    configJson = null,
    targetId = id,
    timeout = 120,
    skipDbWrite = true,
)
if (child.failureSign != SUCCESS) {
    logger.warn("child failed: {}", child.failureSign)
}
```

`callModule` resolves the target jar under `modules/`, loads it and its `META-INF/module-deps`, runs it with shared `ModuleContext`, and returns the instance after lifecycle. A child with `@TaskInterface` methods is then callable via `callTaskAPI(ChildClass::method)`; read its `runtimeReportView` or `result()` for data.

### 2. Compile-time reference in the repository module project

Official modules are built by Gradle from `subprojects/akiba_modules`:

- Add a `ModuleMetadata(moduleName = "MyModule", mainClassPath = "org.iotsplab.akiba.process.MyModule", authors = listOf(...), version = "1.0", briefDescription = "...")` entry to `localModules` in `subprojects/akiba_modules/build.gradle.kts`.
- Put the source at `subprojects/akiba_modules/src/MyModule/kotlin/MyModule.kt` (subpackages/resources under that module directory are supported).
- Declare dependencies as module names in the `moduleDeps` map, e.g. `"MyModule" to listOf("IoTGeneralStructures", "ProgramServer")`. This puts their classes on the compile classpath, makes `moduleJar-MyModule` depend on their jars, and writes their main class names to `META-INF/module-deps` so the runtime loader loads them.
- For external Maven dependencies, add them to the module's configuration in the `dependencies { ... }` block of the same build file (e.g. `(lc["MyModule"]!!)("group:artifact:version")`).
- Build with `./gradlew :akiba_modules:moduleJar-MyModule`; the jar is `subprojects/akiba_modules/build/libs/amod-MyModule-1.0.jar`. Install it (UI Modules upload or copy to the container's `modules/` directory; private jars go to `modules/<username>/`).
- Gradle module jars include `META-INF/module-deps` (auto-generated) and `docs/`; add `-PakibaPackSources=true` to also include `sources/<ModuleName>/...` for API inspection.

### Inspecting framework and module APIs

For framework APIs (`AkibaModule`, `AkibaScript`, annotations, dependency loader), call `link_framework_sources` once; it creates a read-only workspace symlink `framework-src` to the container's framework Kotlin sources. Read it with `read_workspace_file`, `list_workspace_dir`, and `grep_workspace`; writes/moves/deletes through the link are rejected.

`list_modules` reports each available module's `className` and `jarFile` (same registry as `export_module_sources`: public jars plus the current user's private jars); modules with missing dependencies also carry `missingDependencies`. Module jars built with `-PakibaPackSources=true` and jars built by `compile_module` carry their Kotlin source under `sources/`.

Call the `export_module_sources` tool to copy those entries into the conversation workspace where the normal workspace tools can read them:

```
export_module_sources { "outputDir": "module-sources" }
export_module_sources { "outputDir": "module-sources", "className": "org.iotsplab.akiba.process.AutoAnalyzer" }
```

- `outputDir` is workspace-relative (default `module-sources`); paths outside the workspace are rejected. Files land at `<outputDir>/<ModuleName>/...` (e.g. `module-sources/AutoAnalyzer/AutoAnalyzer.kt`), preserving source subdirectories. Existing files at those paths are overwritten.
- `className` is an optional fully-qualified or simple module class name; omit it to export all currently available modules.
- The JSON result contains `exportedModules` (with `files`), `skippedModulesWithoutSources` (jars carry no `sources/` entries; rebuild with `-PakibaPackSources=true`), `failedModules`, and `totalFiles`. A module jar without embedded sources cannot be exported; this tool does not decompile classes.
- After exporting, use `list_workspace_dir`, `read_workspace_file`, and `grep_workspace` on the exported directory to inspect public classes/functions and APIs for cross-module use.

## Plan DSL usage (batch)

```kotlin
val spec = ModuleSpec("org.iotsplab.akiba.process.CountFunctions")
    .withTimeout(600)
    .withConfig(mapOf("maxFunctions" to 1000))
    .writable() // only for modules that modify the program
val runs = runAll(programs("project_dir LIKE '%/my_project'"), spec).expect()
val failed = runs.filterValues { it.statusName != "SUCCESS" }
println("ok ${runs.size - failed.size}/${runs.size}, failed ${failed.size}")
```

- Read the `plan-dsl` skill for projects, imports, filters, `background`, and `saveResult`.
- A `ModuleSpec` class name must be an installed module (Gradle-built or workspace jar with `jarPath`). Scripts cannot be used as `ModuleSpec`.
- For a workspace build, pass `.jar("modules/build/amod-MyModule-1.0.jar")` or named `jarPath`; the plan resolves relative paths against the conversation workspace. `config` is a plain map, turned into the module's declared config class.
- `ModuleSpec.writable()` opens each program writable and saves only when changed; omit it for read-only modules.

## Pitfalls checklist

- Wrong annotation package: all `@With*`/`@DoNotCreateTable`/`@TaskInterface` are `org.iotsplab.akiba.utils.*`, not `org.iotsplab.akiba.module.*`.
- `@WithTableColumn` on `result()` or a member function → compile error ("not applicable to target 'member function'"); put it on the class.
- `@DoNotCreateTable` + non-null `result()` → runtime contract violation.
- `result()` key missing from columns, or e.g. `INTEGER` column returning Long/Boolean/String → contract violation.
- Constructor missing `program: Program?` → module sees `program == null` when run via `run_module`/`callModule`.
- Calling `run_module` on a class that was never installed → `Module class ... not found`; either pass the workspace `jarPath`, or have the user right-click the jar and load it into the module library (copying into `modules/` manually is the fallback).
- Trying to reference a sibling module's class by import in `compile_module` fails when that dependency jar is not installed under `modules/`; install it first, use `callModule` by class name for runtime composition, or build both in the Gradle module project with `moduleDeps`.
- Do not modify the stored binary via `usingFile`; copy it into the workspace, or edit the `Program` in a transaction and let the framework save it.
