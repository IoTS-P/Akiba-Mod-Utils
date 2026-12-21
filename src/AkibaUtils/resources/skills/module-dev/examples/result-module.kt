package org.iotsplab.akiba.process

import ghidra.program.model.listing.Program
import org.apache.logging.log4j.Level
import org.iotsplab.akiba.module.AkibaModule
import org.iotsplab.akiba.utils.WithConfigClass
import org.iotsplab.akiba.utils.WithTableColumn

/** Example config passed as JSON/map by run_module or ModuleSpec.withConfig. */
data class ResultModuleConfig(
    var includeStrings: Boolean = false,
    var maxRecords: Int = 1000,
)

/**
 * Example result-table module: read-only, returns function count and block count.
 * The class annotations declare the result schema; result() must use exactly these keys.
 */
@WithConfigClass(ResultModuleConfig::class)
@WithTableColumn("functions", "bigint")
@WithTableColumn("blocks", "bigint")
@WithTableColumn("has_strings", "boolean")
class ResultModule(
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
    private var functions = 0L
    private var blocks = 0L
    private var hasStrings = false

    override suspend fun startProcess() {
        val prog = requireNotNull(program) { "ResultModule needs a program" }
        val cfg = (config as? ResultModuleConfig) ?: ResultModuleConfig()

        functions = prog.functionManager.functionCount.toLong()
        blocks = prog.memory.blocks.toList().size.toLong()
        if (cfg.includeStrings) {
            val it = prog.listing.getDefinedStrings(true)
            var seen = 0
            while (it.hasNext() && seen < cfg.maxRecords) {
                if (it.next().value.isNotBlank()) {
                    hasStrings = true
                    seen++
                }
            }
        }
        logger.info("ResultModule: functions={} blocks={} hasStrings={}", functions, blocks, hasStrings)
        updateData(mapOf("functions" to functions, "blocks" to blocks, "has_strings" to hasStrings))
    }

    override fun result(): Map<String, Any?> = mapOf(
        "functions" to functions,
        "blocks" to blocks,
        "has_strings" to hasStrings,
    )
}
