package io.comtrace.ghidra.mapping;

import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.SourceType;
import io.comtrace.ghidra.mapping.PeAddressMapper.Mapping;
import io.comtrace.ghidra.mapping.PeAddressMapper.MappingResult;

public final class ComTraceAnnotator {
    private ComTraceAnnotator() {
    }

    public static int apply(Program program, MappingResult result) throws Exception {
        if (program == null || result == null || result.mappings().isEmpty()) {
            return 0;
        }

        int transaction = program.startTransaction("Apply ComTrace PE annotations");
        boolean commit = false;
        int created = 0;
        try {
            for (Mapping mapping : result.mappings()) {
                if (program.getSymbolTable().getGlobalSymbol(mapping.label(), mapping.address()) != null) {
                    continue;
                }
                program.getSymbolTable().createLabel(
                    mapping.address(), mapping.label(), SourceType.ANALYSIS);
                created++;
            }
            commit = true;
        }
        finally {
            program.endTransaction(transaction, commit);
        }
        return created;
    }
}
