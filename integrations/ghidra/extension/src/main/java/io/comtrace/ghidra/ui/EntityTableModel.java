package io.comtrace.ghidra.ui;

import java.util.List;

import javax.swing.table.AbstractTableModel;

import com.google.gson.JsonObject;

import io.comtrace.ghidra.model.AnalysisDocument;

public final class EntityTableModel extends AbstractTableModel {
    private static final String[] COLUMNS = {"Type", "Name", "Entity ID", "Evidence"};
    private List<JsonObject> rows = List.of();

    public void setRows(List<JsonObject> rows) {
        this.rows = List.copyOf(rows);
        fireTableDataChanged();
    }

    public JsonObject row(int index) {
        return rows.get(index);
    }

    @Override
    public int getRowCount() {
        return rows.size();
    }

    @Override
    public int getColumnCount() {
        return COLUMNS.length;
    }

    @Override
    public String getColumnName(int column) {
        return COLUMNS[column];
    }

    @Override
    public Object getValueAt(int rowIndex, int columnIndex) {
        JsonObject entity = rows.get(rowIndex);
        return switch (columnIndex) {
            case 0 -> AnalysisDocument.string(entity, "type");
            case 1 -> displayName(entity);
            case 2 -> AnalysisDocument.string(entity, "entity_id");
            case 3 -> entity.has("evidence_ids") ? entity.getAsJsonArray("evidence_ids").size() : 0;
            default -> "";
        };
    }

    private static String displayName(JsonObject entity) {
        JsonObject identity = entity.has("identity") && entity.get("identity").isJsonObject()
            ? entity.getAsJsonObject("identity") : new JsonObject();
        for (String key : List.of("name", "module_name", "symbol_name", "clsid", "iid",
                "ipid", "guid", "label", "object_id", "rva")) {
            String value = AnalysisDocument.string(identity, key);
            if (value != null && !value.isBlank()) {
                return value;
            }
        }
        return AnalysisDocument.string(entity, "entity_id");
    }
}
