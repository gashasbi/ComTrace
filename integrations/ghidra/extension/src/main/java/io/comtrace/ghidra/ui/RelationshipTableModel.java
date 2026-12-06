package io.comtrace.ghidra.ui;

import java.util.List;

import javax.swing.table.AbstractTableModel;

import com.google.gson.JsonObject;

import io.comtrace.ghidra.model.AnalysisDocument;

public final class RelationshipTableModel extends AbstractTableModel {
    private static final String[] COLUMNS = {"Type", "State", "Confidence", "Source", "Target"};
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
        JsonObject item = rows.get(rowIndex);
        return switch (columnIndex) {
            case 0 -> AnalysisDocument.string(item, "type");
            case 1 -> AnalysisDocument.string(item, "state");
            case 2 -> AnalysisDocument.string(item, "confidence");
            case 3 -> AnalysisDocument.string(item, "source_entity_id");
            case 4 -> AnalysisDocument.string(item, "target_entity_id");
            default -> "";
        };
    }
}
