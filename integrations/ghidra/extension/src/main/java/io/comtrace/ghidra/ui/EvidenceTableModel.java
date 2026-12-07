package io.comtrace.ghidra.ui;

import java.util.List;

import javax.swing.table.AbstractTableModel;

import com.google.gson.JsonObject;

import io.comtrace.ghidra.model.AnalysisDocument;

public final class EvidenceTableModel extends AbstractTableModel {
    private static final String[] COLUMNS = {"Kind", "Evidence ID", "Observed value", "Notes"};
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
        String decoder = AnalysisDocument.nestedString(item, "decoder", "name");
        String notes = AnalysisDocument.string(item, "notes");
        return switch (columnIndex) {
            case 0 -> AnalysisDocument.string(item, "kind");
            case 1 -> AnalysisDocument.string(item, "evidence_id");
            case 2 -> AnalysisDocument.string(item, "observed_value");
            case 3 -> (decoder == null ? "" : decoder) + (notes == null ? "" : ": " + notes);
            default -> "";
        };
    }
}
