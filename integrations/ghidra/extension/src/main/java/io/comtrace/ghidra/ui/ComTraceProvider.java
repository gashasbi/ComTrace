package io.comtrace.ghidra.ui;

import java.awt.BorderLayout;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.Insets;
import java.io.File;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.WeakHashMap;
import java.util.concurrent.ExecutionException;
import java.util.prefs.Preferences;

import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JFileChooser;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JSplitPane;
import javax.swing.JTabbedPane;
import javax.swing.JTable;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.SwingUtilities;
import javax.swing.SwingWorker;
import javax.swing.filechooser.FileNameExtensionFilter;

import com.google.gson.JsonObject;

import docking.ComponentProvider;
import docking.Tool;
import ghidra.program.model.listing.Program;
import io.comtrace.ghidra.ComTracePlugin;
import io.comtrace.ghidra.mapping.ComTraceAnnotator;
import io.comtrace.ghidra.mapping.PeAddressMapper;
import io.comtrace.ghidra.mapping.PeAddressMapper.Mapping;
import io.comtrace.ghidra.mapping.PeAddressMapper.MappingResult;
import io.comtrace.ghidra.model.AnalysisDocument;
import io.comtrace.ghidra.process.ComTraceCommand;
import io.comtrace.ghidra.process.ComTraceExecutableLocator;
import io.comtrace.ghidra.process.ComTraceRunner;

public final class ComTraceProvider extends ComponentProvider {
    private static final String PREF_EXECUTABLE = "comtrace.exe";

    private final ComTracePlugin plugin;
    private final Preferences preferences = Preferences.userNodeForPackage(ComTraceProvider.class);
    private final JPanel root = new JPanel(new BorderLayout(6, 6));
    private final JTextField executableField = new JTextField(32);
    private final JTextField processIdField = new JTextField(8);
    private final JTextField generationField = new JTextField(10);
    private final JCheckBox includeProgramImage = new JCheckBox("Enrich ETL with active program PE");
    private final JLabel statusLabel = new JLabel("No analysis document loaded.");
    private final JTextArea summaryArea = createTextArea();
    private final JTextArea detailsArea = createTextArea();

    private final EntityTableModel entityModel = new EntityTableModel();
    private final RelationshipTableModel relationshipModel = new RelationshipTableModel();
    private final EvidenceTableModel evidenceModel = new EvidenceTableModel();
    private final JTable entityTable = new JTable(entityModel);
    private final JTable relationshipTable = new JTable(relationshipModel);
    private final JTable evidenceTable = new JTable(evidenceModel);

    private JButton importButton;
    private JButton etlButton;
    private JButton ctraButton;
    private JButton peButton;
    private JButton annotateButton;
    private JButton navigateButton;
    private Path comTraceExecutable;
    private AnalysisDocument document;
    private Program currentProgram;
    private final Map<Program, Boolean> autoInspectedPrograms = new WeakHashMap<>();
    private final Map<Program, AnalysisDocument> inspectedDocuments = new WeakHashMap<>();
    private Program pendingAutoInspection;
    private boolean busy;

    public ComTraceProvider(Tool tool, ComTracePlugin plugin) {
        super(tool, "ComTrace Analysis", "ComTrace");
        this.plugin = plugin;
        executableField.setEditable(false);
        buildUi();
        discoverExecutable();
    }

    @Override
    public javax.swing.JComponent getComponent() {
        return root;
    }

    public Program getCurrentProgram() {
        return currentProgram;
    }

    public void setCurrentProgram(Program program) {
        if (currentProgram == program) return;
        currentProgram = program;
        if (program == null) {
            pendingAutoInspection = null;
            clearDocument();
            updateActions();
            return;
        }

        AnalysisDocument cached = inspectedDocuments.get(program);
        if (cached == null) {
            clearDocument();
        }
        else {
            setDocument(cached);
        }
        updateActions();
        if (cached == null) {
            SwingUtilities.invokeLater(() -> {
                if (currentProgram == program) inspectProgram(program, true);
            });
        }
    }

    public void programClosed(Program program) {
        inspectedDocuments.remove(program);
        autoInspectedPrograms.remove(program);
        if (currentProgram == program) {
            setCurrentProgram(null);
        }
    }

    private void clearDocument() {
        document = null;
        entityModel.setRows(List.of());
        relationshipModel.setRows(List.of());
        evidenceModel.setRows(List.of());
        entityTable.clearSelection();
        relationshipTable.clearSelection();
        evidenceTable.clearSelection();
        summaryArea.setText("Open a PE in CodeBrowser to start ComTrace inspection automatically.");
        detailsArea.setText("");
        statusLabel.setText("Waiting for an active Ghidra program.");
    }

    private void buildUi() {
        JPanel top = new JPanel(new GridBagLayout());
        top.setBorder(BorderFactory.createEmptyBorder(5, 5, 0, 5));
        GridBagConstraints c = new GridBagConstraints();
        c.insets = new Insets(2, 2, 2, 2);
        c.fill = GridBagConstraints.HORIZONTAL;

        c.gridx = 0;
        c.gridy = 0;
        c.weightx = 0;
        top.add(new JLabel("Engine:"), c);
        c.gridx = 1;
        c.weightx = 1;
        top.add(executableField, c);
        c.gridx = 2;
        c.weightx = 0;
        JButton browseExecutable = new JButton("Locate...");
        browseExecutable.addActionListener(event -> chooseExecutable());
        top.add(browseExecutable, c);

        c.gridx = 0;
        c.gridy = 1;
        c.weightx = 1;
        c.gridwidth = 3;
        JPanel enrich = new JPanel(new FlowLayout(FlowLayout.LEFT, 5, 0));
        enrich.add(includeProgramImage);
        enrich.add(new JLabel("PID:"));
        enrich.add(processIdField);
        enrich.add(new JLabel("Generation:"));
        enrich.add(generationField);
        top.add(enrich, c);

        JPanel actions = new JPanel(new FlowLayout(FlowLayout.LEFT, 5, 2));
        importButton = new JButton("Import JSON");
        etlButton = new JButton("Analyze ETL");
        ctraButton = new JButton("Analyze CTRA");
        peButton = new JButton("Reinspect Active PE");
        annotateButton = new JButton("Apply PE labels");
        navigateButton = new JButton("Go to selected");
        importButton.addActionListener(event -> chooseAnalysisJson());
        etlButton.addActionListener(event -> chooseEtl());
        ctraButton.addActionListener(event -> chooseCtra());
        peButton.addActionListener(event -> inspectActiveProgram());
        annotateButton.addActionListener(event -> applyAnnotations());
        navigateButton.addActionListener(event -> navigateSelectedEntity());
        actions.add(importButton);
        actions.add(etlButton);
        actions.add(ctraButton);
        actions.add(peButton);
        actions.add(annotateButton);
        actions.add(navigateButton);

        JPanel header = new JPanel(new BorderLayout());
        header.add(top, BorderLayout.CENTER);
        header.add(actions, BorderLayout.SOUTH);

        JTabbedPane tabs = new JTabbedPane();
        tabs.addTab("Summary", new JScrollPane(summaryArea));
        tabs.addTab("Entities", createTablePanel(entityTable));
        tabs.addTab("Relationships", createTablePanel(relationshipTable));
        tabs.addTab("Evidence", createTablePanel(evidenceTable));

        entityTable.getSelectionModel().addListSelectionListener(event -> {
            if (!event.getValueIsAdjusting()) {
                showSelected(entityTable, entityModel);
                updateActions();
            }
        });
        relationshipTable.getSelectionModel().addListSelectionListener(event -> {
            if (!event.getValueIsAdjusting()) showSelected(relationshipTable, relationshipModel);
        });
        evidenceTable.getSelectionModel().addListSelectionListener(event -> {
            if (!event.getValueIsAdjusting()) showSelected(evidenceTable, evidenceModel);
        });

        detailsArea.setBorder(BorderFactory.createTitledBorder("Selected record"));
        JSplitPane split = new JSplitPane(JSplitPane.VERTICAL_SPLIT, tabs, new JScrollPane(detailsArea));
        split.setResizeWeight(0.78);
        split.setPreferredSize(new Dimension(760, 550));

        JPanel bottom = new JPanel(new BorderLayout());
        bottom.setBorder(BorderFactory.createEmptyBorder(0, 6, 5, 6));
        bottom.add(statusLabel, BorderLayout.CENTER);

        root.add(header, BorderLayout.NORTH);
        root.add(split, BorderLayout.CENTER);
        root.add(bottom, BorderLayout.SOUTH);
        updateActions();
    }

    private static JPanel createTablePanel(JTable table) {
        JPanel panel = new JPanel(new BorderLayout());
        table.setAutoCreateRowSorter(true);
        table.setFillsViewportHeight(true);
        panel.add(new JScrollPane(table), BorderLayout.CENTER);
        return panel;
    }

    private static JTextArea createTextArea() {
        JTextArea area = new JTextArea();
        area.setEditable(false);
        area.setLineWrap(false);
        area.setTabSize(4);
        return area;
    }

    private void chooseExecutable() {
        JFileChooser chooser = new JFileChooser();
        chooser.setDialogTitle("Locate ComTrace.exe");
        chooser.setFileFilter(new FileNameExtensionFilter("ComTrace executable", "exe"));
        if (comTraceExecutable != null) {
            chooser.setSelectedFile(comTraceExecutable.toFile());
        }
        if (chooser.showOpenDialog(root) == JFileChooser.APPROVE_OPTION) {
            Path selected = chooser.getSelectedFile().toPath().toAbsolutePath().normalize();
            if (!selected.getFileName().toString().equalsIgnoreCase("ComTrace.exe") ||
                    !selected.toFile().isFile()) {
                showError("Select the ComTrace.exe engine executable.");
                return;
            }
            comTraceExecutable = selected;
            preferences.put(PREF_EXECUTABLE, selected.toString());
            executableField.setText(selected.toString());
            statusLabel.setText("ComTrace engine configured.");
            if (currentProgram != null) {
                Program activeProgram = currentProgram;
                autoInspectedPrograms.remove(activeProgram);
                SwingUtilities.invokeLater(() -> inspectProgram(activeProgram, true));
            }
        }
    }

    private Path discoverExecutable() {
        String preferred = preferences.get(PREF_EXECUTABLE, "");
        comTraceExecutable = ComTraceExecutableLocator.locate(
            preferred, System.getenv("COMTRACE_HOME"), System.getenv("PATH"));
        if (comTraceExecutable == null) {
            executableField.setText("Not detected — use Locate once");
        }
        else {
            executableField.setText(comTraceExecutable.toString());
            preferences.put(PREF_EXECUTABLE, comTraceExecutable.toString());
        }
        return comTraceExecutable;
    }

    private void chooseAnalysisJson() {
        Path path = chooseInput("Select ComTrace analysis JSON", "JSON files", "json");
        if (path != null) {
            runDocumentTask("Import analysis JSON", () -> AnalysisDocument.read(path));
        }
    }

    private void chooseEtl() {
        Path path = chooseInput("Select an ETL trace", "ETL traces", "etl");
        if (path == null) return;
        Path executable = requireExecutable(false);
        if (executable == null) return;

        Path peImage = null;
        long processId = 0;
        long generation = 0;
        if (includeProgramImage.isSelected()) {
            if (currentProgram == null) {
                showError("Open the target executable in Ghidra before enabling PE enrichment.");
                return;
            }
            String programPath = currentProgram.getExecutablePath();
            if (programPath == null || programPath.isBlank() || !new File(programPath).isFile()) {
                showError("Ghidra does not have a readable executable path for the active program.");
                return;
            }
            peImage = Path.of(programPath);
            try {
                processId = Long.parseLong(processIdField.getText().trim());
                generation = Long.parseUnsignedLong(generationField.getText().trim());
                if (processId <= 0 || processId > 0xffff_ffffL || generation <= 0) {
                    throw new NumberFormatException();
                }
            }
            catch (NumberFormatException exception) {
                showError("Enter a non-zero decimal PID and process generation from the selected trace.");
                return;
            }
        }
        final Path selectedPe = peImage;
        final long selectedPid = processId;
        final long selectedGeneration = generation;
        runDocumentTask("Analyze ETL", () -> {
            List<String> command = ComTraceCommand.inspectEtl(
                executable, path, selectedPe, selectedPid, selectedGeneration);
            return AnalysisDocument.parse(ComTraceRunner.run(command, executable.getParent()));
        });
    }

    private void chooseCtra() {
        Path path = chooseInput("Select a CTRA archive", "CTRA archives", "ctra");
        if (path == null) return;
        Path executable = requireExecutable(true);
        if (executable == null) return;
        runDocumentTask("Analyze CTRA", () -> {
            List<String> command = ComTraceCommand.inspectCtra(executable, path);
            return AnalysisDocument.parse(ComTraceRunner.run(command, executable.getParent()));
        });
    }

    private void inspectActiveProgram() {
        inspectProgram(currentProgram, false);
    }

    private void inspectProgram(Program target, boolean automatic) {
        if (target == null || target != currentProgram) return;
        if (automatic && autoInspectedPrograms.containsKey(target)) return;
        if (busy) {
            if (automatic) {
                pendingAutoInspection = target;
            }
            else {
                showError("ComTrace is already processing another analysis.");
            }
            return;
        }

        String executablePath = target.getExecutablePath();
        if (executablePath == null || executablePath.isBlank()) {
            reportInspectionFailure(target,
                "The active Ghidra program has no recorded executable path.", automatic);
            return;
        }

        Path imagePath;
        try {
            imagePath = Path.of(executablePath).toAbsolutePath().normalize();
        }
        catch (RuntimeException exception) {
            reportInspectionFailure(target,
                "The active Ghidra program has an invalid executable path: " + executablePath, automatic);
            return;
        }
        if (!imagePath.toFile().isFile()) {
            reportInspectionFailure(target,
                "The active Ghidra program file is not accessible: " + imagePath, automatic);
            return;
        }

        Path executable = discoverExecutable();
        if (executable == null) {
            reportInspectionFailure(target,
                "ComTrace.exe was not found. Use Locate once to select the ComTrace engine; " +
                    "the active PE path is already supplied by Ghidra.", automatic);
            return;
        }

        autoInspectedPrograms.put(target, Boolean.TRUE);
        String title = automatic ? "Automatic PE inspection" : "Reinspect active PE";
        statusLabel.setText(title + " is running for " + imagePath.getFileName() + "...");
        setBusy(true);
        new SwingWorker<AnalysisDocument, Void>() {
            @Override
            protected AnalysisDocument doInBackground() throws Exception {
                List<String> command = ComTraceCommand.inspectPe(executable, imagePath);
                return AnalysisDocument.parse(ComTraceRunner.run(command, executable.getParent()));
            }

            @Override
            protected void done() {
                try {
                    AnalysisDocument loaded = get();
                    inspectedDocuments.put(target, loaded);
                    if (currentProgram != target) return;
                    setDocument(loaded);
                    MappingResult mapping = PeAddressMapper.build(loaded, target);
                    if (mapping.mappings().isEmpty()) {
                        detailsArea.setText(mapping.message());
                        detailsArea.setCaretPosition(0);
                        statusLabel.setText(title +
                            " completed, but no safe PE addresses were mapped. See details below.");
                    }
                    else {
                        statusLabel.setText(title + " completed: " + loaded.entities().size() +
                            " entities and " + mapping.mappings().size() +
                            " supported PE addresses. Use Apply PE labels to add labels to the program.");
                    }
                }
                catch (InterruptedException exception) {
                    Thread.currentThread().interrupt();
                    reportInspectionFailure(target, "PE inspection was interrupted.", automatic);
                }
                catch (ExecutionException exception) {
                    Throwable cause = exception.getCause() == null ? exception : exception.getCause();
                    String message = cause.getMessage() == null ? cause.toString() : cause.getMessage();
                    reportInspectionFailure(target, message, automatic);
                }
                finally {
                    setBusy(false);
                }
            }
        }.execute();
    }

    private void reportInspectionFailure(Program target, String message, boolean automatic) {
        if (automatic) {
            autoInspectedPrograms.remove(target);
        }
        if (target != currentProgram) return;
        detailsArea.setText(message);
        detailsArea.setCaretPosition(0);
        statusLabel.setText((automatic ? "Automatic PE inspection" : "PE inspection") + " failed: " + message);
        if (!automatic) showError(message);
    }

    private Path chooseInput(String title, String description, String... extensions) {
        JFileChooser chooser = new JFileChooser();
        chooser.setDialogTitle(title);
        chooser.setFileFilter(new FileNameExtensionFilter(description, extensions));
        if (chooser.showOpenDialog(root) != JFileChooser.APPROVE_OPTION) {
            return null;
        }
        Path path = chooser.getSelectedFile().toPath().toAbsolutePath().normalize();
        if (!path.toFile().isFile()) {
            showError("Selected input is not a readable file.");
            return null;
        }
        return path;
    }

    private Path requireExecutable(boolean archive) {
        Path comTrace = discoverExecutable();
        if (comTrace == null) {
            showError("ComTrace was not found automatically. Set COMTRACE_HOME, add its folder to PATH, " +
                "or use Locate once; the selected path will be remembered.");
            return null;
        }
        if (!archive) return comTrace;

        Path archiveExecutable = ComTraceExecutableLocator.archiveFor(comTrace);
        if (archiveExecutable == null) {
            showError("ComTraceArchive.exe was not found beside ComTrace.exe: " + comTrace.getParent());
            return null;
        }
        return archiveExecutable;
    }

    private void runDocumentTask(String title, CheckedSupplier<AnalysisDocument> operation) {
        setBusy(true);
        statusLabel.setText(title + "...");
        new SwingWorker<AnalysisDocument, Void>() {
            @Override
            protected AnalysisDocument doInBackground() throws Exception {
                return operation.get();
            }

            @Override
            protected void done() {
                try {
                    AnalysisDocument loaded = get();
                    setDocument(loaded);
                    statusLabel.setText(title + " completed and passed schema/reference validation.");
                }
                catch (InterruptedException exception) {
                    Thread.currentThread().interrupt();
                    showError("Operation was interrupted.");
                    statusLabel.setText("Operation interrupted.");
                }
                catch (ExecutionException exception) {
                    Throwable cause = exception.getCause() == null ? exception : exception.getCause();
                    showError(cause.getMessage() == null ? cause.toString() : cause.getMessage());
                    statusLabel.setText(title + " failed.");
                }
                finally {
                    setBusy(false);
                }
            }
        }.execute();
    }

    private void setDocument(AnalysisDocument loaded) {
        document = loaded;
        entityModel.setRows(loaded.entities());
        relationshipModel.setRows(loaded.relationships());
        evidenceModel.setRows(loaded.evidence());
        summaryArea.setText(loaded.summary());
        detailsArea.setText("");
        statusLabel.setText("Loaded schema v" + loaded.schemaVersion() + ": " +
            loaded.entities().size() + " entities, " + loaded.relationships().size() +
            " relationships, " + loaded.evidence().size() + " evidence records.");
        updateActions();
    }

    private void applyAnnotations() {
        if (document == null) {
            showError("Load a ComTrace analysis document first.");
            return;
        }
        if (currentProgram == null) {
            showError("Open the target executable in Ghidra first.");
            return;
        }

        Program target = currentProgram;
        MappingResult result = PeAddressMapper.build(document, target);
        if (result.mappings().isEmpty()) {
            showError(result.message());
            return;
        }
        int choice = JOptionPane.showConfirmDialog(root,
            result.message() + System.lineSeparator() + System.lineSeparator() +
                "Create up to " + result.mappings().size() +
                " analysis labels in the active program?",
            "Apply ComTrace PE labels", JOptionPane.YES_NO_OPTION, JOptionPane.QUESTION_MESSAGE);
        if (choice != JOptionPane.YES_OPTION) return;

        setBusy(true);
        statusLabel.setText("Applying PE labels...");
        new SwingWorker<Integer, Void>() {
            @Override
            protected Integer doInBackground() throws Exception {
                return ComTraceAnnotator.apply(target, result);
            }

            @Override
            protected void done() {
                try {
                    int created = get();
                    statusLabel.setText("Created " + created +
                        " ComTrace label(s). Existing labels were left unchanged.");
                }
                catch (InterruptedException exception) {
                    Thread.currentThread().interrupt();
                    showError("Label creation was interrupted.");
                }
                catch (ExecutionException exception) {
                    Throwable cause = exception.getCause() == null ? exception : exception.getCause();
                    showError("Unable to apply labels: " + cause.getMessage());
                }
                finally {
                    setBusy(false);
                }
            }
        }.execute();
    }

    private void navigateSelectedEntity() {
        if (document == null || currentProgram == null) return;
        int selected = entityTable.getSelectedRow();
        if (selected < 0) {
            showError("Select a PE entity in the Entities tab first.");
            return;
        }
        int modelRow = entityTable.convertRowIndexToModel(selected);
        JsonObject entity = entityModel.row(modelRow);
        String entityId = AnalysisDocument.string(entity, "entity_id");
        MappingResult result = PeAddressMapper.build(document, currentProgram);
        for (Mapping mapping : result.mappings()) {
            if (entityId.equals(mapping.entityId())) {
                if (!plugin.navigateTo(mapping.address())) {
                    showError("Ghidra could not navigate to " + mapping.address() + ".");
                }
                return;
            }
        }
        showError("The selected entity has no verified address mapping. " + result.message());
    }

    private void showSelected(JTable table, Object model) {
        int selected = table.getSelectedRow();
        if (selected < 0) {
            detailsArea.setText("");
            return;
        }
        int row = table.convertRowIndexToModel(selected);
        JsonObject object;
        if (model == entityModel) object = entityModel.row(row);
        else if (model == relationshipModel) object = relationshipModel.row(row);
        else object = evidenceModel.row(row);
        detailsArea.setText(document == null ? object.toString() : document.pretty(object));
        detailsArea.setCaretPosition(0);
    }

    private void setBusy(boolean value) {
        busy = value;
        updateActions();
        if (!value && pendingAutoInspection != null) {
            Program pending = pendingAutoInspection;
            pendingAutoInspection = null;
            if (pending == currentProgram) {
                SwingUtilities.invokeLater(() -> inspectProgram(pending, true));
            }
        }
    }

    private void updateActions() {
        boolean enabled = !busy;
        if (importButton != null) importButton.setEnabled(enabled);
        if (etlButton != null) etlButton.setEnabled(enabled);
        if (ctraButton != null) ctraButton.setEnabled(enabled);
        if (peButton != null) peButton.setEnabled(enabled && currentProgram != null);
        if (annotateButton != null) annotateButton.setEnabled(
            enabled && document != null && currentProgram != null);
        if (navigateButton != null) navigateButton.setEnabled(
            enabled && document != null && currentProgram != null && entityTable.getSelectedRow() >= 0);
    }

    private void showError(String message) {
        JOptionPane.showMessageDialog(root, message, "ComTrace", JOptionPane.ERROR_MESSAGE);
    }

    @FunctionalInterface
    private interface CheckedSupplier<T> {
        T get() throws Exception;
    }
}
