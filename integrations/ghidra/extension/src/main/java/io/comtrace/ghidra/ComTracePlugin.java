package io.comtrace.ghidra;

import docking.ActionContext;
import docking.action.DockingAction;
import docking.action.MenuData;
import ghidra.app.plugin.PluginCategoryNames;
import ghidra.app.plugin.ProgramPlugin;
import ghidra.framework.plugintool.PluginInfo;
import ghidra.framework.plugintool.PluginTool;
import ghidra.framework.plugintool.util.PluginStatus;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Program;
import io.comtrace.ghidra.ui.ComTraceProvider;

@PluginInfo(
    status = PluginStatus.RELEASED,
    packageName = "ComTrace",
    category = PluginCategoryNames.CODE_VIEWER,
    shortDescription = "ComTrace analysis integration",
    description = "Imports ComTrace ETL, CTRA, PE, and analysis JSON results; presents evidence and applies verified PE address labels."
)
public final class ComTracePlugin extends ProgramPlugin {
    private final PluginTool pluginTool;
    private final ComTraceProvider provider;
    private final DockingAction openAction;

    public ComTracePlugin(PluginTool tool) {
        super(tool);
        pluginTool = tool;
        provider = new ComTraceProvider(tool, this);
        provider.addToTool();

        openAction = new DockingAction("ComTrace", getName()) {
            @Override
            public void actionPerformed(ActionContext context) {
                provider.setVisible(true);
            }
        };
        openAction.setMenuBarData(new MenuData(new String[] {"Tools", "ComTrace"}, "Analysis"));
        openAction.setDescription("Open the ComTrace analysis provider");
        pluginTool.addAction(openAction);
    }

    @Override
    protected void programActivated(Program program) {
        provider.setCurrentProgram(program);
    }

    @Override
    protected void programDeactivated(Program program) {
        if (provider.getCurrentProgram() == program) {
            provider.setCurrentProgram(null);
        }
    }

    @Override
    protected void programClosed(Program program) {
        provider.programClosed(program);
    }

    public boolean navigateTo(Address address) {
        return address != null && goTo(address);
    }

    @Override
    public void dispose() {
        pluginTool.removeAction(openAction);
        provider.removeFromTool();
        super.dispose();
    }
}
