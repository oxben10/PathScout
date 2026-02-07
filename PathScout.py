# -*- coding: utf-8 -*-
# PathScout - Burp Suite Extension
# A tool to track sensitive paths and map them to their discovery source.

from burp import IBurpExtender, IHttpListener, ITab, IMessageEditorController, IContextMenuFactory
from javax.swing import (JPanel, JButton, JTextField, JTable, JScrollPane, JLabel, 
                         JSplitPane, JPopupMenu, JMenuItem, RowFilter, JFileChooser)
from javax.swing.table import DefaultTableModel, TableRowSorter
from java.awt import BorderLayout, FlowLayout, Dimension
from java.util import ArrayList
import csv

class BurpExtender(IBurpExtender, IHttpListener, ITab, IMessageEditorController, IContextMenuFactory):
    
    def registerExtenderCallbacks(self, callbacks):
        self._callbacks = callbacks
        self._helpers = callbacks.getHelpers()
        callbacks.setExtensionName("PathScout") # Updated Name
        
        self.path_vault = {} 
        self.log = [] 
        
        self.request_viewer = callbacks.createMessageEditor(self, False)
        self.response_viewer = callbacks.createMessageEditor(self, False)
        self.current_msg = None
        
        self.init_ui()
        callbacks.addSuiteTab(self)
        callbacks.registerHttpListener(self)
        callbacks.registerContextMenuFactory(self)
        print("PathScout: Extension Loaded Successfully.")

    def init_ui(self):
        self.main_panel = JPanel(BorderLayout())
        
        # --- TOP PANEL: Watchlist Management ---
        top_container = JPanel(BorderLayout())
        
        input_panel = JPanel(FlowLayout(FlowLayout.LEFT))
        self.path_input = JTextField(10); self.link_input = JTextField(15)
        input_panel.add(JLabel("Path Pattern:"))
        input_panel.add(self.path_input)
        input_panel.add(JLabel("Source/Link:"))
        input_panel.add(self.link_input)
        input_panel.add(JButton("Add to Watchlist", actionPerformed=self.add_entry))
        
        self.watch_model = DefaultTableModel(["Tracked Path", "Source Reference"], 0)
        self.watch_table = JTable(self.watch_model)
        watch_scroll = JScrollPane(self.watch_table)
        watch_scroll.setPreferredSize(Dimension(450, 100))
        
        file_actions = JPanel(FlowLayout(FlowLayout.CENTER))
        file_actions.add(JButton("Import", actionPerformed=self.import_watchlist))
        file_actions.add(JButton("Export", actionPerformed=self.export_watchlist))
        file_actions.add(JButton("Remove", actionPerformed=self.remove_entry))
        
        watchlist_panel = JPanel(BorderLayout())
        watchlist_panel.add(JLabel(" Active Watchlist:"), BorderLayout.NORTH)
        watchlist_panel.add(watch_scroll, BorderLayout.CENTER)
        watchlist_panel.add(file_actions, BorderLayout.SOUTH)

        top_container.add(input_panel, BorderLayout.WEST)
        top_container.add(watchlist_panel, BorderLayout.EAST)
        
        # --- MIDDLE PANEL: Results & Search ---
        mid_controls = JPanel(FlowLayout(FlowLayout.LEFT))
        self.search_input = JTextField(15)
        mid_controls.add(JLabel("Search Hits:")); mid_controls.add(self.search_input)
        mid_controls.add(JButton("Export Hits", actionPerformed=self.export_results))
        mid_controls.add(JButton("Clear Hits", actionPerformed=self.clear_table))

        self.table_model = DefaultTableModel(["ID", "Method", "URL", "Status", "Match", "Source"], 0)
        self.table = JTable(self.table_model)
        self.sorter = TableRowSorter(self.table_model)
        self.table.setRowSorter(self.sorter)
        self.table.getSelectionModel().addListSelectionListener(self.row_selected)
        
        from java.awt.event import KeyAdapter
        class SearchListener(KeyAdapter):
            def __init__(self, extender): self.extender = extender
            def keyReleased(self, event):
                self.extender.sorter.setRowFilter(RowFilter.regexFilter("(?i)" + self.extender.search_input.getText()))
        self.search_input.addKeyListener(SearchListener(self))

        results_scroll = JScrollPane(self.table)
        details_panel = JSplitPane(JSplitPane.HORIZONTAL_SPLIT)
        details_panel.setLeftComponent(self.request_viewer.getComponent())
        details_panel.setRightComponent(self.response_viewer.getComponent())
        details_panel.setDividerLocation(500)
        
        main_split = JSplitPane(JSplitPane.VERTICAL_SPLIT)
        main_split.setTopComponent(results_scroll)
        main_split.setBottomComponent(details_panel)
        main_split.setDividerLocation(250)
        
        center_panel = JPanel(BorderLayout())
        center_panel.add(mid_controls, BorderLayout.NORTH)
        center_panel.add(main_split, BorderLayout.CENTER)

        self.main_panel.add(top_container, BorderLayout.NORTH)
        self.main_panel.add(center_panel, BorderLayout.CENTER)

    def add_entry(self, event):
        path, link = self.path_input.getText().strip(), self.link_input.getText().strip()
        if path and path not in self.path_vault:
            self.path_vault[path] = link
            self.watch_model.addRow([path, link])
            self.path_input.setText(""); self.link_input.setText("")

    def remove_entry(self, event):
        row = self.watch_table.getSelectedRow()
        if row != -1:
            path = self.watch_model.getValueAt(row, 0)
            if path in self.path_vault: del self.path_vault[path]
            self.watch_model.removeRow(row)

    def import_watchlist(self, event):
        chooser = JFileChooser()
        if chooser.showOpenDialog(None) == JFileChooser.APPROVE_OPTION:
            file_path = chooser.getSelectedFile().getAbsolutePath()
            with open(file_path, 'r') as f:
                reader = csv.reader(f)
                for row in reader:
                    if len(row) >= 1:
                        path, link = row[0].strip(), (row[1].strip() if len(row) > 1 else "Imported")
                        if path and path not in self.path_vault:
                            self.path_vault[path] = link
                            self.watch_model.addRow([path, link])

    def export_watchlist(self, event):
        chooser = JFileChooser()
        if chooser.showSaveDialog(None) == JFileChooser.APPROVE_OPTION:
            file_path = chooser.getSelectedFile().getAbsolutePath()
            if not file_path.endswith('.csv'): file_path += '.csv'
            with open(file_path, 'wb') as f:
                writer = csv.writer(f)
                for path, link in self.path_vault.items(): writer.writerow([path, link])

    def export_results(self, event):
        chooser = JFileChooser()
        if chooser.showSaveDialog(None) == JFileChooser.APPROVE_OPTION:
            file_path = chooser.getSelectedFile().getAbsolutePath()
            with open(file_path, 'wb') as f:
                writer = csv.writer(f)
                writer.writerow(["ID", "Method", "URL", "Status", "Match", "Source"])
                for row in range(self.table_model.getRowCount()):
                    writer.writerow([self.table_model.getValueAt(row, i) for i in range(6)])

    def processHttpMessage(self, toolFlag, messageIsRequest, messageInfo):
        if not messageIsRequest:
            response = messageInfo.getResponse()
            if not response: return
            url = self._helpers.analyzeRequest(messageInfo).getUrl().toString()
            for path, link in self.path_vault.items():
                if path in url:
                    status = self._helpers.analyzeResponse(response).getStatusCode()
                    self.log.append(messageInfo)
                    self.table_model.addRow([len(self.log), self._helpers.analyzeRequest(messageInfo).getMethod(), url, str(status), path, link])
                    break

    def row_selected(self, event):
        if not event.getValueIsAdjusting():
            row = self.table.getSelectedRow()
            if row != -1:
                model_row = self.table.convertRowIndexToModel(row)
                msg = self.log[model_row]
                self.request_viewer.setMessage(msg.getRequest(), True)
                self.response_viewer.setMessage(msg.getResponse(), False)
                self.current_msg = msg

    def createMenuItems(self, invocation):
        menu = ArrayList()
        menu.add(JMenuItem("Send to Repeater", actionPerformed=lambda x: self.send_to_repeater()))
        return menu

    def send_to_repeater(self):
        row = self.table.getSelectedRow()
        if row != -1:
            msg = self.log[self.table.convertRowIndexToModel(row)]
            svc = msg.getHttpService()
            self._callbacks.sendToRepeater(svc.getHost(), svc.getPort(), svc.getProtocol()=="https", msg.getRequest(), "PathScout")

    def clear_table(self, event): 
        self.table_model.setRowCount(0); self.log = []

    def getTabCaption(self): return "PathScout"
    def getUiComponent(self): return self.main_panel
    def getHttpService(self): return self.current_msg.getHttpService() if self.current_msg else None
    def getRequest(self): return self.current_msg.getRequest() if self.current_msg else None
    def getResponse(self): return self.current_msg.getResponse() if self.current_msg else None

from java.lang import Object