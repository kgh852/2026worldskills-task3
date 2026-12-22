#!/usr/bin/env python3
import tkinter as tk
from tkinter import ttk, messagebox, filedialog
import threading
import json
import requests
import time
from waf_analyzer import WAFAnalyzer

class WAFAnalyzerGUI:
    def __init__(self):
        self.root = tk.Tk()
        self.root.title("WAF Traffic Analyzer")
        self.root.geometry("1200x800")
        
        self.analyzer = None
        self.requests = []
        self.analysis_results = []
        
        self.setup_ui()
        
    def setup_ui(self):

        main_frame = ttk.Frame(self.root, padding="10")
        main_frame.grid(row=0, column=0, sticky=(tk.W, tk.E, tk.N, tk.S))
        
        self.root.columnconfigure(0, weight=1)
        self.root.rowconfigure(0, weight=1)
        main_frame.columnconfigure(1, weight=1)
        main_frame.rowconfigure(3, weight=1)
        
        self.setup_input_section(main_frame)
        
        self.setup_progress_section(main_frame)
        
        self.setup_results_section(main_frame)
        
        self.setup_status_section(main_frame)
        
    def setup_input_section(self, parent):

        input_frame = ttk.LabelFrame(parent, text="Configuration", padding="10")
        input_frame.grid(row=0, column=0, columnspan=2, sticky=(tk.W, tk.E), pady=(0, 10))
        input_frame.columnconfigure(1, weight=1)
        
        ttk.Label(input_frame, text="WebACL Name:").grid(row=0, column=0, sticky=tk.W, padx=(0, 10))
        self.webacl_var = tk.StringVar(value="apdev-waf")
        webacl_entry = ttk.Entry(input_frame, textvariable=self.webacl_var, width=30)
        webacl_entry.grid(row=0, column=1, sticky=(tk.W, tk.E), padx=(0, 10))
        
        ttk.Label(input_frame, text="Region:").grid(row=0, column=2, sticky=tk.W, padx=(10, 10))
        self.region_var = tk.StringVar(value="us-east-1")
        region_combo = ttk.Combobox(input_frame, textvariable=self.region_var, width=15)
        region_combo['values'] = ('us-east-1', 'ap-northeast-2')
        region_combo.grid(row=0, column=3, sticky=tk.W, padx=(0, 10))
        region_combo.bind('<<ComboboxSelected>>', self.on_region_change)
        
        ttk.Label(input_frame, text="Scope:").grid(row=0, column=4, sticky=tk.W, padx=(10, 10))
        self.scope_display = tk.StringVar(value="CLOUDFRONT (auto)")
        scope_label = ttk.Label(input_frame, textvariable=self.scope_display, width=15)
        scope_label.grid(row=0, column=5, sticky=tk.W)
        
        ttk.Label(input_frame, text="Traffic File:").grid(row=1, column=0, sticky=tk.W, padx=(0, 10), pady=(10, 0))
        self.traffic_file_var = tk.StringVar(value="../../traffic.txt")
        traffic_entry = ttk.Entry(input_frame, textvariable=self.traffic_file_var, width=40)
        traffic_entry.grid(row=1, column=1, columnspan=3, sticky=(tk.W, tk.E), padx=(0, 10), pady=(10, 0))
        
        browse_btn = ttk.Button(input_frame, text="Browse", command=self.browse_file)
        browse_btn.grid(row=1, column=4, sticky=tk.W, padx=(10, 0), pady=(10, 0))
        
        self.analyze_btn = ttk.Button(input_frame, text="Start Analysis", command=self.start_analysis)
        self.analyze_btn.grid(row=1, column=5, sticky=tk.W, padx=(10, 0), pady=(10, 0))
        
    def on_region_change(self, event=None):

        region = self.region_var.get()
        if region == "us-east-1":
            self.scope_display.set("CLOUDFRONT (auto)")
        else:
            self.scope_display.set("REGIONAL (auto)")
        
    def setup_progress_section(self, parent):

        progress_frame = ttk.Frame(parent)
        progress_frame.grid(row=1, column=0, columnspan=2, sticky=(tk.W, tk.E), pady=(0, 10))
        progress_frame.columnconfigure(0, weight=1)
        
        self.progress_var = tk.DoubleVar()
        self.progress_bar = ttk.Progressbar(progress_frame, variable=self.progress_var, maximum=100)
        self.progress_bar.grid(row=0, column=0, sticky=(tk.W, tk.E), padx=(0, 10))
        
        self.status_var = tk.StringVar(value="Ready")
        status_label = ttk.Label(progress_frame, textvariable=self.status_var)
        status_label.grid(row=0, column=1, sticky=tk.W)
        
    def setup_results_section(self, parent):

        results_frame = ttk.LabelFrame(parent, text="Analysis Results", padding="10")
        results_frame.grid(row=2, column=0, columnspan=2, sticky=(tk.W, tk.E, tk.N, tk.S), pady=(0, 10))
        results_frame.columnconfigure(0, weight=1)
        results_frame.rowconfigure(0, weight=1)
        
        self.notebook = ttk.Notebook(results_frame)
        self.notebook.grid(row=0, column=0, sticky=(tk.W, tk.E, tk.N, tk.S))
        
        self.setup_summary_tab()
        
        self.setup_requests_tab()
        
        self.setup_rules_tab()
        
        self.setup_traffic_test_tab()
        
    def setup_summary_tab(self):

        summary_frame = ttk.Frame(self.notebook, padding="10")
        self.notebook.add(summary_frame, text="Summary")
        
        self.summary_text = tk.Text(summary_frame, height=15, wrap=tk.WORD)
        summary_scroll = ttk.Scrollbar(summary_frame, orient=tk.VERTICAL, command=self.summary_text.yview)
        self.summary_text.configure(yscrollcommand=summary_scroll.set)
        
        self.summary_text.grid(row=0, column=0, sticky=(tk.W, tk.E, tk.N, tk.S))
        summary_scroll.grid(row=0, column=1, sticky=(tk.N, tk.S))
        
        summary_frame.columnconfigure(0, weight=1)
        summary_frame.rowconfigure(0, weight=1)
        
    def setup_requests_tab(self):

        requests_frame = ttk.Frame(self.notebook, padding="10")
        self.notebook.add(requests_frame, text="Requests")
        
        columns = ("ID", "Method", "Path", "Action", "Rule")
        self.requests_tree = ttk.Treeview(requests_frame, columns=columns, show="headings", height=15)
        
        self.requests_tree.heading("ID", text="ID")
        self.requests_tree.heading("Method", text="Method")
        self.requests_tree.heading("Path", text="Path")
        self.requests_tree.heading("Action", text="Action")
        self.requests_tree.heading("Rule", text="Matching Rule")
        
        self.requests_tree.column("ID", width=50)
        self.requests_tree.column("Method", width=80)
        self.requests_tree.column("Path", width=300)
        self.requests_tree.column("Action", width=80)
        self.requests_tree.column("Rule", width=200)
        
        requests_v_scroll = ttk.Scrollbar(requests_frame, orient=tk.VERTICAL, command=self.requests_tree.yview)
        requests_h_scroll = ttk.Scrollbar(requests_frame, orient=tk.HORIZONTAL, command=self.requests_tree.xview)
        self.requests_tree.configure(yscrollcommand=requests_v_scroll.set, xscrollcommand=requests_h_scroll.set)
        
        self.requests_tree.grid(row=0, column=0, sticky=(tk.W, tk.E, tk.N, tk.S))
        requests_v_scroll.grid(row=0, column=1, sticky=(tk.N, tk.S))
        requests_h_scroll.grid(row=1, column=0, sticky=(tk.W, tk.E))
        
        requests_frame.columnconfigure(0, weight=1)
        requests_frame.rowconfigure(0, weight=1)
        
        self.requests_tree.bind("<Double-1>", self.show_request_details)
        
    def setup_rules_tab(self):

        rules_frame = ttk.Frame(self.notebook, padding="10")
        self.notebook.add(rules_frame, text="WAF Rules")
        
        rule_columns = ("Priority", "Name", "Action", "Type")
        self.rules_tree = ttk.Treeview(rules_frame, columns=rule_columns, show="headings", height=15)
        
        self.rules_tree.heading("Priority", text="Priority")
        self.rules_tree.heading("Name", text="Rule Name")
        self.rules_tree.heading("Action", text="Action")
        self.rules_tree.heading("Type", text="Statement Type")
        
        self.rules_tree.column("Priority", width=80)
        self.rules_tree.column("Name", width=300)
        self.rules_tree.column("Action", width=100)
        self.rules_tree.column("Type", width=200)
        
        rules_scroll = ttk.Scrollbar(rules_frame, orient=tk.VERTICAL, command=self.rules_tree.yview)
        self.rules_tree.configure(yscrollcommand=rules_scroll.set)
        
        self.rules_tree.grid(row=0, column=0, sticky=(tk.W, tk.E, tk.N, tk.S))
        rules_scroll.grid(row=0, column=1, sticky=(tk.N, tk.S))
        
        rules_frame.columnconfigure(0, weight=1)
        rules_frame.rowconfigure(0, weight=1)
        
    def setup_traffic_test_tab(self):

        test_frame = ttk.Frame(self.notebook, padding="10")
        self.notebook.add(test_frame, text="Traffic Test")
        
        config_frame = ttk.LabelFrame(test_frame, text="Test Configuration", padding="10")
        config_frame.grid(row=0, column=0, columnspan=2, sticky=(tk.W, tk.E), pady=(0, 10))
        config_frame.columnconfigure(1, weight=1)
        
        ttk.Label(config_frame, text="Target Endpoint:").grid(row=0, column=0, sticky=tk.W, padx=(0, 10))
        self.endpoint_var = tk.StringVar(value="http://localhost:8080")
        endpoint_entry = ttk.Entry(config_frame, textvariable=self.endpoint_var, width=50)
        endpoint_entry.grid(row=0, column=1, sticky=(tk.W, tk.E), padx=(0, 10))
        
        main_paned = ttk.PanedWindow(test_frame, orient=tk.HORIZONTAL)
        main_paned.grid(row=1, column=0, columnspan=2, sticky=(tk.W, tk.E, tk.N, tk.S), pady=(10, 0))
        
        left_frame = ttk.LabelFrame(main_paned, text="Request Navigator", padding="10")
        main_paned.add(left_frame, weight=1)
        
        nav_frame = ttk.Frame(left_frame)
        nav_frame.grid(row=0, column=0, columnspan=3, sticky=(tk.W, tk.E), pady=(0, 10))
        
        self.prev_btn = ttk.Button(nav_frame, text="◀ Previous", command=self.prev_request)
        self.prev_btn.pack(side=tk.LEFT, padx=(0, 10))
        
        self.current_request_var = tk.StringVar(value="0 / 0")
        current_label = ttk.Label(nav_frame, textvariable=self.current_request_var, font=("Arial", 10, "bold"))
        current_label.pack(side=tk.LEFT, padx=(0, 10))
        
        self.next_btn = ttk.Button(nav_frame, text="Next ▶", command=self.next_request)
        self.next_btn.pack(side=tk.LEFT, padx=(0, 10))
        
        self.execute_btn = ttk.Button(nav_frame, text="🚀 Execute", command=self.execute_current_request, style="Accent.TButton")
        self.execute_btn.pack(side=tk.LEFT, padx=(20, 0))
        
        request_display_frame = ttk.LabelFrame(left_frame, text="Current Request", padding="10")
        request_display_frame.grid(row=1, column=0, columnspan=3, sticky=(tk.W, tk.E, tk.N, tk.S), pady=(0, 10))
        request_display_frame.columnconfigure(0, weight=1)
        request_display_frame.rowconfigure(0, weight=1)
        
        self.request_text = tk.Text(request_display_frame, height=15, wrap=tk.WORD, font=("Consolas", 9))
        request_scroll = ttk.Scrollbar(request_display_frame, orient=tk.VERTICAL, command=self.request_text.yview)
        self.request_text.configure(yscrollcommand=request_scroll.set)
        
        self.request_text.grid(row=0, column=0, sticky=(tk.W, tk.E, tk.N, tk.S))
        request_scroll.grid(row=0, column=1, sticky=(tk.N, tk.S))
        
        waf_frame = ttk.LabelFrame(left_frame, text="WAF Analysis", padding="10")
        waf_frame.grid(row=2, column=0, columnspan=3, sticky=(tk.W, tk.E), pady=(0, 10))
        waf_frame.columnconfigure(0, weight=1)
        
        self.waf_result_var = tk.StringVar(value="No analysis available")
        waf_label = ttk.Label(waf_frame, textvariable=self.waf_result_var, font=("Arial", 9))
        waf_label.grid(row=0, column=0, sticky=tk.W)
        
        right_frame = ttk.LabelFrame(main_paned, text="Response Viewer", padding="10")
        main_paned.add(right_frame, weight=1)
        
        status_frame = ttk.Frame(right_frame)
        status_frame.grid(row=0, column=0, sticky=(tk.W, tk.E), pady=(0, 10))
        status_frame.columnconfigure(1, weight=1)
        
        ttk.Label(status_frame, text="Status:").grid(row=0, column=0, sticky=tk.W, padx=(0, 10))
        self.response_status_var = tk.StringVar(value="Not executed")
        self.response_status_label = tk.Label(status_frame, textvariable=self.response_status_var, font=("Arial", 10, "bold"))
        self.response_status_label.grid(row=0, column=1, sticky=tk.W)
        
        ttk.Label(status_frame, text="Time:").grid(row=0, column=2, sticky=tk.W, padx=(20, 10))
        self.response_time_var = tk.StringVar(value="-")
        time_label = ttk.Label(status_frame, textvariable=self.response_time_var)
        time_label.grid(row=0, column=3, sticky=tk.W)
        
        response_notebook = ttk.Notebook(right_frame)
        response_notebook.grid(row=1, column=0, sticky=(tk.W, tk.E, tk.N, tk.S))
        
        response_body_frame = ttk.Frame(response_notebook, padding="5")
        response_notebook.add(response_body_frame, text="Response Body")
        
        self.response_text = tk.Text(response_body_frame, wrap=tk.WORD, font=("Consolas", 9))
        response_body_scroll = ttk.Scrollbar(response_body_frame, orient=tk.VERTICAL, command=self.response_text.yview)
        self.response_text.configure(yscrollcommand=response_body_scroll.set)
        
        self.response_text.grid(row=0, column=0, sticky=(tk.W, tk.E, tk.N, tk.S))
        response_body_scroll.grid(row=0, column=1, sticky=(tk.N, tk.S))
        response_body_frame.columnconfigure(0, weight=1)
        response_body_frame.rowconfigure(0, weight=1)
        
        response_headers_frame = ttk.Frame(response_notebook, padding="5")
        response_notebook.add(response_headers_frame, text="Response Headers")
        
        self.response_headers_text = tk.Text(response_headers_frame, wrap=tk.WORD, font=("Consolas", 9))
        response_headers_scroll = ttk.Scrollbar(response_headers_frame, orient=tk.VERTICAL, command=self.response_headers_text.yview)
        self.response_headers_text.configure(yscrollcommand=response_headers_scroll.set)
        
        self.response_headers_text.grid(row=0, column=0, sticky=(tk.W, tk.E, tk.N, tk.S))
        response_headers_scroll.grid(row=0, column=1, sticky=(tk.N, tk.S))
        response_headers_frame.columnconfigure(0, weight=1)
        response_headers_frame.rowconfigure(0, weight=1)
        
        left_frame.columnconfigure(0, weight=1)
        left_frame.rowconfigure(1, weight=1)
        right_frame.columnconfigure(0, weight=1)
        right_frame.rowconfigure(1, weight=1)
        test_frame.columnconfigure(0, weight=1)
        test_frame.rowconfigure(1, weight=1)
        
        self.current_request_index = 0
        self.test_results = []
        self.update_navigation_state()
        
    def setup_status_section(self, parent):

        status_frame = ttk.Frame(parent)
        status_frame.grid(row=3, column=0, columnspan=2, sticky=(tk.W, tk.E))
        status_frame.columnconfigure(0, weight=1)
        
        self.status_label = ttk.Label(status_frame, text="Ready to analyze traffic")
        self.status_label.grid(row=0, column=0, sticky=tk.W)
        
    def browse_file(self):

        filename = filedialog.askopenfilename(
            title="Select Traffic File",
            filetypes=[("Text files", "*.txt"), ("All files", "*.*")]
        )
        if filename:
            self.traffic_file_var.set(filename)
            
    def start_analysis(self):

        webacl_name = self.webacl_var.get().strip()
        region = self.region_var.get().strip()
        traffic_file = self.traffic_file_var.get().strip()
        
        if not webacl_name:
            messagebox.showerror("Error", "Please enter WebACL name")
            return
            
        if not traffic_file:
            messagebox.showerror("Error", "Please select traffic file")
            return
        
        self.analyze_btn.config(state="disabled")
        
        self.clear_results()
        
        thread = threading.Thread(target=self.run_analysis, args=(webacl_name, region, traffic_file))
        thread.daemon = True
        thread.start()
        
    def run_analysis(self, webacl_name, region, traffic_file):

        try:
            self.update_status("Initializing WAF analyzer...")
            self.analyzer = WAFAnalyzer(webacl_name, region)
            
            self.update_status("Fetching WAF rules...")
            if not self.analyzer.fetch_webacl_rules():
                self.update_status("Failed to fetch WAF rules")
                return
            
            self.root.after(0, self.update_rules_display)
            
            self.update_status("Parsing traffic file...")
            self.requests = self.analyzer.parse_traffic_file(traffic_file)
            
            if not self.requests:
                self.update_status("No requests found in traffic file")
                return
            
            self.update_status(f"Analyzing {len(self.requests)} requests...")
            
            self.analysis_results = []
            allowed_count = 0
            blocked_count = 0
            
            for i, request in enumerate(self.requests):

                progress = (i / len(self.requests)) * 100
                self.root.after(0, lambda p=progress: self.progress_var.set(p))
                
                matching_rules, final_action = self.analyzer._evaluate_request(request)
                
                result = {
                    'id': i + 1,
                    'request': request,
                    'matching_rules': matching_rules,
                    'final_action': final_action
                }
                self.analysis_results.append(result)
                
                if final_action == "BLOCK":
                    blocked_count += 1
                else:
                    allowed_count += 1
            
            self.root.after(0, lambda: self.update_results_display(allowed_count, blocked_count))
            self.update_status("Analysis completed")
            
            self.current_request_index = 0
            self.root.after(0, self.display_current_request)
            self.root.after(0, self.update_navigation_state)
            
        except Exception as e:
            self.update_status(f"Error: {str(e)}")
            messagebox.showerror("Error", f"Analysis failed: {str(e)}")
        finally:
            self.root.after(0, lambda: self.analyze_btn.config(state="normal"))
            self.root.after(0, lambda: self.progress_var.set(0))
    
    def update_status(self, message):

        self.root.after(0, lambda: self.status_var.set(message))
        
    def clear_results(self):

        self.summary_text.delete(1.0, tk.END)
        
        for item in self.requests_tree.get_children():
            self.requests_tree.delete(item)
            
        for item in self.rules_tree.get_children():
            self.rules_tree.delete(item)
            
        self.analysis_results = []
        
    def update_rules_display(self):

        if not self.analyzer or not self.analyzer.rules:
            return
            
        for rule in sorted(self.analyzer.rules, key=lambda x: x.get("Priority", 0)):
            priority = rule.get("Priority", 0)
            name = rule.get("Name", "Unknown")
            
            if "Action" in rule:
                action_type = list(rule["Action"].keys())[0]
            elif "OverrideAction" in rule:
                action_type = f"Override: {list(rule['OverrideAction'].keys())[0]}"
            else:
                action_type = "Unknown"
            
            statement = rule.get("Statement", {})
            stmt_type = list(statement.keys())[0] if statement else "Unknown"
            
            self.rules_tree.insert("", "end", values=(priority, name, action_type, stmt_type))
    
    def update_results_display(self, allowed_count, blocked_count):

        total_count = len(self.analysis_results)
        
        summary = f"""Analysis Summary
{'='*50}

WebACL: {self.analyzer.webacl_name}
Region: {self.analyzer.region}
Scope: {self.analyzer.scope}
Traffic File: {self.traffic_file_var.get()}

Total Requests: {total_count}
Allowed Requests: {allowed_count} ({(allowed_count/total_count)*100:.1f}%)
Blocked Requests: {blocked_count} ({(blocked_count/total_count)*100:.1f}%)

Default Action: {'Block' if 'Block' in self.analyzer.default_action else 'Allow'}

Detailed Results:
{'='*50}

"""
        
        self.summary_text.insert(tk.END, summary)
        
        for result in self.analysis_results:
            request = result['request']
            action = result['final_action']
            
            matching_rules = result['matching_rules']
            primary_rule = matching_rules[0] if matching_rules else "Default Action"
            
            tag = "blocked" if action == "BLOCK" else "allowed"
            
            item = self.requests_tree.insert("", "end", values=(
                result['id'],
                request['method'],
                request['path'][:50] + "..." if len(request['path']) > 50 else request['path'],
                action,
                primary_rule
            ), tags=(tag,))
        
        self.requests_tree.tag_configure("blocked", background="#ffcccc")
        self.requests_tree.tag_configure("allowed", background="#ccffcc")
        
    def show_request_details(self, event):

        selection = self.requests_tree.selection()
        if not selection:
            return
            
        item = self.requests_tree.item(selection[0])
        request_id = int(item['values'][0])
        
        result = None
        for r in self.analysis_results:
            if r['id'] == request_id:
                result = r
                break
                
        if not result:
            return
            
        self.show_request_detail_window(result)
        
    def show_request_detail_window(self, result):

        detail_window = tk.Toplevel(self.root)
        detail_window.title(f"Request #{result['id']} Details")
        detail_window.geometry("800x600")
        
        text_frame = ttk.Frame(detail_window, padding="10")
        text_frame.pack(fill=tk.BOTH, expand=True)
        
        text_widget = tk.Text(text_frame, wrap=tk.WORD)
        scrollbar = ttk.Scrollbar(text_frame, orient=tk.VERTICAL, command=text_widget.yview)
        text_widget.configure(yscrollcommand=scrollbar.set)
        
        text_widget.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)
        
        request = result['request']
        details = f"""Request #{result['id']} Analysis
{'='*50}

Final Action: {result['final_action']}
Matching Rules: {', '.join(result['matching_rules']) if result['matching_rules'] else 'None'}

HTTP Request:
{'-'*20}
{request['method']} {request['path']}
"""
        
        if request['query_string']:
            details += f"Query: {request['query_string']}\n"
            
        details += f"\nHeaders:\n{'-'*10}\n"
        for key, value in request['headers'].items():
            details += f"{key}: {value}\n"
            
        if request['body']:
            details += f"\nBody:\n{'-'*5}\n{request['body']}\n"
            
        text_widget.insert(tk.END, details)
        text_widget.config(state=tk.DISABLED)
        
    def prev_request(self):

        if self.current_request_index > 0:
            self.current_request_index -= 1
            self.display_current_request()
            self.update_navigation_state()
            
    def next_request(self):

        if self.current_request_index < len(self.requests) - 1:
            self.current_request_index += 1
            self.display_current_request()
            self.update_navigation_state()
            
    def update_navigation_state(self):

        if not self.requests:
            self.current_request_var.set("0 / 0")
            self.prev_btn.config(state="disabled")
            self.next_btn.config(state="disabled")
            self.execute_btn.config(state="disabled")
            return
            
        total = len(self.requests)
        current = self.current_request_index + 1
        self.current_request_var.set(f"{current} / {total}")
        
        self.prev_btn.config(state="normal" if self.current_request_index > 0 else "disabled")
        self.next_btn.config(state="normal" if self.current_request_index < total - 1 else "disabled")
        self.execute_btn.config(state="normal")
        
    def display_current_request(self):

        if not self.requests or self.current_request_index >= len(self.requests):
            self.request_text.delete(1.0, tk.END)
            self.waf_result_var.set("No request available")
            return
            
        request = self.requests[self.current_request_index]
        
        request_display = f"""Method: {request['method']}
Path: {request['path']}
Query String: {request['query_string'] or 'None'}

Headers:
{'-' * 40}
"""
        
        for key, value in request['headers'].items():
            request_display += f"{key}: {value}\n"
            
        if request['body']:
            request_display += f"\nBody:\n{'-' * 40}\n{request['body']}"
            
        self.request_text.delete(1.0, tk.END)
        self.request_text.insert(tk.END, request_display)
        
        self.update_waf_analysis()
        
        self.clear_response_display()
        
    def update_waf_analysis(self):

        if not self.analyzer or not self.requests:
            self.waf_result_var.set("No WAF analysis available")
            return
            
        request = self.requests[self.current_request_index]
        matching_rules, final_action = self.analyzer._evaluate_request(request)
        
        if final_action == "BLOCK":
            result_text = f"🚫 BLOCKED - {final_action}"
            if matching_rules:
                blocking_rule = next((rule for rule in matching_rules if "BLOCK" in rule), matching_rules[0])
                result_text += f"\nBlocked by: {blocking_rule}"
        else:
            result_text = f"✅ ALLOWED - {final_action}"
            if matching_rules:
                result_text += f"\nMatching rules: {', '.join(matching_rules)}"
                
        self.waf_result_var.set(result_text)
        
    def execute_current_request(self):

        if not self.requests or self.current_request_index >= len(self.requests):
            return
            
        endpoint = self.endpoint_var.get().strip()
        if not endpoint:
            messagebox.showerror("Error", "Please enter target endpoint")
            return
            
        request = self.requests[self.current_request_index]
        
        self.response_status_var.set("Executing...")
        self.response_time_var.set("...")
        
        thread = threading.Thread(target=self.execute_request_bg, args=(request, endpoint))
        thread.daemon = True
        thread.start()
        
    def execute_request_bg(self, request, endpoint):

        result = self.send_request(request, endpoint)
        
        self.root.after(0, lambda: self.display_response(result))
        
    def display_response(self, result):

        if isinstance(result['status_code'], int):
            if 200 <= result['status_code'] < 300:
                status_text = f"✅ {result['status_code']}"
                color = 'green'
                bg_color = 'white'
            elif result['status_code'] == 403:
                status_text = f"🚫 {result['status_code']}"
                color = 'red'
                bg_color = '#ffeeee'
            elif 400 <= result['status_code'] < 500:
                status_text = f"⚠️ {result['status_code']}"
                color = 'orange'
                bg_color = 'white'
            else:
                status_text = f"❌ {result['status_code']}"
                color = 'red'
                bg_color = 'white'
        else:
            status_text = f"❌ {result['status_code']}"
            color = 'red'
            bg_color = 'white'
            
        self.response_status_var.set(status_text)
        self.response_status_label.config(foreground=color, background=bg_color)
        self.response_time_var.set(f"{result['response_time']} ms")
        
        self.response_text.delete(1.0, tk.END)
        if result.get('full_response'):
            self.response_text.insert(tk.END, result['full_response'])
        else:
            self.response_text.insert(tk.END, result['response_text'])
            
        self.response_headers_text.delete(1.0, tk.END)
        if result.get('headers'):
            headers_text = ""
            for key, value in result['headers'].items():
                headers_text += f"{key}: {value}\n"
            self.response_headers_text.insert(tk.END, headers_text)
        else:
            self.response_headers_text.insert(tk.END, "No headers available")
            
    def _find_and_color_status_label(self, widget, status_code):

        try:
            if hasattr(widget, 'cget') and widget.cget('textvariable') == str(self.response_status_var):
                if status_code == 403:
                    widget.config(foreground='red', font=("Arial", 10, "bold"))
                elif isinstance(status_code, int) and 200 <= status_code < 300:
                    widget.config(foreground='green', font=("Arial", 10, "bold"))
                else:
                    widget.config(foreground='black', font=("Arial", 10, "bold"))
                return
        except:
            pass
            
        try:
            for child in widget.winfo_children():
                self._find_and_color_status_label(child, status_code)
        except:
            pass
            
    def clear_response_display(self):

        self.response_status_var.set("Not executed")
        self.response_status_label.config(foreground='black', background='white')
        self.response_time_var.set("-")
        self.response_text.delete(1.0, tk.END)
        self.response_headers_text.delete(1.0, tk.END)
        
    def send_request(self, request, endpoint):

        try:
            start_time = time.time()
            
            url = endpoint.rstrip('/') + request['path']
            if request['query_string']:
                url += '?' + request['query_string']
                
            headers = request['headers'].copy()
            
            headers.pop('host', None)
            headers.pop('content-length', None)
            headers.pop('connection', None)
            
            if request['method'].upper() == 'GET':
                response = requests.get(url, headers=headers, timeout=10)
            elif request['method'].upper() == 'POST':
                response = requests.post(url, headers=headers, data=request['body'], timeout=10)
            elif request['method'].upper() == 'PUT':
                response = requests.put(url, headers=headers, data=request['body'], timeout=10)
            elif request['method'].upper() == 'DELETE':
                response = requests.delete(url, headers=headers, timeout=10)
            else:
                response = requests.request(request['method'], url, headers=headers, data=request['body'], timeout=10)
                
            end_time = time.time()
            response_time = int((end_time - start_time) * 1000)
            
            return {
                'status_code': response.status_code,
                'response_text': response.text[:100] + "..." if len(response.text) > 100 else response.text,
                'full_response': response.text,
                'headers': dict(response.headers),
                'response_time': response_time,
                'error': None
            }
            
        except requests.exceptions.Timeout:
            return {
                'status_code': 'TIMEOUT', 
                'response_text': 'Request timeout', 
                'full_response': 'Request timeout after 10 seconds',
                'headers': {},
                'response_time': 10000, 
                'error': 'Timeout'
            }
        except requests.exceptions.ConnectionError:
            return {
                'status_code': 'ERROR', 
                'response_text': 'Connection error', 
                'full_response': 'Failed to connect to the target endpoint',
                'headers': {},
                'response_time': 0, 
                'error': 'Connection failed'
            }
        except Exception as e:
            return {
                'status_code': 'ERROR', 
                'response_text': str(e), 
                'full_response': f'Error: {str(e)}',
                'headers': {},
                'response_time': 0, 
                'error': str(e)
            }
        
    def run(self):

        self.root.mainloop()

def main():

    app = WAFAnalyzerGUI()
    app.run()

if __name__ == "__main__":
    main()
