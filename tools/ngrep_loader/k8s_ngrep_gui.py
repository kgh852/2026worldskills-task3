#!/usr/bin/env python3
import tkinter as tk
from tkinter import ttk, scrolledtext, font
import subprocess
import threading
import json
import re
from datetime import datetime

class NotionStyleK8sMonitor:
    def __init__(self):
        self.root = tk.Tk()
        self.root.title("K8s Network Monitor")
        self.root.geometry("1200x900")
        self.root.configure(bg="#191919")

        self.colors = {
            'bg': '#191919',
            'sidebar': '#2f2f2f',
            'border': '#3f3f3f',
            'text': '#ffffff',
            'text_light': '#9b9b9b',
            'accent': '#2383e2',
            'success': '#0f7b0f',
            'error': '#e03e3e',
            'warning': '#d9730d'
        }

        self.monitoring = False
        self.process = None
        self.pending_requests = {}
        self.auto_scroll = True
        self.show_errors_only = False

        self.setup_fonts()
        self.setup_ui()

    def setup_fonts(self):
        self.fonts = {
            'title': font.Font(family="Segoe UI", size=18, weight="normal"),
            'heading': font.Font(family="Segoe UI", size=14, weight="bold"),
            'body': font.Font(family="Segoe UI", size=12, weight="normal"),
            'mono': font.Font(family="Consolas", size=11, weight="normal"),
            'small': font.Font(family="Segoe UI", size=11, weight="normal")
        }

    def setup_ui(self):
        main_container = tk.Frame(self.root, bg=self.colors['bg'])
        main_container.pack(fill="both", expand=True)

        header = tk.Frame(main_container, bg=self.colors['bg'], height=60)
        header.pack(fill="x", padx=25, pady=(20, 0))
        header.pack_propagate(False)

        title_label = tk.Label(header, text="K8s Network Monitor",
                              font=self.fonts['title'], bg=self.colors['bg'],
                              fg=self.colors['text'])
        title_label.pack(anchor="w")

        subtitle_label = tk.Label(header, text="Real-time HTTP traffic monitoring for Kubernetes services",
                                 font=self.fonts['small'], bg=self.colors['bg'],
                                 fg=self.colors['text_light'])
        subtitle_label.pack(anchor="w", pady=(5, 0))

        config_section = tk.Frame(main_container, bg=self.colors['sidebar'], relief="flat")
        config_section.pack(fill="x", padx=25, pady=15)

        config_inner = tk.Frame(config_section, bg=self.colors['sidebar'])
        config_inner.pack(fill="x", padx=20, pady=15)

        ns_row = tk.Frame(config_inner, bg=self.colors['sidebar'])
        ns_row.pack(fill="x", pady=(0, 10))

        ns_label = tk.Label(ns_row, text="Namespace", font=self.fonts['body'],
                           bg=self.colors['sidebar'], fg=self.colors['text'])
        ns_label.pack(anchor="w")

        self.namespace_entry = tk.Entry(ns_row, font=self.fonts['body'],
                                        bg=self.colors['bg'], fg=self.colors['text'],
                                        relief="solid", bd=1, highlightthickness=0)
        self.namespace_entry.insert(0, "apdev")
        self.namespace_entry.pack(fill="x", pady=(3, 0), ipady=6)
        self.namespace_entry.bind("<Return>", lambda e: self.load_deployments())

        deploy_row = tk.Frame(config_inner, bg=self.colors['sidebar'])
        deploy_row.pack(fill="x", pady=(0, 10))

        deploy_label = tk.Label(deploy_row, text="Deployment", font=self.fonts['body'],
                               bg=self.colors['sidebar'], fg=self.colors['text'])
        deploy_label.pack(anchor="w")

        self.deployment_var = tk.StringVar()
        self.deployment_combo = ttk.Combobox(deploy_row, textvariable=self.deployment_var,
                                             font=self.fonts['body'], state="readonly")
        self.deployment_combo.pack(fill="x", pady=(3, 0), ipady=4)

        controls_row = tk.Frame(config_inner, bg=self.colors['sidebar'])
        controls_row.pack(fill="x")

        left_controls = tk.Frame(controls_row, bg=self.colors['sidebar'])
        left_controls.pack(side="left")

        self.load_btn = self.create_button(left_controls, "Load Deployments", self.load_deployments,
                                          bg=self.colors['accent'], fg="white")
        self.load_btn.pack(side="left", padx=(0, 10))

        self.start_btn = self.create_button(left_controls, "Start Monitoring", self.start_monitoring,
                                           bg=self.colors['success'], fg="white")
        self.start_btn.pack(side="left", padx=(0, 10))

        self.stop_btn = self.create_button(left_controls, "Stop", self.stop_monitoring,
                                          bg=self.colors['error'], fg="white", state="disabled")
        self.stop_btn.pack(side="left", padx=(0, 10))

        right_controls = tk.Frame(controls_row, bg=self.colors['sidebar'])
        right_controls.pack(side="right")

        self.error_filter_var = tk.BooleanVar()
        error_cb = tk.Checkbutton(right_controls, text="Show errors only",
                                 variable=self.error_filter_var, command=self.toggle_error_filter,
                                 font=self.fonts['small'], bg=self.colors['sidebar'],
                                 fg=self.colors['text'], selectcolor=self.colors['bg'],
                                 activebackground=self.colors['sidebar'])
        error_cb.pack(side="right", padx=(10, 0))

        clear_btn = self.create_button(right_controls, "Clear", self.clear_output,
                                      bg=self.colors['sidebar'], fg=self.colors['text'],
                                      border=self.colors['border'])
        clear_btn.pack(side="right", padx=(0, 10))

        bottom_btn = self.create_button(right_controls, "Bottom", self.scroll_to_bottom,
                                       bg=self.colors['sidebar'], fg=self.colors['text'],
                                       border=self.colors['border'])
        bottom_btn.pack(side="right", padx=(0, 10))

        output_section = tk.Frame(main_container, bg=self.colors['bg'])
        output_section.pack(fill="both", expand=True, padx=25, pady=(0, 20))

        output_header = tk.Frame(output_section, bg=self.colors['bg'])
        output_header.pack(fill="x", pady=(0, 10))

        output_title = tk.Label(output_header, text="Network Traffic",
                               font=self.fonts['heading'], bg=self.colors['bg'],
                               fg=self.colors['text'])
        output_title.pack(anchor="w")

        output_container = tk.Frame(output_section, bg=self.colors['border'], relief="solid", bd=1)
        output_container.pack(fill="both", expand=True)

        self.output = scrolledtext.ScrolledText(output_container, wrap=tk.WORD,
                                               font=self.fonts['mono'], bg=self.colors['bg'],
                                               fg=self.colors['text'], relief="flat", bd=0,
                                               selectbackground="#404040", insertbackground=self.colors['text'])
        self.output.pack(fill="both", expand=True, padx=1, pady=1)

        self.output.tag_config("request", foreground="#4CAF50", font=(self.fonts['mono']['family'], 11, "bold"))
        self.output.tag_config("response", foreground="#2196F3", font=(self.fonts['mono']['family'], 11, "bold"))
        self.output.tag_config("response_error", foreground="#2196F3", background="#3d1a1a", font=(self.fonts['mono']['family'], 11, "bold"))
        self.output.tag_config("separator", foreground="#FFC107")
        self.output.tag_config("separator_error", foreground="#FFC107", background="#3d1a1a")
        self.output.tag_config("data", foreground=self.colors['text'])
        self.output.tag_config("data_error", foreground=self.colors['text'], background="#3d1a1a")
        self.output.tag_config("error", foreground=self.colors['error'], font=(self.fonts['mono']['family'], 11, "bold"))

        self.output.bind("<Button-1>", self.on_manual_scroll)
        self.output.bind("<Key>", self.on_manual_scroll)

    def create_button(self, parent, text, command, bg="#2f2f2f", fg="#ffffff", border=None, state="normal"):
        btn = tk.Button(parent, text=text, command=command, font=self.fonts['small'],
                       bg=bg, fg=fg, relief="solid", bd=1 if border else 0,
                       highlightthickness=0, padx=15, pady=6, cursor="hand2",
                       state=state)
        if border:
            btn.configure(highlightbackground=border, highlightcolor=border)

        def on_enter(e):
            if state != "disabled":
                btn.configure(bg=self.lighten_color(bg) if bg != "#2f2f2f" else "#404040")

        def on_leave(e):
            if state != "disabled":
                btn.configure(bg=bg)

        btn.bind("<Enter>", on_enter)
        btn.bind("<Leave>", on_leave)

        return btn

    def lighten_color(self, color):
        color_map = {
            self.colors['accent']: "#4a9eff",
            self.colors['success']: "#2d8f2d",
            self.colors['error']: "#ff5555"
        }
        return color_map.get(color, color)

    def toggle_error_filter(self):
        self.show_errors_only = self.error_filter_var.get()

    def load_deployments(self):
        namespace = self.namespace_entry.get().strip()
        if not namespace:
            return

        try:
            result = subprocess.run([
                "kubectl", "get", "deployments",
                "-n", namespace,
                "-o", "json"
            ], capture_output=True, text=True, check=True)

            data = json.loads(result.stdout)
            deployments = [item["metadata"]["name"] for item in data.get("items", [])]

            self.deployment_combo["values"] = deployments
            if deployments:
                self.deployment_combo.set(deployments[0])

        except Exception as e:
            self.log_output(f"Error loading deployments: {e}", "error")

    def start_monitoring(self):
        namespace = self.namespace_entry.get().strip()
        deployment = self.deployment_var.get().strip()

        if not namespace or not deployment:
            self.log_output("Please select namespace and deployment", "error")
            return

        self.monitoring = True
        self.start_btn.configure(state="disabled")
        self.stop_btn.configure(state="normal")

        threading.Thread(target=self._monitor_traffic, args=(namespace, deployment), daemon=True).start()

    def stop_monitoring(self):
        self.monitoring = False
        self.pending_requests.clear()
        if self.process:
            self.process.terminate()
        self.start_btn.configure(state="normal")
        self.stop_btn.configure(state="disabled")

    def _get_running_pod(self, namespace, deployment):

        try:
            result = subprocess.run([
                "kubectl", "get", "pods",
                "-n", namespace,
                "-l", f"app={deployment}",
                "--field-selector", "status.phase=Running",
                "-o", "json"
            ], capture_output=True, text=True, check=True)
            pods = json.loads(result.stdout).get("items", [])
            if pods:
                return pods[0]["metadata"]["name"]
        except Exception:
            pass

        try:
            result = subprocess.run([
                "kubectl", "get", "pods",
                "-n", namespace,
                "-o", "json"
            ], capture_output=True, text=True, check=True)
            all_pods = json.loads(result.stdout).get("items", [])
            for pod in all_pods:
                pod_name = pod["metadata"]["name"]
                phase = pod.get("status", {}).get("phase", "")
                if deployment in pod_name and phase == "Running":
                    return pod_name
        except Exception:
            pass

        return None

    def _monitor_traffic(self, namespace, deployment):
        try:
            self.log_output(f"Looking for running pod in deployment '{deployment}'...")
            pod_name = self._get_running_pod(namespace, deployment)

            if not pod_name:
                self.log_output(f"No running pods found for deployment '{deployment}' in namespace '{namespace}'", "error")
                return

            self.log_output(f"Using pod: {pod_name}")
            self.log_output("Starting ngrep monitoring via kubectl exec...")

            self.process = subprocess.Popen([
                "kubectl", "exec",
                "-n", namespace,
                pod_name,
                "-it",
                "--",
                "sh", "-c", "ngrep -W byline -d any 'HTTP' port 8080"
            ], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, bufsize=1)

            self.log_output(f"Process started (PID: {self.process.pid})")

            import time
            time.sleep(1)
            return_code = self.process.poll()
            if return_code is not None:
                stderr_output = self.process.stderr.read()
                stdout_output = self.process.stdout.read()
                self.log_output(f"Process terminated immediately with code: {return_code}", "error")
                if stderr_output:
                    self.log_output(f"STDERR: {stderr_output}", "error")
                if stdout_output:
                    self.log_output(f"STDOUT: {stdout_output}", "error")
                return

            self.log_output(f"Started monitoring {deployment} (pod: {pod_name})")

            current_request = []
            line_count = 0

            for line in iter(self.process.stdout.readline, ''):
                if not self.monitoring:
                    break

                line = line.strip()
                line_count += 1

                if any(error in line.lower() for error in ['error', 'failed', 'denied', 'unable', 'cannot']):
                    self.log_output(f"Error detected: {line}", "error")

                if not line:
                    continue

                if line.startswith('T '):
                    if current_request:
                        self._process_request(current_request)
                        current_request = []
                    current_request.append(line)
                elif current_request:
                    current_request.append(line)

            return_code = self.process.poll()
            if return_code is not None:
                stderr_output = self.process.stderr.read()
                self.log_output(f"Process ended with code: {return_code}", "error")
                if stderr_output:
                    self.log_output(f"Final STDERR: {stderr_output}", "error")
                if line_count == 0:
                    self.log_output("No output received - possible causes:", "error")
                    self.log_output("- ngrep not installed in container", "error")
                    self.log_output("- kubectl exec permissions insufficient", "error")
                    self.log_output("- Pod not running on port 8080", "error")

            if current_request:
                self._process_request(current_request)

        except subprocess.CalledProcessError as e:
            self.log_output(f"Command failed: {e.cmd}", "error")
            self.log_output(f"Return code: {e.returncode}", "error")
            if e.stderr:
                self.log_output(f"Error output: {e.stderr}", "error")
        except Exception as e:
            self.log_output(f"Error: {e}", "error")
        finally:
            self.log_output("Monitoring stopped")
            self.root.after(0, lambda: self.stop_monitoring())

    def _process_request(self, lines):
        if not lines:
            return

        content = '\n'.join(lines)

        if ('ELB-HealthChecker/2.0' in content or 'GET /healthcheck' in content or
            '{"status":"ok"}' in content):
            return

        connection_match = re.search(r'(\d+\.\d+\.\d+\.\d+):(\d+) -> (\d+\.\d+\.\d+\.\d+):(\d+)', lines[0])
        if not connection_match:
            return

        src_ip, src_port, dst_ip, dst_port = connection_match.groups()
        conn_key = f"{src_ip}:{src_port}-{dst_ip}:{dst_port}"
        reverse_key = f"{dst_ip}:{dst_port}-{src_ip}:{src_port}"

        method_match = re.search(r'(GET|POST|PUT|DELETE|PATCH)\s+([^\s]+)', content)
        status_match = re.search(r'HTTP/1\.[01]\s+(\d+)', content)

        timestamp = datetime.now().strftime("%H:%M:%S")

        if method_match:
            method, path = method_match.groups()
            self.pending_requests[conn_key] = {
                'timestamp': timestamp,
                'method': method,
                'path': path,
                'content': content
            }
        elif status_match and reverse_key in self.pending_requests:
            status = status_match.group(1)
            request = self.pending_requests.pop(reverse_key)

            is_error = not status.startswith('2')
            if self.show_errors_only and not is_error:
                return

            self.root.after(0, lambda: self._display_request_response(request, content, status, timestamp, is_error))

    def _display_request_response(self, request, response_content, status, response_time, is_error=False):
        separator_tag = "separator_error" if is_error else "separator"
        response_tag = "response_error" if is_error else "response"
        data_tag = "data_error" if is_error else "data"

        self.output.insert(tk.END, f"\n{'═' * 100}\n", separator_tag)
        self.output.insert(tk.END, f"REQUEST [{request['timestamp']}] {request['method']} {request['path']}\n", "request")
        self.output.insert(tk.END, f"{'─' * 100}\n", separator_tag)
        self.output.insert(tk.END, f"{request['content']}\n", data_tag)
        self.output.insert(tk.END, f"\nRESPONSE [{response_time}] HTTP {status}\n", response_tag)
        self.output.insert(tk.END, f"{'─' * 100}\n", separator_tag)
        self.output.insert(tk.END, f"{response_content}\n", data_tag)
        self.output.insert(tk.END, f"{'═' * 100}\n", separator_tag)

        if self.auto_scroll:
            self.output.see(tk.END)

    def clear_output(self):
        self.output.delete(1.0, tk.END)

    def on_manual_scroll(self, event):
        self.auto_scroll = False

    def scroll_to_bottom(self):
        self.output.see(tk.END)
        self.auto_scroll = True

    def log_output(self, text, tag="data"):
        self.output.insert(tk.END, text + "\n", tag)
        if self.auto_scroll:
            self.output.see(tk.END)

    def run(self):
        self.root.mainloop()

if __name__ == "__main__":
    app = NotionStyleK8sMonitor()
    app.run()
