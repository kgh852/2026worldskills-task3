import boto3
import tkinter as tk
from tkinter import ttk, messagebox
import matplotlib.pyplot as plt
from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg, NavigationToolbar2Tk
import threading
import time
import re
import json
import os
import platform
import subprocess
import pygame
from datetime import datetime, timedelta
from collections import deque
from plyer import notification
from concurrent.futures import ThreadPoolExecutor

KUBECTL_NAMESPACE = "apdev"
POLL_INTERVAL_SEC = 5
WAF_LOG_MAXLEN = 20000

class RPSMonitor:
    def __init__(self):
        self.root = tk.Tk()
        self.root.title("CloudWatch Logs RPS Monitor")
        self.root.state('zoomed')

        self.client = boto3.client('logs', region_name='ap-northeast-2')
        self.client_us = boto3.client('logs', region_name='us-east-1')

        self.log_groups = {
            'user': '/aws/containerinsights/apdev-cluster/application',
            'product': '/aws/containerinsights/apdev-cluster/application',
            'stress': '/aws/containerinsights/apdev-cluster/application',
            'waf-cf': 'aws-waf-logs-apdev'
        }

        self.data = {name: deque(maxlen=10800) for name in self.log_groups.keys()}
        self.timestamps = deque(maxlen=10800)

        self.total_requests = {name: 0 for name in self.log_groups.keys()}
        self.fast_requests = {name: 0 for name in self.log_groups.keys()}
        self.fast_5s_requests = {name: 0 for name in self.log_groups.keys()}
        self.slo_requests = {name: 0 for name in self.log_groups.keys()}
        self.error_requests = {name: 0 for name in self.log_groups.keys()}
        self.latencies = {name: deque(maxlen=1000) for name in self.log_groups.keys()}
        self.current_second_latencies = {name: [] for name in self.log_groups.keys()}
        self.p90_per_second = {name: deque(maxlen=10800) for name in self.log_groups.keys()}

        self.waf_allow = {'waf-cf': 0}
        self.waf_block = {'waf-cf': 0}
        self.waf_data = {'waf-cf': deque(maxlen=10800)}

        self.waf_logs = {'allow': deque(maxlen=WAF_LOG_MAXLEN),
                         'block': deque(maxlen=WAF_LOG_MAXLEN)}

        self.kubectl_seen = {
            svc: deque(maxlen=5000) for svc in ['user', 'product', 'stress']
        }

        self.running = False
        self.session_start_time = None
        self.save_file = "rps_monitor_data.json"

        self.sound_enabled = True
        self.last_sound_time = 0

        self.warning_file = os.path.join(
            os.path.dirname(os.path.abspath(__file__)), "warning.mp3")
        self.mixer_ready = False
        try:
            pygame.mixer.init()
            self.mixer_ready = os.path.exists(self.warning_file)
        except Exception:
            self.mixer_ready = False

        self.previous_rps = {name: 0 for name in self.log_groups.keys()}
        self.rps_spike_threshold = 100

        self.setup_log_directories()
        self.load_previous_data()
        self.setup_ui()

    def setup_log_directories(self):
        desktop_path = os.path.expanduser("~/Desktop")
        self.log_base_dir = os.path.join(desktop_path, "cloudwatch_logs")

        for service in self.log_groups.keys():
            service_dir = os.path.join(self.log_base_dir, service)
            os.makedirs(service_dir, exist_ok=True)

    def save_log_to_file(self, service_name, log_events):
        if not log_events:
            return

        now = datetime.now()
        minute_slot = "00" if now.minute < 30 else "30"
        timestamp = now.strftime(f"%Y%m%d_%H{minute_slot}")
        filename = f"{service_name}_{timestamp}.txt"
        filepath = os.path.join(self.log_base_dir, service_name, filename)

        try:
            with open(filepath, 'a', encoding='utf-8') as f:
                for event in log_events:
                    event_time = datetime.fromtimestamp(event['timestamp'] / 1000).strftime('%Y-%m-%d %H:%M:%S')
                    f.write(f"[{event_time}] {event['message']}\n")
        except Exception as e:
            print(f"Error saving logs for {service_name}: {e}")

    def setup_ui(self):
        control_frame = ttk.Frame(self.root)
        control_frame.pack(pady=10)

        self.status_frame = ttk.Frame(control_frame)
        self.status_frame.pack(side=tk.LEFT, padx=10)

        self.status_indicator = tk.Label(self.status_frame, text="●", font=('Arial', 20), fg='red')
        self.status_indicator.pack(side=tk.LEFT)

        self.status_text = ttk.Label(self.status_frame, text="STOPPED", font=('Arial', 12, 'bold'))
        self.status_text.pack(side=tk.LEFT, padx=5)

        self.start_btn = ttk.Button(control_frame, text="▶ Start", command=self.start_monitoring)
        self.start_btn.pack(side=tk.LEFT, padx=5)

        self.stop_btn = ttk.Button(control_frame, text="⏸ Stop", command=self.stop_monitoring, state='disabled')
        self.stop_btn.pack(side=tk.LEFT, padx=5)

        self.reset_btn = ttk.Button(control_frame, text="🗑 Reset Data", command=self.reset_data)
        self.reset_btn.pack(side=tk.LEFT, padx=5)

        self.sound_btn = ttk.Button(control_frame, text="🔊 Sound ON", command=self.toggle_sound)
        self.sound_btn.pack(side=tk.LEFT, padx=5)

        self.notebook = ttk.Notebook(self.root)
        self.notebook.pack(fill=tk.BOTH, expand=True, padx=10, pady=5)

        self.graph_frame = ttk.Frame(self.notebook)
        self.notebook.add(self.graph_frame, text="RPS Graphs")

        self.fig, self.axes = plt.subplots(4, 1, figsize=(16, 16))
        self.canvas = FigureCanvasTkAgg(self.fig, self.graph_frame)
        self.canvas.get_tk_widget().pack(fill=tk.BOTH, expand=True)

        self.toolbar = NavigationToolbar2Tk(self.canvas, self.graph_frame)
        self.toolbar.update()

        self.stats_frame = ttk.Frame(self.notebook)
        self.notebook.add(self.stats_frame, text="Statistics")

        canvas = tk.Canvas(self.stats_frame)
        scrollbar = ttk.Scrollbar(self.stats_frame, orient="vertical", command=canvas.yview)
        scrollable_frame = ttk.Frame(canvas)

        scrollable_frame.bind(
            "<Configure>",
            lambda e: canvas.configure(scrollregion=canvas.bbox("all"))
        )

        canvas.create_window((0, 0), window=scrollable_frame, anchor="nw")
        canvas.configure(yscrollcommand=scrollbar.set)

        canvas.pack(side="left", fill="both", expand=True)
        scrollbar.pack(side="right", fill="y")

        self.setup_statistics_widgets(scrollable_frame)

        self.waf_logs_frame = ttk.Frame(self.notebook)
        self.notebook.add(self.waf_logs_frame, text="WAF Logs")
        self.setup_waf_logs_tab()

        self.pod_frame = ttk.Frame(self.notebook)
        self.notebook.add(self.pod_frame, text="Pod")
        self.setup_pod_tab()

        self.status_label = ttk.Label(self.root, text="Ready")
        self.status_label.pack(pady=5)

    def setup_pod_tab(self):

        title = ttk.Label(self.pod_frame, text="Pod Status & CPU", font=('Arial', 16, 'bold'))
        title.pack(pady=10)

        cpu_frame = ttk.LabelFrame(self.pod_frame, text="Service CPU Aggregation", padding=15)
        cpu_frame.pack(fill=tk.X, pady=5, padx=15)

        self.pod_cpu_labels = {}
        header_row = ttk.Frame(cpu_frame)
        header_row.pack(fill=tk.X, pady=(0, 8))
        ttk.Label(header_row, text="Service", font=('Arial', 11, 'bold'), width=12).pack(side=tk.LEFT)
        ttk.Label(header_row, text="Pods", font=('Arial', 11, 'bold'), width=10).pack(side=tk.LEFT)
        ttk.Label(header_row, text="Total CPU", font=('Arial', 11, 'bold'), width=14).pack(side=tk.LEFT)
        ttk.Label(header_row, text="Avg / pod", font=('Arial', 11, 'bold'), width=14).pack(side=tk.LEFT)
        ttk.Label(header_row, text="Max / pod", font=('Arial', 11, 'bold'), width=14).pack(side=tk.LEFT)

        for service in ['user', 'product', 'stress']:
            row = ttk.Frame(cpu_frame)
            row.pack(fill=tk.X, pady=3)
            ttk.Label(row, text=service.upper(), font=('Arial', 11, 'bold'),
                      foreground='blue', width=12).pack(side=tk.LEFT)
            pods_lbl = ttk.Label(row, text="0", font=('Arial', 11), width=10)
            pods_lbl.pack(side=tk.LEFT)
            total_lbl = ttk.Label(row, text="0m", font=('Arial', 11), width=14)
            total_lbl.pack(side=tk.LEFT)
            avg_lbl = ttk.Label(row, text="0m", font=('Arial', 11), width=14)
            avg_lbl.pack(side=tk.LEFT)
            max_lbl = ttk.Label(row, text="0m", font=('Arial', 11), width=14)
            max_lbl.pack(side=tk.LEFT)
            self.pod_cpu_labels[service] = {
                'pods': pods_lbl, 'total': total_lbl, 'avg': avg_lbl, 'max': max_lbl
            }

        detail_frame = ttk.LabelFrame(self.pod_frame, text="Pod Details", padding=10)
        detail_frame.pack(fill=tk.BOTH, expand=True, pady=5, padx=15)

        columns = ('name', 'app', 'status', 'ready', 'restarts', 'cpu', 'node', 'age')
        self.pod_tree = ttk.Treeview(detail_frame, columns=columns, show='headings', height=20)

        widths = {'name': 280, 'app': 80, 'status': 130, 'ready': 80,
                  'restarts': 80, 'cpu': 80, 'node': 200, 'age': 80}
        for col in columns:
            self.pod_tree.heading(col, text=col.upper())
            self.pod_tree.column(col, width=widths.get(col, 100), anchor=tk.W)

        pod_scroll = ttk.Scrollbar(detail_frame, orient="vertical", command=self.pod_tree.yview)
        self.pod_tree.configure(yscrollcommand=pod_scroll.set)
        self.pod_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        pod_scroll.pack(side=tk.RIGHT, fill=tk.Y)

        self.pod_tree.tag_configure('running', background='#d4f5d4')
        self.pod_tree.tag_configure('pending', background='#fff5cc')
        self.pod_tree.tag_configure('error', background='#ffcccc')
        self.pod_tree.tag_configure('not_ready', background='#ffe6cc')

    def setup_statistics_widgets(self, parent):
        title_label = ttk.Label(parent, text="Request Statistics", font=('Arial', 16, 'bold'))
        title_label.pack(pady=10)

        main_container = ttk.Frame(parent)
        main_container.pack(fill=tk.BOTH, expand=True, padx=10)

        left_frame = ttk.Frame(main_container)
        left_frame.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=(0, 5))

        right_frame = ttk.Frame(main_container)
        right_frame.pack(side=tk.RIGHT, fill=tk.BOTH, expand=True, padx=(5, 0))

        self.service_frames = {}
        self.service_labels = {}

        services = ['user', 'product', 'stress', 'waf-cf']

        for i, service in enumerate(services):
            parent_frame = left_frame if i % 2 == 0 else right_frame

            service_frame = ttk.LabelFrame(parent_frame, text=f"{service.upper()} Service", padding=10)
            service_frame.pack(fill=tk.X, pady=5)

            if service in ['user', 'product', 'stress']:
                total_frame = ttk.Frame(service_frame)
                total_frame.pack(fill=tk.X, pady=2)
                ttk.Label(total_frame, text="Total Requests:").pack(side=tk.LEFT)
                total_label = ttk.Label(total_frame, text="0", font=('Arial', 12, 'bold'))
                total_label.pack(side=tk.RIGHT)

                slo_threshold_text = "≤1000ms" if service == "stress" else "≤200ms"
                slo_frame = ttk.Frame(service_frame)
                slo_frame.pack(fill=tk.X, pady=2)
                ttk.Label(slo_frame, text=f"SLO Requests ({slo_threshold_text}):").pack(side=tk.LEFT)
                slo_label = ttk.Label(slo_frame, text="0", font=('Arial', 12, 'bold'), foreground='darkgreen')
                slo_label.pack(side=tk.RIGHT)

                slo_pct_frame = ttk.Frame(service_frame)
                slo_pct_frame.pack(fill=tk.X, pady=2)
                ttk.Label(slo_pct_frame, text="SLO Percentage:").pack(side=tk.LEFT)
                slo_pct_label = ttk.Label(slo_pct_frame, text="0.0%", font=('Arial', 12, 'bold'))
                slo_pct_label.pack(side=tk.RIGHT)

                fast_frame = ttk.Frame(service_frame)
                fast_frame.pack(fill=tk.X, pady=2)
                fast_threshold = "≤950ms" if service == "stress" else "≤150ms"
                ttk.Label(fast_frame, text=f"Fast Requests ({fast_threshold}):").pack(side=tk.LEFT)
                fast_label = ttk.Label(fast_frame, text="0", font=('Arial', 12, 'bold'))
                fast_label.pack(side=tk.RIGHT)

                pct_frame = ttk.Frame(service_frame)
                pct_frame.pack(fill=tk.X, pady=2)
                ttk.Label(pct_frame, text="Fast Percentage:").pack(side=tk.LEFT)
                pct_label = ttk.Label(pct_frame, text="0.0%", font=('Arial', 12, 'bold'))
                pct_label.pack(side=tk.RIGHT)

                fast_5s_frame = ttk.Frame(service_frame)
                fast_5s_frame.pack(fill=tk.X, pady=2)
                ttk.Label(fast_5s_frame, text="5s Requests (≤5000ms):").pack(side=tk.LEFT)
                fast_5s_label = ttk.Label(fast_5s_frame, text="0", font=('Arial', 12, 'bold'))
                fast_5s_label.pack(side=tk.RIGHT)

                pct_5s_frame = ttk.Frame(service_frame)
                pct_5s_frame.pack(fill=tk.X, pady=2)
                ttk.Label(pct_5s_frame, text="5s Percentage:").pack(side=tk.LEFT)
                pct_5s_label = ttk.Label(pct_5s_frame, text="0.0%", font=('Arial', 12, 'bold'))
                pct_5s_label.pack(side=tk.RIGHT)

                error_frame = ttk.Frame(service_frame)
                error_frame.pack(fill=tk.X, pady=2)
                ttk.Label(error_frame, text="Error Requests (4XX/5XX):").pack(side=tk.LEFT)
                error_label = ttk.Label(error_frame, text="0", font=('Arial', 12, 'bold'), foreground='red')
                error_label.pack(side=tk.RIGHT)

                progress_frame = ttk.Frame(service_frame)
                progress_frame.pack(fill=tk.X, pady=2)
                ttk.Label(progress_frame, text="Performance:").pack(side=tk.LEFT)
                progress_bar = ttk.Progressbar(progress_frame, length=150, mode='determinate')
                progress_bar.pack(side=tk.RIGHT, padx=(10, 0))

                progress_5s_frame = ttk.Frame(service_frame)
                progress_5s_frame.pack(fill=tk.X, pady=2)
                ttk.Label(progress_5s_frame, text="5s Performance:").pack(side=tk.LEFT)
                progress_5s_bar = ttk.Progressbar(progress_5s_frame, length=150, mode='determinate')
                progress_5s_bar.pack(side=tk.RIGHT, padx=(10, 0))

                avg_frame = ttk.Frame(service_frame)
                avg_frame.pack(fill=tk.X, pady=2)
                ttk.Label(avg_frame, text="Average Latency:").pack(side=tk.LEFT)
                avg_label = ttk.Label(avg_frame, text="0.0ms", font=('Arial', 12, 'bold'))
                avg_label.pack(side=tk.RIGHT)

                p90_frame = ttk.Frame(service_frame)
                p90_frame.pack(fill=tk.X, pady=2)
                ttk.Label(p90_frame, text="P90 Latency (1000):").pack(side=tk.LEFT)
                p90_label = ttk.Label(p90_frame, text="0.0ms", font=('Arial', 12, 'bold'))
                p90_label.pack(side=tk.RIGHT)

                p90_sec_frame = ttk.Frame(service_frame)
                p90_sec_frame.pack(fill=tk.X, pady=2)
                ttk.Label(p90_sec_frame, text="P90 Latency (Current Sec):").pack(side=tk.LEFT)
                p90_sec_label = ttk.Label(p90_sec_frame, text="0.0ms", font=('Arial', 12, 'bold'))
                p90_sec_label.pack(side=tk.RIGHT)

                self.service_labels[service] = {
                    'total': total_label,
                    'slo': slo_label,
                    'slo_pct': slo_pct_label,
                    'fast': fast_label,
                    'percentage': pct_label,
                    'fast_5s': fast_5s_label,
                    'percentage_5s': pct_5s_label,
                    'error': error_label,
                    'progress': progress_bar,
                    'progress_5s': progress_5s_bar,
                    'average': avg_label,
                    'p90': p90_label,
                    'p90_sec': p90_sec_label
                }
            else:

                allow_frame = ttk.Frame(service_frame)
                allow_frame.pack(fill=tk.X, pady=2)
                ttk.Label(allow_frame, text="ALLOW Count:").pack(side=tk.LEFT)
                allow_label = ttk.Label(allow_frame, text="0", font=('Arial', 12, 'bold'), foreground='green')
                allow_label.pack(side=tk.RIGHT)

                block_frame = ttk.Frame(service_frame)
                block_frame.pack(fill=tk.X, pady=2)
                ttk.Label(block_frame, text="BLOCK Count:").pack(side=tk.LEFT)
                block_label = ttk.Label(block_frame, text="0", font=('Arial', 12, 'bold'), foreground='red')
                block_label.pack(side=tk.RIGHT)

                total_frame = ttk.Frame(service_frame)
                total_frame.pack(fill=tk.X, pady=2)
                ttk.Label(total_frame, text="Total Count:").pack(side=tk.LEFT)
                total_label = ttk.Label(total_frame, text="0", font=('Arial', 12, 'bold'))
                total_label.pack(side=tk.RIGHT)

                ratio_frame = ttk.Frame(service_frame)
                ratio_frame.pack(fill=tk.X, pady=2)
                ttk.Label(ratio_frame, text="ALLOW Ratio:").pack(side=tk.LEFT)
                ratio_label = ttk.Label(ratio_frame, text="0.0%", font=('Arial', 12, 'bold'))
                ratio_label.pack(side=tk.RIGHT)

                progress_frame = ttk.Frame(service_frame)
                progress_frame.pack(fill=tk.X, pady=2)
                ttk.Label(progress_frame, text="ALLOW Rate:").pack(side=tk.LEFT)
                progress_bar = ttk.Progressbar(progress_frame, length=150, mode='determinate')
                progress_bar.pack(side=tk.RIGHT, padx=(10, 0))

                self.service_labels[service] = {
                    'allow': allow_label,
                    'block': block_label,
                    'total': total_label,
                    'ratio': ratio_label,
                    'progress': progress_bar
                }

        overall_frame = ttk.LabelFrame(right_frame, text="Overall EKS Statistics", padding=10)
        overall_frame.pack(fill=tk.X, pady=5)

        overall_left = ttk.Frame(overall_frame)
        overall_left.pack(side=tk.LEFT, fill=tk.X, expand=True)

        overall_right = ttk.Frame(overall_frame)
        overall_right.pack(side=tk.RIGHT, fill=tk.X, expand=True)

        total_overall_frame = ttk.Frame(overall_left)
        total_overall_frame.pack(fill=tk.X, pady=2)
        ttk.Label(total_overall_frame, text="Total All Requests:", font=('Arial', 12, 'bold')).pack(side=tk.LEFT)
        self.total_overall_label = ttk.Label(total_overall_frame, text="0", font=('Arial', 14, 'bold'), foreground='blue')
        self.total_overall_label.pack(side=tk.RIGHT)

        fast_overall_frame = ttk.Frame(overall_left)
        fast_overall_frame.pack(fill=tk.X, pady=2)
        ttk.Label(fast_overall_frame, text="Fast All Requests:", font=('Arial', 12, 'bold')).pack(side=tk.LEFT)
        self.fast_overall_label = ttk.Label(fast_overall_frame, text="0", font=('Arial', 14, 'bold'), foreground='green')
        self.fast_overall_label.pack(side=tk.RIGHT)

        pct_overall_frame = ttk.Frame(overall_right)
        pct_overall_frame.pack(fill=tk.X, pady=2)
        ttk.Label(pct_overall_frame, text="Overall Performance:", font=('Arial', 12, 'bold')).pack(side=tk.LEFT)
        self.pct_overall_label = ttk.Label(pct_overall_frame, text="0.0%", font=('Arial', 14, 'bold'), foreground='red')
        self.pct_overall_label.pack(side=tk.RIGHT)

        overall_progress_frame = ttk.Frame(overall_right)
        overall_progress_frame.pack(fill=tk.X, pady=5)
        ttk.Label(overall_progress_frame, text="Performance Bar:", font=('Arial', 12, 'bold')).pack(side=tk.LEFT)
        self.overall_progress = ttk.Progressbar(overall_progress_frame, length=200, mode='determinate')
        self.overall_progress.pack(side=tk.RIGHT, padx=(10, 0))

    def toggle_sound(self):
        self.sound_enabled = not self.sound_enabled
        if self.sound_enabled:
            self.sound_btn.config(text="🔊 Sound ON")
        else:
            self.sound_btn.config(text="🔇 Sound OFF")

    def parse_latency(self, latency_str):
        if 'ms' in latency_str:
            return float(latency_str.replace('ms', ''))
        elif 'μs' in latency_str or 'us' in latency_str:
            return float(latency_str.replace('μs', '').replace('us', '')) / 1000
        elif 's' in latency_str and 'ms' not in latency_str:
            return float(latency_str.replace('s', '')) * 1000
        return 0

    def batch_analyze_eks_logs(self, events, service_name):

        try:
            service_endpoints = {
                'user': '/v1/user',
                'product': '/v1/product',
                'stress': '/v1/stress'
            }

            endpoint = service_endpoints.get(service_name)
            if not endpoint:
                return

            error_count = 0
            for event in events:
                message = event['message']

                status_code = None
                latency_ms = None
                path = None

                stripped = message.lstrip()
                if stripped.startswith('{'):
                    try:
                        obj = json.loads(stripped)
                        path = obj.get('path', '')
                        status_code = obj.get('status') or obj.get('status_code')
                        latency_ms = obj.get('latency_ms') or obj.get('latency')
                    except (ValueError, json.JSONDecodeError):
                        pass

                if status_code is None or latency_ms is None:
                    if endpoint not in message:
                        continue
                    path = endpoint
                    status_match = re.search(r'\s(\d{3})\s', message)
                    if status_match:
                        status_code = int(status_match.group(1))
                    latency_match = re.search(r'(\d+(?:\.\d+)?(?:ms|μs|us|s))', message)
                    if latency_match:
                        latency_ms = self.parse_latency(latency_match.group(1))

                if not path or endpoint not in str(path):
                    continue
                if status_code is None or latency_ms is None:
                    continue

                if isinstance(status_code, int) and status_code >= 400:
                    error_count += 1

                self.total_requests[service_name] += 1
                lat_float = float(latency_ms)
                self.latencies[service_name].append(lat_float)
                self.current_second_latencies[service_name].append(lat_float)

                fast_threshold = 950 if service_name == 'stress' else 150
                if lat_float <= fast_threshold:
                    self.fast_requests[service_name] += 1

                slo_threshold = 1000 if service_name == 'stress' else 200
                if lat_float <= slo_threshold:
                    self.slo_requests[service_name] += 1

                if lat_float <= 5000:
                    self.fast_5s_requests[service_name] += 1

            if error_count > 0:
                self.error_requests[service_name] += error_count
                current_time = time.time()
                if self.sound_enabled and (current_time - self.last_sound_time) >= 5:

                    self.root.after(0, self.play_warning)
                    self.last_sound_time = current_time
        except Exception:
            pass

    def batch_analyze_waf_logs(self, events, service_name):

        try:
            for event in events:
                try:
                    waf_log = json.loads(event['message'])
                    action = waf_log.get('action', '').upper()

                    if action == 'ALLOW':
                        self.waf_allow[service_name] += 1
                    elif action == 'BLOCK':
                        self.waf_block[service_name] += 1

                    timestamp = datetime.fromtimestamp(event['timestamp'] / 1000).strftime('%H:%M:%S')
                    http_request = waf_log.get('httpRequest', {})
                    client_ip = http_request.get('clientIP', 'N/A')
                    uri = http_request.get('uri', 'N/A')

                    display_text = f"[{timestamp}] {service_name} | {client_ip} | {uri} | {action}"

                    log_entry = {
                        'display': display_text,
                        'full_data': event['message']
                    }

                    if action == 'ALLOW':
                        self.waf_logs['allow'].append(log_entry)
                    elif action == 'BLOCK':
                        self.waf_logs['block'].append(log_entry)
                        self._update_block_breakdown(waf_log)

                except json.JSONDecodeError:
                    continue
        except Exception:
            pass

    def _update_block_breakdown(self, waf_log):

        if not hasattr(self, 'waf_block_counters'):
            self.waf_block_counters = {
                'rule': {},
                'path': {},
                'ip': {},
                'ua': {},
                'query': {},
            }

        http_request = waf_log.get('httpRequest', {})
        rule_id = waf_log.get('terminatingRuleId', '(unknown)')
        path = http_request.get('uri', '-')
        ip = http_request.get('clientIP', '-')

        ua = '-'
        for h in http_request.get('headers', []):
            if h.get('name', '').lower() == 'user-agent':
                ua = h.get('value', '-')
                break

        query = http_request.get('args', '') or '(none)'

        def inc(d, k):
            d[k] = d.get(k, 0) + 1

        inc(self.waf_block_counters['rule'], rule_id)
        inc(self.waf_block_counters['path'], path)
        inc(self.waf_block_counters['ip'], ip)
        inc(self.waf_block_counters['ua'], ua[:60])
        inc(self.waf_block_counters['query'], query[:60])

    def get_current_second_p90(self, service_name):
        if service_name in self.p90_per_second and self.p90_per_second[service_name]:
            return self.p90_per_second[service_name][-1]
        return 0

    def calculate_and_store_second_p90(self):
        for service_name in ['user', 'product', 'stress']:
            if self.current_second_latencies[service_name]:
                p90 = self.calculate_p90_latency(self.current_second_latencies[service_name])
                self.p90_per_second[service_name].append(p90)
                self.current_second_latencies[service_name] = []
            else:
                self.p90_per_second[service_name].append(0)

    def calculate_p90_latency(self, latencies):
        if not latencies:
            return 0
        sorted_latencies = sorted(latencies)
        index = int(len(sorted_latencies) * 0.9)
        return sorted_latencies[min(index, len(sorted_latencies) - 1)]

    def update_statistics_display(self):
        for service in ['user', 'product', 'stress']:
            total = self.total_requests[service]
            slo = self.slo_requests[service]
            fast = self.fast_requests[service]
            fast_5s = self.fast_5s_requests[service]
            errors = self.error_requests[service]
            slo_pct = (slo / total * 100) if total > 0 else 0
            fast_pct = (fast / total * 100) if total > 0 else 0
            fast_5s_pct = (fast_5s / total * 100) if total > 0 else 0
            avg_latency = sum(self.latencies[service]) / len(self.latencies[service]) if self.latencies[service] else 0
            p90_latency = self.calculate_p90_latency(self.latencies[service])
            p90_sec_latency = self.get_current_second_p90(service)

            self.service_labels[service]['total'].config(text=str(total))
            self.service_labels[service]['slo'].config(text=str(slo))
            self.service_labels[service]['slo_pct'].config(text=f"{slo_pct:.1f}%")
            self.service_labels[service]['fast'].config(text=str(fast))
            self.service_labels[service]['fast_5s'].config(text=str(fast_5s))
            self.service_labels[service]['error'].config(text=str(errors))
            self.service_labels[service]['percentage'].config(text=f"{fast_pct:.1f}%")
            self.service_labels[service]['percentage_5s'].config(text=f"{fast_5s_pct:.1f}%")
            self.service_labels[service]['average'].config(text=f"{avg_latency:.1f}ms")
            self.service_labels[service]['p90'].config(text=f"{p90_latency:.1f}ms")
            self.service_labels[service]['p90_sec'].config(text=f"{p90_sec_latency:.1f}ms")

            if slo_pct >= 90:
                slo_color = 'green'
            elif slo_pct >= 80:
                slo_color = 'orange'
            else:
                slo_color = 'red'
            self.service_labels[service]['slo_pct'].config(foreground=slo_color)

            self.service_labels[service]['progress']['value'] = fast_pct
            self.service_labels[service]['progress_5s']['value'] = fast_5s_pct

            if fast_pct >= 80:
                color = 'green'
            elif fast_pct >= 60:
                color = 'orange'
            else:
                color = 'red'
            self.service_labels[service]['percentage'].config(foreground=color)

            if fast_5s_pct >= 95:
                color_5s = 'green'
            elif fast_5s_pct >= 90:
                color_5s = 'orange'
            else:
                color_5s = 'red'
            self.service_labels[service]['percentage_5s'].config(foreground=color_5s)

            if p90_latency <= 100:
                p90_color = 'green'
            elif p90_latency <= 200:
                p90_color = 'orange'
            else:
                p90_color = 'red'
            self.service_labels[service]['p90'].config(foreground=p90_color)

            if p90_sec_latency <= 100:
                p90_sec_color = 'green'
            elif p90_sec_latency <= 200:
                p90_sec_color = 'orange'
            else:
                p90_sec_color = 'red'
            self.service_labels[service]['p90_sec'].config(foreground=p90_sec_color)

        for service in ['waf-cf']:
            if service in self.service_labels:
                allow_count = self.waf_allow[service]
                block_count = self.waf_block[service]
                total_count = allow_count + block_count
                allow_ratio = (allow_count / total_count * 100) if total_count > 0 else 0

                self.service_labels[service]['allow'].config(text=str(allow_count))
                self.service_labels[service]['block'].config(text=str(block_count))
                self.service_labels[service]['total'].config(text=str(total_count))
                self.service_labels[service]['ratio'].config(text=f"{allow_ratio:.1f}%")
                self.service_labels[service]['progress']['value'] = allow_ratio

                if allow_ratio >= 95:
                    color = 'green'
                elif allow_ratio >= 90:
                    color = 'orange'
                else:
                    color = 'red'
                self.service_labels[service]['ratio'].config(foreground=color)

        eks_services = ['user', 'product', 'stress']
        total_all = sum(self.total_requests[s] for s in eks_services)
        fast_all = sum(self.fast_requests[s] for s in eks_services)
        fast_pct_all = (fast_all / total_all * 100) if total_all > 0 else 0

        self.total_overall_label.config(text=str(total_all))
        self.fast_overall_label.config(text=str(fast_all))
        self.pct_overall_label.config(text=f"{fast_pct_all:.1f}%")
        self.overall_progress['value'] = fast_pct_all

        if fast_pct_all >= 80:
            color = 'green'
        elif fast_pct_all >= 60:
            color = 'orange'
        else:
            color = 'red'
        self.pct_overall_label.config(foreground=color)

    def save_data(self):
        try:
            data_to_save = {
                'session_start': self.session_start_time,
                'last_update': datetime.now().isoformat(),
                'timestamps': list(self.timestamps),
                'rps_data': {name: list(self.data[name]) for name in self.log_groups.keys()},
                'total_requests': self.total_requests,
                'fast_requests': self.fast_requests,
                'fast_5s_requests': self.fast_5s_requests,
                'error_requests': self.error_requests,
                'latencies': self.latencies,
                'waf_allow': self.waf_allow,
                'waf_block': self.waf_block
            }

            with open(self.save_file, 'w') as f:
                json.dump(data_to_save, f, indent=2)

        except Exception as e:
            print(f"Error saving data: {e}")

    def load_previous_data(self):
        if not os.path.exists(self.save_file):
            return

        try:
            with open(self.save_file, 'r') as f:
                data = json.load(f)

            self.session_start_time = data.get('session_start')

            timestamps = data.get('timestamps', [])
            rps_data = data.get('rps_data', {})

            for timestamp in timestamps:
                self.timestamps.append(timestamp)

            for name in self.log_groups.keys():
                if name in rps_data:
                    for value in rps_data[name]:
                        self.data[name].append(value)

            self.total_requests = data.get('total_requests', {name: 0 for name in self.log_groups.keys()})
            self.fast_requests = data.get('fast_requests', {name: 0 for name in self.log_groups.keys()})
            self.fast_5s_requests = data.get('fast_5s_requests', {name: 0 for name in self.log_groups.keys()})
            self.error_requests = data.get('error_requests', {name: 0 for name in self.log_groups.keys()})
            self.latencies = data.get('latencies', {name: [] for name in self.log_groups.keys()})

            self.waf_allow = data.get('waf_allow', {'waf-cf': 0})
            self.waf_block = data.get('waf_block', {'waf-cf': 0})

            print(f"Previous data loaded: {len(timestamps)} data points")

        except Exception as e:
            print(f"Error loading previous data: {e}")
            self.total_requests = {name: 0 for name in self.log_groups.keys()}
            self.fast_requests = {name: 0 for name in self.log_groups.keys()}
            self.fast_5s_requests = {name: 0 for name in self.log_groups.keys()}
            self.error_requests = {name: 0 for name in self.log_groups.keys()}
            self.latencies = {name: [] for name in self.log_groups.keys()}
            self.waf_allow = {'waf-cf': 0}
            self.waf_block = {'waf-cf': 0}

    def reset_data(self):
        if messagebox.askyesno("Reset Data", "Are you sure you want to reset all data?"):
            self.timestamps.clear()
            for name in self.log_groups.keys():
                self.data[name].clear()

            self.total_requests = {name: 0 for name in self.log_groups.keys()}
            self.fast_requests = {name: 0 for name in self.log_groups.keys()}
            self.fast_5s_requests = {name: 0 for name in self.log_groups.keys()}
            self.error_requests = {name: 0 for name in self.log_groups.keys()}
            self.latencies = {name: [] for name in self.log_groups.keys()}
            self.waf_allow = {'waf-cf': 0}
            self.waf_block = {'waf-cf': 0}
            self.waf_data = {'waf-cf': deque(maxlen=10800)}
            self.waf_logs = {'allow': deque(maxlen=WAF_LOG_MAXLEN),
                             'block': deque(maxlen=WAF_LOG_MAXLEN)}
            self.session_start_time = None

            if os.path.exists(self.save_file):
                os.remove(self.save_file)

            if hasattr(self, 'allow_listbox'):
                self.allow_listbox.delete(0, tk.END)
            if hasattr(self, 'block_listbox'):
                self.block_listbox.delete(0, tk.END)

            self.update_statistics_display()
            self.update_waf_logs_display()
            self.update_graph()

            self.status_label.config(text="Data reset completed.")

    def setup_waf_logs_tab(self):
        main_frame = ttk.Frame(self.waf_logs_frame)
        main_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)

        control_frame = ttk.Frame(main_frame)
        control_frame.pack(fill=tk.X, pady=(0, 10))

        stats_frame = ttk.LabelFrame(control_frame, text="Real-time WAF Statistics", padding=5)
        stats_frame.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 10))

        stats_inner = ttk.Frame(stats_frame)
        stats_inner.pack(fill=tk.X)

        ttk.Label(stats_inner, text="ALLOW:").pack(side=tk.LEFT)
        self.waf_allow_count_label = ttk.Label(stats_inner, text="0", foreground='green', font=('Arial', 10, 'bold'))
        self.waf_allow_count_label.pack(side=tk.LEFT, padx=(5, 20))

        ttk.Label(stats_inner, text="BLOCK:").pack(side=tk.LEFT)
        self.waf_block_count_label = ttk.Label(stats_inner, text="0", foreground='red', font=('Arial', 10, 'bold'))
        self.waf_block_count_label.pack(side=tk.LEFT, padx=(5, 20))

        ttk.Label(stats_inner, text="Total Logs:").pack(side=tk.LEFT)
        self.waf_total_logs_label = ttk.Label(stats_inner, text="0", font=('Arial', 10, 'bold'))
        self.waf_total_logs_label.pack(side=tk.LEFT, padx=(5, 0))

        button_frame = ttk.Frame(control_frame)
        button_frame.pack(side=tk.RIGHT)

        ttk.Button(button_frame, text="Clear Logs", command=self.clear_waf_logs).pack(side=tk.LEFT, padx=5)
        ttk.Button(button_frame, text="Export Logs", command=self.export_waf_logs).pack(side=tk.LEFT, padx=5)

        logs_frame = ttk.Frame(main_frame)
        logs_frame.pack(fill=tk.BOTH, expand=True)

        allow_frame = ttk.LabelFrame(logs_frame, text="ALLOW Logs", padding=10)
        allow_frame.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=(0, 5))

        self.allow_listbox = tk.Listbox(allow_frame, font=('Courier', 8), fg='green')
        allow_scrollbar = ttk.Scrollbar(allow_frame, orient="vertical", command=self.allow_listbox.yview)
        self.allow_listbox.configure(yscrollcommand=allow_scrollbar.set)
        self.allow_listbox.bind('<Double-1>', lambda e: self.show_log_details('allow'))

        self.allow_listbox.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        allow_scrollbar.pack(side=tk.RIGHT, fill=tk.Y)

        block_frame = ttk.LabelFrame(logs_frame, text="BLOCK Logs", padding=10)
        block_frame.pack(side=tk.RIGHT, fill=tk.BOTH, expand=True, padx=(5, 0))

        self.block_listbox = tk.Listbox(block_frame, font=('Courier', 8), fg='red')
        block_scrollbar = ttk.Scrollbar(block_frame, orient="vertical", command=self.block_listbox.yview)
        self.block_listbox.configure(yscrollcommand=block_scrollbar.set)
        self.block_listbox.bind('<Double-1>', lambda e: self.show_log_details('block'))

        self.block_listbox.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        block_scrollbar.pack(side=tk.RIGHT, fill=tk.Y)

        analysis_frame = ttk.LabelFrame(main_frame, text="BLOCK Breakdown (Top 10 by category)", padding=10)
        analysis_frame.pack(fill=tk.X, pady=(10, 0))

        cols_frame = ttk.Frame(analysis_frame)
        cols_frame.pack(fill=tk.X)

        self.waf_breakdown_trees = {}
        categories = [
            ('rule', 'Blocked Rule'),
            ('path', 'URI Path'),
            ('ip', 'Client IP'),
            ('ua', 'User-Agent'),
            ('query', 'Query String'),
        ]

        for key, title in categories:
            col_frame = ttk.LabelFrame(cols_frame, text=title, padding=5)
            col_frame.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=2)
            tree = ttk.Treeview(col_frame, columns=('val', 'cnt'), show='headings', height=8)
            tree.heading('val', text=title)
            tree.heading('cnt', text='#')
            tree.column('val', width=160, anchor=tk.W)
            tree.column('cnt', width=40, anchor=tk.CENTER)
            tree.pack(fill=tk.BOTH, expand=True)
            self.waf_breakdown_trees[key] = tree

    def clear_waf_logs(self):
        self.waf_logs['allow'].clear()
        self.waf_logs['block'].clear()
        self.allow_listbox.delete(0, tk.END)
        self.block_listbox.delete(0, tk.END)

    def export_waf_logs(self):
        try:
            timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
            filename = f"waf_logs_{timestamp}.txt"

            with open(filename, 'w', encoding='utf-8') as f:
                f.write("=== WAF ALLOW LOGS ===\n")
                for log in self.waf_logs['allow']:
                    if isinstance(log, dict):
                        f.write(f"{log['display']}\n")
                    else:
                        f.write(f"{str(log)}\n")

                f.write("\n=== WAF BLOCK LOGS ===\n")
                for log in self.waf_logs['block']:
                    if isinstance(log, dict):
                        f.write(f"{log['display']}\n")
                    else:
                        f.write(f"{str(log)}\n")

            messagebox.showinfo("Export Complete", f"WAF logs exported to {filename}")
        except Exception as e:
            messagebox.showerror("Export Error", f"Failed to export logs: {str(e)}")

    def show_log_details(self, log_type):
        import json

        if log_type == 'allow':
            listbox = self.allow_listbox
            logs = self.waf_logs['allow']
        else:
            listbox = self.block_listbox
            logs = self.waf_logs['block']

        selection = listbox.curselection()
        if not selection:
            return

        index = selection[0]
        if index >= len(logs):
            return

        log_entry = logs[index]
        if isinstance(log_entry, dict):
            full_data = log_entry['full_data']
        else:
            return

        detail_window = tk.Toplevel(self.root)
        detail_window.title("WAF Log Details")
        detail_window.geometry("800x600")

        try:
            formatted_json = json.dumps(json.loads(full_data), indent=2, ensure_ascii=False)
        except:
            formatted_json = full_data

        text_frame = ttk.Frame(detail_window)
        text_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)

        text_widget = tk.Text(text_frame, wrap=tk.WORD, font=('Courier', 10))
        scrollbar = ttk.Scrollbar(text_frame, orient="vertical", command=text_widget.yview)
        text_widget.configure(yscrollcommand=scrollbar.set)

        text_widget.insert(tk.END, formatted_json)
        text_widget.config(state=tk.DISABLED)

        text_widget.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)

    def update_graph(self):
        if not self.timestamps:
            return

        colors = {'user': 'blue', 'product': 'green', 'stress': 'red', 'waf-cf': 'purple'}
        services = ['user', 'product', 'stress']
        waf_services = ['waf-cf']

        plt.ioff()

        for i, service in enumerate(services):
            self.axes[i].clear()

            if len(self.data[service]) > 0:
                data_points = list(self.data[service])

                if len(data_points) > 1000:
                    step = len(data_points) // 1000
                    data_points = data_points[::step]

                indices = list(range(len(data_points)))
                self.axes[i].plot(indices, data_points,
                               color=colors[service], linewidth=1.5)

            self.axes[i].set_title(f'{service.upper()} RPS')
            self.axes[i].set_ylabel('RPS')
            self.axes[i].grid(True, alpha=0.3)

            if len(self.timestamps) > 60:
                self.axes[i].tick_params(axis='x', which='major', labelsize=8)
                step = max(1, len(self.timestamps) // 12)
                ticks = range(0, len(self.timestamps), step)
                if ticks:
                    self.axes[i].set_xticks(list(ticks))
                    self.axes[i].set_xticklabels([self.timestamps[t] for t in ticks if t < len(self.timestamps)])

        self.axes[3].clear()
        for service in waf_services:
            if len(self.waf_data[service]) > 0:
                min_len = min(len(self.timestamps), len(self.waf_data[service]))
                data_points = list(self.waf_data[service])[-min_len:]

                if len(data_points) > 1000:
                    step = len(data_points) // 1000
                    data_points = data_points[::step]

                indices = list(range(len(data_points)))
                self.axes[3].plot(indices, data_points,
                               color=colors[service], linewidth=1.5, label=service.upper())

        self.axes[3].set_title('WAF-CF RPS')
        self.axes[3].set_ylabel('RPS')
        self.axes[3].grid(True, alpha=0.3)

        has_waf_data = any(len(self.waf_data[service]) > 0 for service in waf_services)
        if has_waf_data:
            self.axes[3].legend()

        if len(self.timestamps) > 60:
            self.axes[3].tick_params(axis='x', which='major', labelsize=8)
            step = max(1, len(self.timestamps) // 12)
            ticks = range(0, len(self.timestamps), step)
            if ticks:
                self.axes[3].set_xticks(list(ticks))
                self.axes[3].set_xticklabels([self.timestamps[t] for t in ticks if t < len(self.timestamps)])

        self.axes[-1].set_xlabel('Time')
        self.fig.tight_layout(pad=1.0)
        self.canvas.draw_idle()

        self.update_statistics_display()
        self.update_waf_logs_display()
        self.check_rps_spike()

        self.status_label.config(text=f"Updated: {datetime.now().strftime('%H:%M:%S')} - {len(self.timestamps)} pts")

    def update_waf_logs_display(self):
        allow_count = len(self.waf_logs['allow'])
        block_count = len(self.waf_logs['block'])
        total_count = allow_count + block_count

        if hasattr(self, 'waf_allow_count_label'):
            self.waf_allow_count_label.config(text=str(allow_count))
        if hasattr(self, 'waf_block_count_label'):
            self.waf_block_count_label.config(text=str(block_count))
        if hasattr(self, 'waf_total_logs_label'):
            self.waf_total_logs_label.config(text=str(total_count))

        MAX_DISPLAY = 500
        if hasattr(self, 'allow_listbox'):
            current_size = self.allow_listbox.size()
            allow_logs = list(self.waf_logs['allow'])[-MAX_DISPLAY:]
            if current_size != len(allow_logs):
                self.allow_listbox.delete(0, tk.END)
                for log in allow_logs:
                    text = log['display'] if isinstance(log, dict) else str(log)
                    self.allow_listbox.insert(tk.END, text)
                self.allow_listbox.yview_moveto(1.0)

        if hasattr(self, 'block_listbox'):
            current_size = self.block_listbox.size()
            block_logs = list(self.waf_logs['block'])[-MAX_DISPLAY:]
            if current_size != len(block_logs):
                self.block_listbox.delete(0, tk.END)
                for log in block_logs:
                    text = log['display'] if isinstance(log, dict) else str(log)
                    self.block_listbox.insert(tk.END, text)
                self.block_listbox.yview_moveto(1.0)

        if hasattr(self, 'waf_breakdown_trees') and hasattr(self, 'waf_block_counters'):
            for key, tree in self.waf_breakdown_trees.items():
                counter = self.waf_block_counters.get(key, {})
                top = sorted(counter.items(), key=lambda x: -x[1])[:10]
                tree.delete(*tree.get_children())
                for val, cnt in top:
                    tree.insert('', tk.END, values=(val, cnt))

    def fetch_pod_cpu(self):

        try:
            result = subprocess.run(
                ["kubectl", "top", "pods", "-n", KUBECTL_NAMESPACE, "--no-headers"],
                capture_output=True, text=True, timeout=8
            )
            pod_cpu = {}
            for line in result.stdout.strip().split('\n'):
                parts = line.split()
                if len(parts) < 3:
                    continue
                name = parts[0]
                cpu_str = parts[1]
                if cpu_str.endswith('m'):
                    cpu_m = int(cpu_str[:-1])
                else:
                    cpu_m = int(float(cpu_str) * 1000)
                pod_cpu[name] = cpu_m
            return pod_cpu
        except Exception as e:
            print(f"kubectl top error: {e}")
            return {}

    def fetch_pod_status(self):

        try:
            result = subprocess.run(
                ["kubectl", "get", "pods", "-n", KUBECTL_NAMESPACE,
                 "-o", "json"],
                capture_output=True, text=True, timeout=8
            )
            data = json.loads(result.stdout)
            pods = []
            for item in data.get('items', []):
                meta = item.get('metadata', {})
                spec = item.get('spec', {})
                status = item.get('status', {})

                name = meta.get('name', '')
                labels = meta.get('labels', {})
                app = labels.get('app', '-')
                node = spec.get('nodeName', '-')

                phase = status.get('phase', '-')

                container_statuses = status.get('containerStatuses', [])
                container_state = phase
                ready_count = 0
                total_count = len(container_statuses)
                restart_count = 0
                for cs in container_statuses:
                    if cs.get('ready'):
                        ready_count += 1
                    restart_count += cs.get('restartCount', 0)
                    state = cs.get('state', {})
                    if 'waiting' in state:
                        reason = state['waiting'].get('reason', '')
                        if reason:
                            container_state = reason
                    elif 'terminated' in state:
                        reason = state['terminated'].get('reason', '')
                        if reason:
                            container_state = reason

                ready_str = f"{ready_count}/{total_count}" if total_count else "0/0"

                creation_time = meta.get('creationTimestamp', '')
                age_str = '-'
                if creation_time:
                    try:
                        ct = datetime.fromisoformat(creation_time.replace('Z', '+00:00'))
                        delta = datetime.now(ct.tzinfo) - ct
                        secs = int(delta.total_seconds())
                        if secs < 60:
                            age_str = f"{secs}s"
                        elif secs < 3600:
                            age_str = f"{secs // 60}m"
                        elif secs < 86400:
                            age_str = f"{secs // 3600}h"
                        else:
                            age_str = f"{secs // 86400}d"
                    except Exception:
                        pass

                pods.append({
                    'name': name,
                    'app': app,
                    'status': container_state,
                    'ready': ready_str,
                    'ready_full': (ready_count == total_count) and total_count > 0,
                    'restarts': restart_count,
                    'node': node,
                    'age': age_str,
                })
            return pods
        except Exception as e:
            print(f"kubectl get pods error: {e}")
            return []

    def update_pod_cpu_display(self):

        if not hasattr(self, 'pod_cpu_labels'):
            return

        pod_cpu = self.fetch_pod_cpu()
        pods = self.fetch_pod_status()

        agg = {'user': [], 'product': [], 'stress': []}
        for name, cpu_m in pod_cpu.items():
            for svc in agg:
                if name.startswith(svc + '-'):
                    agg[svc].append(cpu_m)
                    break

        for svc in ['user', 'product', 'stress']:
            pod_count = len(agg[svc])
            total_cpu = sum(agg[svc])
            avg_cpu = (total_cpu / pod_count) if pod_count else 0
            max_cpu = max(agg[svc]) if agg[svc] else 0

            labels = self.pod_cpu_labels[svc]
            labels['pods'].config(text=str(pod_count))
            labels['total'].config(text=f"{total_cpu}m")
            labels['avg'].config(text=f"{avg_cpu:.0f}m")
            labels['max'].config(text=f"{max_cpu}m")

        if hasattr(self, 'pod_tree'):
            self.pod_tree.delete(*self.pod_tree.get_children())
            for p in pods:
                cpu_str = f"{pod_cpu.get(p['name'], '-')}m" if pod_cpu.get(p['name']) is not None else '-'
                tag = 'running' if p['status'] == 'Running' and p['ready_full'] else ''
                if p['status'] in ('Pending', 'ContainerCreating'):
                    tag = 'pending'
                elif p['status'] in ('CrashLoopBackOff', 'Error', 'ImagePullBackOff', 'ErrImagePull'):
                    tag = 'error'
                elif p['status'] == 'Running' and not p['ready_full']:
                    tag = 'not_ready'

                self.pod_tree.insert('', tk.END, values=(
                    p['name'], p['app'], p['status'], p['ready'],
                    p['restarts'], cpu_str, p['node'], p['age']
                ), tags=(tag,))

    def fetch_rps_data(self):
        now = datetime.now()
        end_time = now.replace(microsecond=0) - timedelta(seconds=5)
        start_time = end_time - timedelta(seconds=1)

        start_ms = int(start_time.timestamp() * 1000)
        end_ms = int(end_time.timestamp() * 1000)

        rps_data = {}

        def fetch_kubectl_data(name):

            try:

                since_sec = POLL_INTERVAL_SEC + 2
                result = subprocess.run(
                    ["kubectl", "logs", "-n", KUBECTL_NAMESPACE,
                     "-l", f"app={name}",
                     "--all-containers=true",
                     f"--since={since_sec}s",
                     "--tail=2000",
                     "--prefix=false"],
                    capture_output=True, text=True, timeout=8
                )
                lines = result.stdout.split('\n')
                events = []
                for line in lines:
                    line = line.strip()
                    if not line:
                        continue
                    h = hash(line)
                    if h in self.kubectl_seen[name]:
                        continue
                    self.kubectl_seen[name].append(h)
                    events.append({'message': line, 'timestamp': int(time.time() * 1000)})

                if events:
                    threading.Thread(target=self.save_log_to_file, args=(name, events), daemon=True).start()
                    threading.Thread(target=self.batch_analyze_eks_logs, args=(events, name), daemon=True).start()

                rps_per_sec = round(len(events) / POLL_INTERVAL_SEC)
                return name, rps_per_sec
            except subprocess.TimeoutExpired:
                print(f"kubectl logs timeout for {name}")
                return name, 0
            except Exception as e:
                print(f"kubectl logs error for {name}: {e}")
                return name, 0

        def fetch_log_group_data(name, log_group):
            try:

                if name in ('user', 'product', 'stress'):
                    return fetch_kubectl_data(name)

                if name == 'waf-cf':
                    client = self.client_us
                    waf_end_time = now.replace(microsecond=0) - timedelta(seconds=15)
                    waf_start_time = waf_end_time - timedelta(seconds=1)
                    use_start_ms = int(waf_start_time.timestamp() * 1000)
                    use_end_ms = int(waf_end_time.timestamp() * 1000)
                else:
                    client = self.client
                    use_start_ms = start_ms
                    use_end_ms = end_ms

                all_events = []
                next_token = None
                max_iterations = 200
                iteration = 0

                while iteration < max_iterations:
                    try:
                        params = {
                            'logGroupName': log_group,
                            'startTime': use_start_ms,
                            'endTime': use_end_ms
                        }

                        if next_token:
                            params['nextToken'] = next_token

                        response = client.filter_log_events(**params)
                        events = response['events']

                        if not events:
                            break

                        all_events.extend(events)

                        if 'nextToken' in response:
                            next_token = response['nextToken']
                            iteration += 1
                        else:
                            break

                    except Exception as e:
                        print(f"Pagination error for {name}: {e}")
                        break

                filtered_events = []
                total_in_timerange = 0

                for event in all_events:
                    event_time = event['timestamp']
                    if use_start_ms <= event_time < use_end_ms:
                        total_in_timerange += 1
                        message = event.get('message', '')

                        if name == 'user':
                            if '/v1/user' in message:
                                filtered_events.append(event)
                        elif name == 'product':
                            if '/v1/product' in message:
                                filtered_events.append(event)
                        elif name == 'stress':
                            if '/v1/stress' in message:
                                filtered_events.append(event)
                        elif name == 'waf-cf':
                            filtered_events.append(event)

                print(f"{name}: total_events={len(all_events)}, in_timerange={total_in_timerange}, filtered={len(filtered_events)}")

                if filtered_events:
                    threading.Thread(target=self.save_log_to_file, args=(name, filtered_events), daemon=True).start()

                    if name in ['user', 'product', 'stress']:
                        threading.Thread(target=self.batch_analyze_eks_logs, args=(filtered_events, name), daemon=True).start()
                    elif name == 'waf-cf':
                        threading.Thread(target=self.batch_analyze_waf_logs, args=(filtered_events, name), daemon=True).start()

                return name, len(filtered_events)

            except Exception as e:
                print(f"Error fetching from {log_group}: {e}")
                return name, 0

        with ThreadPoolExecutor(max_workers=4) as executor:
            futures = [executor.submit(fetch_log_group_data, name, log_group)
                      for name, log_group in self.log_groups.items()]

            for future in futures:
                result = future.result()
                name, count = result
                rps_data[name] = count

                if name == 'waf-cf':
                    self.waf_data[name].append(count)

        return rps_data

    def monitor_loop(self):
        while self.running:
            try:
                now = datetime.now()

                secs_to_next = POLL_INTERVAL_SEC - (now.second % POLL_INTERVAL_SEC)
                next_tick = now.replace(microsecond=0) + timedelta(seconds=secs_to_next)
                sleep_time = max(0.1, (next_tick - now).total_seconds())
                time.sleep(sleep_time)

                rps_data = self.fetch_rps_data()
                current_time = next_tick.strftime('%H:%M:%S')

                self.save_rps_to_file(current_time, rps_data)
                self.calculate_and_store_second_p90()

                self.timestamps.append(current_time)
                for name, rps in rps_data.items():
                    if name == 'waf-cf':
                        continue
                    else:
                        self.data[name].append(rps)

                self.root.after(0, self.update_graph)

                if len(self.timestamps) % 2 == 0:
                    self.root.after(0, self.update_pod_cpu_display)

                if len(self.timestamps) % 300 == 0:
                    self.save_data()
            except Exception:
                time.sleep(POLL_INTERVAL_SEC)
                continue

    def start_monitoring(self):
        if not self.running:
            self.running = True

            if not self.session_start_time:
                self.session_start_time = datetime.now().isoformat()

            self.monitor_thread = threading.Thread(target=self.monitor_loop)
            self.monitor_thread.daemon = True
            self.monitor_thread.start()

            self.status_indicator.config(fg='green')
            self.status_text.config(text="RUNNING")
            self.start_btn.config(state='disabled')
            self.stop_btn.config(state='normal')
            self.status_label.config(text="Monitoring started...")

    def stop_monitoring(self):
        if self.running:
            self.running = False
            self.save_data()

            self.status_indicator.config(fg='red')
            self.status_text.config(text="STOPPED")
            self.start_btn.config(state='normal')
            self.stop_btn.config(state='disabled')
            self.status_label.config(text="Monitoring stopped. Data saved.")

    def check_rps_spike(self):
        current_time = time.time()

        for service_name in ['user', 'product', 'stress']:
            if len(self.data[service_name]) >= 11:
                current_rps = self.data[service_name][-1]
                previous_10_rps = list(self.data[service_name])[-11:-1]

                if all(current_rps - prev_rps >= 100 for prev_rps in previous_10_rps):
                    if self.sound_enabled and (current_time - self.last_sound_time) >= 5:
                        try:

                            self.root.after(0, self.play_warning)

                            avg_prev = sum(previous_10_rps) / len(previous_10_rps)
                            notification.notify(
                                title="RPS Spike Alert!",
                                message=f"{service_name.upper()}: Current RPS {current_rps} is 100+ higher than all previous 10 (avg: {avg_prev:.1f})",
                                timeout=5
                            )

                            self.last_sound_time = current_time

                        except Exception as e:
                            print(f"Alert error: {e}")

                self.previous_rps[service_name] = current_rps

    def save_rps_to_file(self, timestamp, rps_data):
        try:
            new_line = f"{timestamp}"
            for service in ['user', 'product', 'stress', 'waf-cf']:
                rps = rps_data.get(service, 0)
                new_line += f",{service}:{rps}"
            new_line += "\n"

            lines = []
            if os.path.exists('rps.txt'):
                with open('rps.txt', 'r', encoding='utf-8') as f:
                    lines = f.readlines()

            lines.append(new_line)

            if len(lines) > 20:
                lines = lines[-20:]

            with open('rps.txt', 'w', encoding='utf-8') as f:
                f.writelines(lines)
        except Exception:
            pass

    def play_warning(self):

        if not self.mixer_ready:
            return
        try:
            pygame.mixer.music.load(self.warning_file)
            pygame.mixer.music.play()
        except Exception:
            pass

    def run(self):
        def on_closing():
            if self.running:
                self.stop_monitoring()
            else:
                self.save_data()
            self.root.destroy()
            exit()

        self.root.protocol("WM_DELETE_WINDOW", on_closing)

        if self.timestamps:
            self.update_graph()

        self.root.mainloop()

if __name__ == "__main__":
    app = RPSMonitor()
    app.run()
