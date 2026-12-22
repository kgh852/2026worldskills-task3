#!/usr/bin/env python3
import argparse
import json
import re
import subprocess
import base64
import sys
from typing import Dict, List, Optional, Any
from urllib.parse import parse_qsl, unquote
import html

for _s in (sys.stdout, sys.stderr):
    try:
        _s.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

class WAFAnalyzer:
    def __init__(self, webacl_name: str, region: str = "us-east-1", viewer_country: str = "KR"):
        self.webacl_name = webacl_name

        self.viewer_country = viewer_country

        if region not in ["us-east-1", "ap-northeast-2"]:
            print(f"Invalid region '{region}'. Using 'us-east-1' instead.")
            region = "us-east-1"
        
        self.region = region
        
        if region == "us-east-1":
            self.scope = "CLOUDFRONT"
        else:
            self.scope = "REGIONAL"
        self.webacl_data = None
        self.rules = []
        self.default_action = {}
        self.regex_patterns = {}

    def fetch_webacl_rules(self) -> bool:

        try:

            cmd = ["aws", "wafv2", "list-web-acls", "--scope", self.scope, "--region", self.region]
            result = subprocess.run(cmd, capture_output=True, text=True, check=True)
            webacls = json.loads(result.stdout)
            
            webacl_id = None
            for webacl in webacls.get("WebACLs", []):
                if webacl["Name"] == self.webacl_name or webacl["Id"] == self.webacl_name:
                    webacl_id = webacl["Id"]
                    break
            
            if not webacl_id:
                print(f"Error: WebACL '{self.webacl_name}' not found")
                return False
            
            cmd = ["aws", "wafv2", "get-web-acl", "--scope", self.scope, "--id", webacl_id, "--name", self.webacl_name, "--region", self.region]
            result = subprocess.run(cmd, capture_output=True, text=True, check=True)
            self.webacl_data = json.loads(result.stdout)
            
            self.rules = self.webacl_data["WebACL"]["Rules"]
            self.default_action = self.webacl_data["WebACL"]["DefaultAction"]
            
            print(f"Fetched {len(self.rules)} rules from WebACL: {self.webacl_name}")
            
            self._fetch_regex_patterns()
            return True
            
        except Exception as e:
            print(f"Error fetching WebACL: {e}")
            return False

    def _fetch_regex_patterns(self):

        regex_arns = self._extract_regex_arns(self.rules)
        
        for arn in regex_arns:
            try:
                pattern_id = arn.split("/")[-1]
                pattern_name = arn.split("/")[-2] if "/" in arn else pattern_id
                
                cmd = ["aws", "wafv2", "get-regex-pattern-set", "--scope", self.scope, "--id", pattern_id, "--name", pattern_name, "--region", self.region]
                result = subprocess.run(cmd, capture_output=True, text=True, check=True)
                pattern_data = json.loads(result.stdout)
                
                patterns = [p["RegexString"] for p in pattern_data["RegexPatternSet"]["RegularExpressionList"]]
                self.regex_patterns[arn] = patterns
                
                print(f"Fetched {len(patterns)} regex patterns for {pattern_name}")
                
            except Exception as e:
                print(f"Warning: Could not fetch regex pattern: {e}")

    def _extract_regex_arns(self, data: Any) -> List[str]:

        arns = []
        
        if isinstance(data, dict):
            if "RegexPatternSetReferenceStatement" in data:
                arns.append(data["RegexPatternSetReferenceStatement"]["ARN"])
            for value in data.values():
                arns.extend(self._extract_regex_arns(value))
        elif isinstance(data, list):
            for item in data:
                arns.extend(self._extract_regex_arns(item))
        
        return arns

    def parse_traffic_file(self, traffic_file: str) -> List[Dict]:

        try:
            with open(traffic_file, 'r', encoding='utf-8', errors='ignore') as f:
                content = f.read()
            
            request_pattern = r'REQUEST \[[^\]]+\] (GET|POST|PUT|DELETE|PATCH) [^\n]+'
            matches = list(re.finditer(request_pattern, content))
            
            requests = []
            for i, match in enumerate(matches):
                start = match.start()

                if i + 1 < len(matches):
                    end = matches[i + 1].start()
                else:
                    end = len(content)
                
                section = content[start:end]
                request = self._parse_ngrep_request(section)
                if request:
                    requests.append(request)
            
            print(f"Parsed {len(requests)} requests from traffic file")
            return requests
            
        except Exception as e:
            print(f"Error parsing traffic file: {e}")
            return []

    def _parse_ngrep_request(self, section: str) -> Optional[Dict]:

        lines = section.strip().split('\n')
        if not lines:
            return None
        
        request_line = None
        for line in lines:
            if line.startswith('REQUEST ['):

                match = re.search(r'REQUEST \[[^\]]+\] (GET|POST|PUT|DELETE|PATCH) ([^\s]+)', line)
                if match:
                    method = match.group(1)
                    full_path = match.group(2)
                    break
        
        if not method or not full_path:
            return None
        
        if '?' in full_path:
            path, query_string = full_path.split('?', 1)
            query_params = dict(parse_qsl(query_string))
        else:
            path = full_path
            query_string = ""
            query_params = {}
        
        headers = {}
        body = ""
        in_request_section = False
        in_body = False
        
        for line in lines:
            line_stripped = line.strip()
            
            if line_stripped.startswith('T ') and '->' in line_stripped:
                in_request_section = True
                continue
                
            if not in_request_section:
                continue
            
            if ("RESPONSE" in line_stripped or 
                line_stripped.startswith("HTTP/1.") or 
                line_stripped == '#' or 
                line_stripped.startswith('─')):
                break
            
            if re.match(r'^(GET|POST|PUT|DELETE|PATCH)\s+', line_stripped):
                continue
                
            if line_stripped == '.' and not in_body:
                in_body = True
                continue
            
            if in_body:
                if line_stripped and line_stripped != '#':
                    body += line_stripped
                continue
            
            if not line_stripped or line_stripped.startswith('T '):
                continue
            
            if ':' in line_stripped and line_stripped.endswith('.'):
                key, value = line_stripped.split(':', 1)
                key = key.strip()
                value = value.strip().rstrip('.')
                
                if key and value:
                    headers[key.lower()] = value
        
        return {
            'method': method,
            'path': path,
            'query_string': query_string,
            'query_params': query_params,
            'headers': headers,
            'body': body.strip().rstrip('##')
        }

        lines = block.strip().split('\n')
        if not lines:
            return None
        
        first_line = lines[0].strip()
        match = re.match(r'(GET|POST|PUT|DELETE|PATCH)\s+([^\s]+)', first_line)
        if not match:
            return None
        
        method = match.group(1)
        full_path = match.group(2)
        
        if '?' in full_path:
            path, query_string = full_path.split('?', 1)
            query_params = dict(parse_qsl(query_string))
        else:
            path = full_path
            query_string = ""
            query_params = {}
        
        headers = {}
        body = ""
        in_body = False
        
        for line in lines[1:]:

            if (not line.strip() or line.strip() == '.') and not in_body:
                in_body = True
                continue
            
            if in_body:
                body += line + "\n"
            else:
                if ':' in line:
                    key, value = line.split(':', 1)
                    headers[key.strip().lower()] = value.strip()
        
        return {
            'method': method,
            'path': path,
            'query_string': query_string,
            'query_params': query_params,
            'headers': headers,
            'body': body.strip().rstrip('##')
        }

    def analyze_traffic(self, traffic_file: str = "..\\..\\traffic.txt"):

        print(f"Analyzing traffic file: {traffic_file}")
        
        if not self.fetch_webacl_rules():
            return
        
        requests = self.parse_traffic_file(traffic_file)
        if not requests:
            return
        
        allowed_count = 0
        blocked_count = 0
        
        print("\n" + "="*60)
        print("ANALYSIS SUMMARY")
        print("="*60)
        
        for i, request in enumerate(requests, 1):
            matching_rules, action = self._evaluate_request(request)
            
            if action == "BLOCK":
                blocked_count += 1
                print(f"\nRequest {i:3d}\t BLOCKED:")
            else:
                allowed_count += 1
                print(f"\nRequest {i:3d}\t ALLOWED:")
            
            print(f"\t   Method: {request['method']}")
            print(f"\t   Path: {request['path']}")
            if request['query_string']:
                print(f"\t   Query: {request['query_string']}")
            
            if request['headers']:
                print(f"\t   Headers:")
                for key, value in request['headers'].items():
                    print(f"\t     {key}: {value}")
            
            if request['method'] == 'POST' and request['body']:
                if action == "BLOCK":
                    highlighted_body = self._highlight_blocked_content(request, matching_rules)
                    print(f"\t   Body: {highlighted_body}")
                else:
                    print(f"\t   Body: {request['body']}")
            
            if matching_rules:
                print(f"\t   All matching rules: {', '.join(matching_rules)}")
                if action == "BLOCK":
                    blocking_rule = next((rule for rule in matching_rules if "BLOCK" in rule), matching_rules[0])
                    print(f"\t   Blocked by: {blocking_rule}")
                else:
                    print(f"\t   Allowed by: {matching_rules[0]}")
        
        total = len(requests)
        print(f"\n{'-'*50}")
        print(f"Total requests analyzed: {total}")
        print(f"Requests ALLOWED: {allowed_count}")
        print(f"Requests BLOCKED: {blocked_count}")
        print(f"Allow rate: {(allowed_count/total)*100:.1f}%")
        print(f"Block rate: {(blocked_count/total)*100:.1f}%")
        print(f"Traffic file: {traffic_file}")
        print(f"WebACL: {self.webacl_name} (scope: {self.scope})")

    def check_request_against_rules(self, request: Dict):

        matching_rules, final_action = self._evaluate_request(request)
        
        gui_rules = []
        for rule_str in matching_rules:

            if " (Priority: " in rule_str and ") - " in rule_str:
                name_part = rule_str.split(" (Priority: ")[0]
                priority_action = rule_str.split(" (Priority: ")[1]
                priority = int(priority_action.split(") - ")[0])
                action = priority_action.split(") - ")[1] if ") - " in priority_action else final_action
                
                gui_rules.append({
                    'name': name_part,
                    'priority': priority,
                    'action': action
                })
            else:

                gui_rules.append({
                    'name': rule_str,
                    'priority': 0,
                    'action': final_action
                })
        
        return gui_rules

    def _evaluate_request(self, request: Dict) -> tuple:

        matching_rules = []
        
        sorted_rules = sorted(self.rules, key=lambda x: x.get("Priority", 0))
        
        for rule in sorted_rules:
            rule_name = rule.get("Name", "Unknown")
            priority = rule.get("Priority", 0)
            
            if self._evaluate_statement(rule["Statement"], request):

                if "Action" in rule:
                    action = rule["Action"]
                    if "Block" in action:
                        matching_rules.append(f"{rule_name} (Priority: {priority}) - BLOCK")
                        return matching_rules, "BLOCK"
                    elif "Allow" in action:
                        matching_rules.append(f"{rule_name} (Priority: {priority}) - ALLOW")
                        return matching_rules, "ALLOW"
                    elif "Count" in action:
                        matching_rules.append(f"{rule_name} (Priority: {priority}) - COUNT")

                        continue
                elif "OverrideAction" in rule:
                    override = rule["OverrideAction"]
                    if "None" in override:

                        managed_result = self._evaluate_managed_rule_group(rule["Statement"], request)
                        if managed_result:
                            matching_rules.append(f"{rule_name} (Priority: {priority}) - {managed_result}")
                            if managed_result == "BLOCK":
                                return matching_rules, "BLOCK"
                    elif "Count" in override:
                        matching_rules.append(f"{rule_name} (Priority: {priority}) - COUNT")
                        continue
        
        default_is_block = "Block" in self.default_action
        return matching_rules, "BLOCK" if default_is_block else "ALLOW"

    def _evaluate_statement(self, statement: Dict, request: Dict) -> bool:

        if "ByteMatchStatement" in statement:
            return self._check_byte_match(statement["ByteMatchStatement"], request)
        elif "RegexPatternSetReferenceStatement" in statement:
            return self._check_regex_pattern(statement["RegexPatternSetReferenceStatement"], request)
        elif "SizeConstraintStatement" in statement:
            return self._check_size_constraint(statement["SizeConstraintStatement"], request)
        elif "ManagedRuleGroupStatement" in statement:
            return self._check_managed_rule(statement["ManagedRuleGroupStatement"], request)
        elif "AndStatement" in statement:
            return all(self._evaluate_statement(stmt, request) for stmt in statement["AndStatement"]["Statements"])
        elif "OrStatement" in statement:
            return any(self._evaluate_statement(stmt, request) for stmt in statement["OrStatement"]["Statements"])
        elif "GeoMatchStatement" in statement:
            return self._check_geo_match(statement["GeoMatchStatement"], request)
        elif "NotStatement" in statement:
            return not self._evaluate_statement(statement["NotStatement"]["Statement"], request)

        return False

    def _check_geo_match(self, statement: Dict, request: Dict) -> bool:

        headers = request.get('headers', {})
        country = (headers.get('cloudfront-viewer-country')
                   or headers.get('CloudFront-Viewer-Country')
                   or self.viewer_country)
        return country.strip().upper() in [
            c.upper() for c in statement.get("CountryCodes", [])
        ]

    def _check_managed_rule(self, statement: Dict, request: Dict) -> bool:

        result = self._evaluate_managed_rule_group({"ManagedRuleGroupStatement": statement}, request)
        return result == "BLOCK"

    def _check_byte_match(self, statement: Dict, request: Dict) -> bool:

        search_string = statement.get("SearchString", "")
        
        try:
            search_string = base64.b64decode(search_string).decode('utf-8', errors='ignore')
        except:

            pass
        
        field_value = self._get_field_value(statement.get("FieldToMatch", {}), request)
        if field_value is None:
            return False
        
        transformed_value = self._apply_transformations(field_value, statement.get("TextTransformations", []))
        constraint = statement.get("PositionalConstraint", "CONTAINS")
        
        if constraint == "EXACTLY":
            return transformed_value == search_string
        elif constraint == "STARTS_WITH":
            return transformed_value.startswith(search_string)
        elif constraint == "ENDS_WITH":
            return transformed_value.endswith(search_string)
        elif constraint == "CONTAINS":
            return search_string in transformed_value
        
        return False

    def _check_regex_pattern(self, statement: Dict, request: Dict) -> bool:

        arn = statement.get("ARN", "")
        field_value = self._get_field_value(statement.get("FieldToMatch", {}), request)
        
        if field_value is None:
            return False
        
        transformed_value = self._apply_transformations(field_value, statement.get("TextTransformations", []))
        patterns = self.regex_patterns.get(arn, [])
        
        for pattern in patterns:
            if re.search(pattern, transformed_value, re.IGNORECASE):
                return True
        
        return False

    def _check_size_constraint(self, statement: Dict, request: Dict) -> bool:

        field_value = self._get_field_value(statement.get("FieldToMatch", {}), request)
        if field_value is None:
            return False
        
        transformed_value = self._apply_transformations(field_value, statement.get("TextTransformations", []))
        size = statement.get("Size", 0)
        operator = statement.get("ComparisonOperator", "")
        value_size = len(transformed_value)
        
        if operator == "EQ":
            return value_size == size
        elif operator == "NE":
            return value_size != size
        elif operator == "LE":
            return value_size <= size
        elif operator == "LT":
            return value_size < size
        elif operator == "GE":
            return value_size >= size
        elif operator == "GT":
            return value_size > size
        
        return False

    def _evaluate_managed_rule_group(self, statement: Dict, request: Dict) -> Optional[str]:

        if "ManagedRuleGroupStatement" in statement:
            managed_stmt = statement["ManagedRuleGroupStatement"]
            vendor = managed_stmt.get("VendorName", "")
            name = managed_stmt.get("Name", "")
            
            if vendor == "AWS":
                if "SQLi" in name:
                    if self._check_comprehensive_sqli(request):
                        return "BLOCK"
                elif "XSS" in name:
                    if self._check_comprehensive_xss(request):
                        return "BLOCK"
                elif "CommonRuleSet" in name or "Core" in name:
                    if self._check_common_attacks(request):
                        return "BLOCK"
                elif "KnownBadInputs" in name:
                    if self._check_known_bad_inputs(request):
                        return "BLOCK"
                elif "AmazonIpReputationList" in name:
                    if self._check_ip_reputation(request):
                        return "BLOCK"
        
        return None

    def _check_comprehensive_sqli(self, request: Dict) -> bool:

        sqli_patterns = [

            r"union\s+select", r"union\s+all\s+select",

            r"and\s+1\s*=\s*1", r"or\s+1\s*=\s*1", r"and\s+1\s*=\s*2", r"or\s+1\s*=\s*2",
            r"'\s+and\s+'", r"'\s+or\s+'", r"'\s*=\s*'", r"'\s*!=\s*'",

            r"sleep\s*\(", r"waitfor\s+delay", r"benchmark\s*\(",

            r"extractvalue\s*\(", r"updatexml\s*\(", r"exp\s*\(",

            r";\s*drop\s+", r";\s*delete\s+", r";\s*insert\s+", r";\s*update\s+",

            r"--\s", r"/\*.*\*/", r"#.*",

            r"concat\s*\(", r"char\s*\(", r"ascii\s*\(", r"substring\s*\(",

            r"information_schema", r"sys\.databases", r"mysql\.user",

            r"0x[0-9a-f]+",

            r"having\s+", r"group\s+by\s+", r"order\s+by\s+", r"limit\s+",
        ]
        
        return self._check_patterns_in_request(sqli_patterns, request)

    def _check_comprehensive_xss(self, request: Dict) -> bool:

        xss_patterns = [

            r"<script[^>]*>", r"</script>", r"<script[^>]*/>",

            r"on\w+\s*=", r"onclick\s*=", r"onload\s*=", r"onerror\s*=",
            r"onmouseover\s*=", r"onfocus\s*=", r"onblur\s*=",

            r"javascript\s*:", r"vbscript\s*:", r"data\s*:",

            r"alert\s*\(", r"confirm\s*\(", r"prompt\s*\(",
            r"document\.", r"window\.", r"eval\s*\(",

            r"&#x?[0-9a-f]+;", r"%3c", r"%3e", r"%22", r"%27",

            r"<svg[^>]*>", r"<iframe[^>]*>", r"<object[^>]*>",
            r"<embed[^>]*>", r"<applet[^>]*>",

            r"expression\s*\(", r"@import", r"javascript\s*:",

            r"<meta[^>]*refresh", r"<meta[^>]*http-equiv",
        ]
        
        return self._check_patterns_in_request(xss_patterns, request)

    def _check_common_attacks(self, request: Dict) -> bool:

        attack_patterns = [

            r"\.\./", r"\.\.\\", r"%2e%2e%2f", r"%2e%2e\\",

            r";\s*cat\s+", r";\s*ls\s+", r";\s*pwd", r";\s*id",
            r"&&\s*", r"\|\|\s*", r"`.*`", r"\$\(.*\)",

            r"file://", r"php://", r"expect://", r"zip://",

            r"\(\|\(", r"\)\)\(", r"\*\)\(", r"\(\&\(",

            r"<!entity", r"<!doctype", r"<\?xml",

            r"<!--#", r"<!--\s*#",
        ]
        
        return self._check_patterns_in_request(attack_patterns, request)

    def _check_known_bad_inputs(self, request: Dict) -> bool:

        bad_patterns = [

            r"sqlmap", r"nikto", r"nessus", r"openvas", r"nmap",
            r"masscan", r"zap", r"burp", r"w3af", r"skipfish",

            r"acunetix", r"appscan", r"webscarab", r"paros",

            r"\.(php|asp|jsp|cgi|pl|py|rb|sh|bat|cmd|exe)(\?|$)",

            r"eval\s*\(", r"base64_decode", r"gzinflate",

            r"x-forwarded-for.*[;<>]", r"x-real-ip.*[;<>]",
        ]
        
        return self._check_patterns_in_request(bad_patterns, request)

    def _check_ip_reputation(self, request: Dict) -> bool:

        headers = request.get('headers', {})
        forwarded_for = headers.get('x-forwarded-for', '')
        real_ip = headers.get('x-real-ip', '')
        
        suspicious_patterns = [
            r"127\.0\.0\.1", r"localhost", r"0\.0\.0\.0",
            r"192\.168\.", r"10\.", r"172\.(1[6-9]|2[0-9]|3[01])\."
        ]
        
        for pattern in suspicious_patterns:
            if re.search(pattern, forwarded_for + " " + real_ip, re.IGNORECASE):
                return True
        
        return False

    def _check_patterns_in_request(self, patterns: List[str], request: Dict) -> bool:

        check_values = [
            request.get('path', ''),
            request.get('query_string', ''),
            request.get('body', ''),
            ' '.join(request.get('headers', {}).values()),
            ' '.join(request.get('query_params', {}).values()),
            request.get('method', '')
        ]
        
        full_text = ' '.join(check_values).lower()
        
        for pattern in patterns:
            if re.search(pattern, full_text, re.IGNORECASE):
                return True
        
        return False

        vendor = statement.get("VendorName", "")
        name = statement.get("Name", "")
        
        if vendor == "AWS" and "SQLi" in name:
            return self._check_sqli(request)
        elif vendor == "AWS" and "XSS" in name:
            return self._check_xss(request)
        
        return False

    def _check_sqli(self, request: Dict) -> bool:

        patterns = [
            r"union\s+select", r"insert\s+into", r"delete\s+from",
            r"drop\s+table", r"update\s+.*set", r"and\s+1\s*=\s*1",
            r"or\s+1\s*=\s*1", r"'.*or.*'"
        ]
        
        values = [
            request.get('path', ''),
            request.get('query_string', ''),
            request.get('body', ''),
            ' '.join(request.get('headers', {}).values())
        ]
        
        for value in values:
            for pattern in patterns:
                if re.search(pattern, value, re.IGNORECASE):
                    return True
        
        return False

    def _check_xss(self, request: Dict) -> bool:

        patterns = [
            r"<script", r"javascript:", r"onclick\s*=",
            r"onerror\s*=", r"onload\s*=", r"alert\s*\(",
            r"document\.cookie", r"/\*.*\*/"
        ]
        
        values = [
            request.get('path', ''),
            request.get('query_string', ''),
            request.get('body', ''),
            ' '.join(request.get('headers', {}).values())
        ]
        
        for value in values:
            for pattern in patterns:
                if re.search(pattern, value, re.IGNORECASE):
                    return True
        
        return False

    def _get_field_value(self, field_to_match: Dict, request: Dict) -> Optional[str]:

        if "UriPath" in field_to_match:
            return request.get('path', '')
        elif "QueryString" in field_to_match:
            return request.get('query_string', '')
        elif "Body" in field_to_match:
            return request.get('body', '')
        elif "Method" in field_to_match:
            return request.get('method', '')
        elif "SingleHeader" in field_to_match:
            header_name = field_to_match["SingleHeader"]["Name"].lower()
            return request.get('headers', {}).get(header_name, '')
        elif "Headers" in field_to_match:
            return self._extract_headers_value(field_to_match["Headers"], request)
        elif "SingleQueryArgument" in field_to_match:
            param_name = field_to_match["SingleQueryArgument"]["Name"]
            return request.get('query_params', {}).get(param_name, '')
        elif "AllQueryArguments" in field_to_match:
            return ' '.join(request.get('query_params', {}).values())
        elif "JsonBody" in field_to_match:
            return self._extract_json_body_value(field_to_match["JsonBody"], request)
        
        return None

    def _extract_headers_value(self, headers_config: Dict, request: Dict) -> str:

        match_pattern = headers_config.get("MatchPattern", {})
        match_scope = headers_config.get("MatchScope", "ALL")
        headers = request.get('headers', {})
        
        if "All" in match_pattern:
            if match_scope == "KEY":
                return ' '.join(headers.keys())
            elif match_scope == "VALUE":
                return ' '.join(headers.values())
            else:
                return ' '.join(f"{k}: {v}" for k, v in headers.items())
        elif "IncludedHeaders" in match_pattern:
            included = [h.lower() for h in match_pattern["IncludedHeaders"]]
            filtered = {k: v for k, v in headers.items() if k.lower() in included}
            if match_scope == "KEY":
                return ' '.join(filtered.keys())
            elif match_scope == "VALUE":
                return ' '.join(filtered.values())
            else:
                return ' '.join(f"{k}: {v}" for k, v in filtered.items())
        elif "ExcludedHeaders" in match_pattern:
            excluded = [h.lower() for h in match_pattern["ExcludedHeaders"]]
            filtered = {k: v for k, v in headers.items() if k.lower() not in excluded}
            if match_scope == "KEY":
                return ' '.join(filtered.keys())
            elif match_scope == "VALUE":
                return ' '.join(filtered.values())
            else:
                return ' '.join(f"{k}: {v}" for k, v in filtered.items())
        
        return ""

    def _extract_json_body_value(self, json_config: Dict, request: Dict) -> str:

        body = request.get('body', '')
        if not body:
            return ""
        
        try:
            json_data = json.loads(body)
            match_pattern = json_config.get("MatchPattern", {})
            match_scope = json_config.get("MatchScope", "ALL")
            
            if "All" in match_pattern:
                if match_scope == "KEY":
                    return ' '.join(self._get_all_keys(json_data))
                elif match_scope == "VALUE":
                    return ' '.join(str(v) for v in self._get_all_values(json_data))
                else:
                    return json.dumps(json_data)
            elif "IncludedPaths" in match_pattern:

                included_paths = match_pattern["IncludedPaths"]
                values = []
                for path in included_paths:
                    if path.startswith('/'):
                        path = path[1:]
                    if path in json_data:
                        values.append(str(json_data[path]))
                return ' '.join(values)
            
        except json.JSONDecodeError:
            return body
        
        return ""

    def _highlight_blocked_content(self, request: Dict, matching_rules: List[str]) -> str:

        body = request.get('body', '')
        if not body:
            return body
        
        blocking_rule_name = None
        for rule in matching_rules:
            if "BLOCK" in rule:
                blocking_rule_name = rule.split(" (Priority:")[0]
                break
        
        if not blocking_rule_name:
            return body
        
        blocking_rule = None
        for rule in self.rules:
            if rule.get("Name") == blocking_rule_name:
                blocking_rule = rule
                break
        
        if not blocking_rule:
            return body
        
        matched_value = self._get_matched_field_value(blocking_rule["Statement"], request)
        if matched_value and matched_value in body:

            highlighted = body.replace(matched_value, f"\033[91m{matched_value}\033[0m")
            return highlighted
        
        return body

    def _get_matched_field_value(self, statement: Dict, request: Dict) -> str:

        if "RegexPatternSetReferenceStatement" in statement:
            field_to_match = statement["RegexPatternSetReferenceStatement"]["FieldToMatch"]
            return self._extract_field_value(field_to_match, request)
        elif "ByteMatchStatement" in statement:
            field_to_match = statement["ByteMatchStatement"]["FieldToMatch"]
            return self._extract_field_value(field_to_match, request)
        elif "SqliMatchStatement" in statement:
            field_to_match = statement["SqliMatchStatement"]["FieldToMatch"]
            return self._extract_field_value(field_to_match, request)
        elif "XssMatchStatement" in statement:
            field_to_match = statement["XssMatchStatement"]["FieldToMatch"]
            return self._extract_field_value(field_to_match, request)
        
        return ""

    def _get_all_keys(self, data: Any) -> List[str]:

        keys = []
        if isinstance(data, dict):
            for key, value in data.items():
                keys.append(key)
                keys.extend(self._get_all_keys(value))
        elif isinstance(data, list):
            for item in data:
                keys.extend(self._get_all_keys(item))
        return keys

    def _get_all_values(self, data: Any) -> List[Any]:

        values = []
        if isinstance(data, dict):
            for value in data.values():
                if isinstance(value, (dict, list)):
                    values.extend(self._get_all_values(value))
                else:
                    values.append(value)
        elif isinstance(data, list):
            for item in data:
                if isinstance(item, (dict, list)):
                    values.extend(self._get_all_values(item))
                else:
                    values.append(item)
        return values

    def _apply_transformations(self, text: str, transformations: List[Dict]) -> str:

        result = text
        
        for transform in transformations:
            transform_type = transform.get("Type", "")
            
            if transform_type == "NONE":
                continue
            elif transform_type == "LOWERCASE":
                result = result.lower()
            elif transform_type == "UPPERCASE":
                result = result.upper()
            elif transform_type == "URL_DECODE":
                result = unquote(result)
            elif transform_type == "HTML_ENTITY_DECODE":
                result = html.unescape(result)
            elif transform_type == "BASE64_DECODE":
                try:
                    result = base64.b64decode(result).decode('utf-8', errors='ignore')
                except:
                    pass
            elif transform_type == "COMPRESS_WHITE_SPACE":
                result = re.sub(r'\s+', ' ', result).strip()
            elif transform_type == "REMOVE_NULLS":
                result = result.replace('\x00', '')
        
        return result

def main():

    parser = argparse.ArgumentParser(description="Analyze traffic against WAF WebACL rules")
    parser.add_argument("--webacl", required=True, help="WebACL name or ID")
    parser.add_argument("--region", default="us-east-1", choices=["us-east-1", "ap-northeast-2"], 
                       help="AWS region (us-east-1 for CloudFront, ap-northeast-2 for Regional)")
    parser.add_argument("--traffic-file", default="..\\..\\traffic.txt", help="Path to traffic file")
    parser.add_argument("--viewer-country", default="KR",
                        help="GeoMatch 평가 시 가정할 뷰어 국가코드 (기본 KR)")

    args = parser.parse_args()

    analyzer = WAFAnalyzer(args.webacl, args.region, args.viewer_country)
    analyzer.analyze_traffic(args.traffic_file)

if __name__ == "__main__":
    main()
