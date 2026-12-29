"""
VOS Reporting Helpers

Helper functions to capture HTTP requests/responses and extract full function code
for comprehensive reporting.
"""

import re
import httpx
from typing import Dict, Any, Optional, Tuple
from vos.reporting import HTTPRequest, HTTPResponse


class HTTPClientWithCapture:
    """HTTP client that captures requests and responses"""
    
    def __init__(self):
        self.client = httpx.Client()
        self.captured_requests = []
        self.captured_responses = []
    
    def request(
        self,
        method: str,
        url: str,
        headers: Dict[str, str] = None,
        data: Any = None,
        json: Any = None,
        **kwargs
    ) -> Tuple[HTTPRequest, HTTPResponse]:
        """Make HTTP request and capture details"""
        
        # Make request
        if json:
            response = self.client.request(method, url, json=json, headers=headers, **kwargs)
        elif data:
            response = self.client.request(method, url, data=data, headers=headers, **kwargs)
        else:
            response = self.client.request(method, url, headers=headers, **kwargs)
        
        # Capture request
        request = HTTPRequest(
            method=method,
            url=url,
            headers=dict(response.request.headers),
            body=str(response.request.content.decode('utf-8', errors='ignore')) if response.request.content else None,
            parameters=kwargs.get('params', {})
        )
        
        # Capture response
        response_obj = HTTPResponse(
            status_code=response.status_code,
            headers=dict(response.headers),
            body=response.text[:2000] if response.text else None  # Limit to 2000 chars
        )
        
        self.captured_requests.append(request)
        self.captured_responses.append(response_obj)
        
        return request, response_obj
    
    def get(self, url: str, **kwargs) -> Tuple[HTTPRequest, HTTPResponse]:
        """GET request"""
        return self.request("GET", url, **kwargs)
    
    def post(self, url: str, **kwargs) -> Tuple[HTTPRequest, HTTPResponse]:
        """POST request"""
        return self.request("POST", url, **kwargs)
    
    def put(self, url: str, **kwargs) -> Tuple[HTTPRequest, HTTPResponse]:
        """PUT request"""
        return self.request("PUT", url, **kwargs)
    
    def delete(self, url: str, **kwargs) -> Tuple[HTTPRequest, HTTPResponse]:
        """DELETE request"""
        return self.request("DELETE", url, **kwargs)


def extract_full_function_code(file_path: str, function_name: str, line_number: int) -> Optional[str]:
    """
    Extract complete function code from file
    
    Args:
        file_path: Path to source file
        function_name: Name of function to extract
        line_number: Line number where function starts
        
    Returns:
        Complete function code or None if not found
    """
    try:
        with open(file_path, 'r', encoding='utf-8') as f:
            lines = f.readlines()
        
        # Find function start
        start_line = line_number - 1  # Convert to 0-indexed
        
        # Look backwards to find function definition
        func_start = start_line
        for i in range(start_line, max(0, start_line - 50), -1):
            line = lines[i].strip()
            if (line.startswith('def ') or line.startswith('function ') or 
                line.startswith('const ') or line.startswith('export ') or
                re.search(r'^\s*\w+\s*\(.*\)\s*{', line)):
                func_start = i
                break
        
        # Find function end by counting braces
        brace_count = 0
        func_end = func_start
        
        for i in range(func_start, len(lines)):
            line = lines[i]
            brace_count += line.count('{') - line.count('}')
            
            if brace_count == 0 and i > func_start:
                func_end = i
                break
        
        # Extract function code
        func_lines = lines[func_start:func_end + 1]
        return ''.join(func_lines)
    
    except Exception as e:
        print(f"Error extracting function code: {e}")
        return None


def create_http_request_from_curl(curl_command: str) -> Optional[HTTPRequest]:
    """
    Parse curl command and create HTTPRequest object
    
    Args:
        curl_command: Curl command string
        
    Returns:
        HTTPRequest object or None if parsing failed
    """
    try:
        # Extract method
        method_match = re.search(r'curl\s+(?:-X\s+(\w+))?', curl_command)
        method = method_match.group(1) if method_match and method_match.group(1) else 'GET'
        
        # Extract URL
        url_match = re.search(r"curl\s+(?:-X\s+\w+\s+)?['\"]([^'\"]+)['\"]", curl_command)
        if not url_match:
            url_match = re.search(r'curl\s+(?:-X\s+\w+\s+)?(\S+)', curl_command)
        
        url = url_match.group(1) if url_match else ''
        
        # Extract headers
        headers = {}
        header_matches = re.findall(r"-H\s+['\"]([^:]+):\s*([^'\"]+)['\"]", curl_command)
        for key, value in header_matches:
            headers[key.strip()] = value.strip()
        
        # Extract body
        body_match = re.search(r"-d\s+['\"]([^'\"]+)['\"]", curl_command)
        body = body_match.group(1) if body_match else None
        
        return HTTPRequest(
            method=method,
            url=url,
            headers=headers,
            body=body
        )
    
    except Exception as e:
        print(f"Error parsing curl command: {e}")
        return None


def format_http_interaction(request: HTTPRequest, response: HTTPResponse) -> str:
    """
    Format HTTP request/response pair for display
    
    Args:
        request: HTTPRequest object
        response: HTTPResponse object
        
    Returns:
        Formatted string
    """
    lines = []
    
    # Request
    lines.append("=" * 80)
    lines.append("HTTP REQUEST")
    lines.append("=" * 80)
    lines.append(request.to_string())
    lines.append("")
    lines.append("Curl Command:")
    lines.append(request.to_curl())
    lines.append("")
    
    # Response
    lines.append("=" * 80)
    lines.append("HTTP RESPONSE")
    lines.append("=" * 80)
    lines.append(response.to_string())
    lines.append("")
    
    return "\n".join(lines)