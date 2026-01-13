from mitmproxy import http
import re

def request(flow: http.HTTPFlow) -> None:
    url = flow.request.pretty_url
    headers = dict(flow.request.headers)
    content = flow.request.content.decode('utf-8', errors='ignore')
    
    print(f"[MITM] Request URL: {url}")
    if headers:
        print(f"[MITM] Headers: {headers}")
    if content:
        print(f"[MITM] Request Body: {content}")
    
    sensitive_patterns = [
        r'key=[^&]+', r'api_key=[^&]+', r'password=[^&]+', 
        r'Authorization: Bearer [^\s]+', r'[\w-]{32,}'
    ]
    for pattern in sensitive_patterns:
        for data in [url, content]:
            matches = re.findall(pattern, data)
            if matches:
                for match in matches:
                    print(f"[MITM] Sensitive data detected: {match}")

def response(flow: http.HTTPFlow) -> None:
    url = flow.request.pretty_url
    content = flow.response.content.decode('utf-8', errors='ignore')
    
    print(f"[MITM] Response from: {url}")
    if content:
        print(f"[MITM] Response Body: {content}")
    
    sensitive_patterns = [
        r'key=[^&]+', r'api_key=[^&]+', r'password=[^&]+', 
        r'{"access_token":"[^"]+"}', r'[\w-]{32,}', r'token=[^&]+'
    ]
    matches = re.findall('|'.join(sensitive_patterns), content)
    if matches:
        for match in matches:
            print(f"[MITM] Sensitive data in response: {match}")
