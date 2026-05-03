import requests
from bs4 import BeautifulSoup
import urllib.parse
import re
import datetime
import json
import os

# Create reports directory if it doesn't exist
os.makedirs('reports', exist_ok=True)

USER_AGENT = "VulnScanMini Educational Scanner"
TIMEOUT = 8

def validate_url(url):
    if not url.startswith('http://') and not url.startswith('https://'):
        return False, "URL must start with http:// or https://"
    return True, "Valid URL"

def normalize_url(url):
    return url.strip()

def fetch_page(url):
    headers = {'User-Agent': USER_AGENT}
    try:
        response = requests.get(url, headers=headers, timeout=TIMEOUT, allow_redirects=True)
        return True, response
    except requests.exceptions.Timeout:
        return False, "Connection timed out."
    except requests.exceptions.ConnectionError:
        return False, "Failed to connect to the target."
    except Exception as e:
        return False, str(e)

def extract_parameters(url):
    parsed_url = urllib.parse.urlparse(url)
    params = urllib.parse.parse_qs(parsed_url.query)
    return parsed_url, params

def scan_sql_injection(url):
    results = {
        "status": "Safe",
        "tested_params": [],
        "findings": [],
        "recommendations": "Use prepared statements, ORM parameterization, input validation, and proper error handling."
    }
    
    parsed_url, params = extract_parameters(url)
    if not params:
        results["status"] = "No parameters to test"
        return results

    # Common database error strings
    sql_errors = [
        "you have an error in your sql syntax",
        "warning: mysql",
        "unclosed quotation mark after the character string",
        "quoted string not properly terminated",
        "pg::syntaxerror:"
    ]
    
    test_payloads = ["'", "\"", ";"]
    
    for param in params:
        results["tested_params"].append(param)
        for payload in test_payloads:
            # Build new query string safely
            test_params = params.copy()
            # Append payload to the first value of the parameter
            test_params[param] = [test_params[param][0] + payload]
            
            new_query = urllib.parse.urlencode(test_params, doseq=True)
            test_url = urllib.parse.urlunparse(parsed_url._replace(query=new_query))
            
            success, response = fetch_page(test_url)
            if success:
                response_text = response.text.lower()
                for error in sql_errors:
                    if error in response_text:
                        results["status"] = "Possible Risk"
                        results["findings"].append(f"Potential SQL Injection indicator found in parameter: {param}. Reason: Response contained database-related error pattern ('{error}').")
                        break # Found an error for this param, no need to test other payloads
                        
    return results

def scan_xss_reflection(url):
    results = {
        "status": "Safe",
        "tested_params": [],
        "reflections_found": [],
        "recommendations": "Escape user input before rendering HTML, use Content Security Policy, sanitize input, and encode output properly."
    }
    
    parsed_url, params = extract_parameters(url)
    if not params:
        results["status"] = "No parameters to test"
        return results

    marker = "vsm_xss_test_string_123"
    
    for param in params:
        results["tested_params"].append(param)
        test_params = params.copy()
        test_params[param] = [marker]
        
        new_query = urllib.parse.urlencode(test_params, doseq=True)
        test_url = urllib.parse.urlunparse(parsed_url._replace(query=new_query))
        
        success, response = fetch_page(test_url)
        if success:
            if marker in response.text:
                results["status"] = "Possible Risk"
                results["reflections_found"].append(f"Reflected input indicator found in parameter: {param}. Reason: The exact test string appeared unescaped in the response.")
                
    return results

def check_security_headers(url):
    results = {
        "present_headers": [],
        "missing_headers": [],
        "recommendations": []
    }
    
    success, response = fetch_page(url)
    if not success:
        return results
        
    headers = {k.lower(): v for k, v in response.headers.items()}
    
    security_headers = {
        "content-security-policy": "Helps reduce XSS impact.",
        "x-frame-options": "Protects against Clickjacking.",
        "x-content-type-options": "Prevents MIME-sniffing.",
        "strict-transport-security": "Enforces HTTPS connections.",
        "referrer-policy": "Controls referrer information sent to other sites.",
        "permissions-policy": "Controls browser features available to the site."
    }
    
    for header, reason in security_headers.items():
        if header in headers:
            results["present_headers"].append(header)
        else:
            results["missing_headers"].append({"header": header, "risk": reason})
            results["recommendations"].append(f"Add {header} header. {reason}")
            
    return results

def analyze_forms(url):
    results = {
        "forms_found": 0,
        "form_details": [],
        "security_notes": []
    }
    
    success, response = fetch_page(url)
    if not success:
        return results
        
    soup = BeautifulSoup(response.text, 'html.parser')
    forms = soup.find_all('form')
    results["forms_found"] = len(forms)
    
    for idx, form in enumerate(forms):
        action = form.get('action', '')
        method = form.get('method', 'get').upper()
        inputs = form.find_all('input')
        
        input_details = []
        has_password = False
        
        for inp in inputs:
            inp_name = inp.get('name', 'unnamed')
            inp_type = inp.get('type', 'text').lower()
            if inp_type == 'password':
                has_password = True
            input_details.append({"name": inp_name, "type": inp_type})
            
        form_info = {
            "id": f"Form {idx + 1}",
            "action": action if action else "(empty / self)",
            "method": method,
            "inputs": input_details,
            "has_password": has_password
        }
        results["form_details"].append(form_info)
        
        if has_password and not url.startswith('https'):
            results["security_notes"].append(f"Form {idx + 1} contains a password field but the page is not using HTTPS.")
            
        if action.startswith('http://'):
            results["security_notes"].append(f"Form {idx + 1} submits data to an insecure HTTP endpoint.")
            
    return results

def calculate_risk_score(sqli, xss, headers, forms, url):
    score = 100
    
    # SQLi deductions
    if sqli.get("status") == "Possible Risk":
        score -= 40
        
    # XSS deductions
    if xss.get("status") == "Possible Risk":
        score -= 30
        
    # Headers deductions (max 20 points)
    missing_header_count = len(headers.get("missing_headers", []))
    score -= min(20, missing_header_count * 3)
    
    # Forms deductions
    if len(forms.get("security_notes", [])) > 0:
        score -= 10
        
    # HTTPS check
    if not url.startswith('https://'):
        score -= 10
        
    score = max(0, score) # Cap at 0
    
    risk_label = "Good"
    if score <= 30:
        risk_label = "High Risk"
    elif score <= 60:
        risk_label = "Medium Risk"
    elif score <= 80:
        risk_label = "Low Risk"
        
    return {
        "score": score,
        "label": risk_label,
        "summary": f"Overall security score is {score}/100. {risk_label}."
    }

def run_scan(url):
    is_valid, msg = validate_url(url)
    if not is_valid:
        return {"error": msg}
        
    url = normalize_url(url)
    
    # Test connection
    success, resp = fetch_page(url)
    if not success:
        return {"error": f"Failed to reach target: {resp}"}
        
    sqli_results = scan_sql_injection(url)
    xss_results = scan_xss_reflection(url)
    header_results = check_security_headers(url)
    form_results = analyze_forms(url)
    
    risk_score = calculate_risk_score(sqli_results, xss_results, header_results, form_results, url)
    
    report = {
        "target_url": url,
        "scan_time": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "risk_score": risk_score,
        "sql_injection": sqli_results,
        "xss_reflection": xss_results,
        "security_headers": header_results,
        "forms_analysis": form_results
    }
    
    # Generate report file
    report_filename = f"reports/scan_{datetime.datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
    try:
        with open(report_filename, 'w') as f:
            json.dump(report, f, indent=4)
        report["report_file"] = report_filename
    except Exception as e:
        print(f"Failed to save report: {e}")
        
    return report

def get_latest_report():
    import glob
    list_of_files = glob.glob('reports/*.json')
    if not list_of_files:
        return None
    latest_file = max(list_of_files, key=os.path.getctime)
    with open(latest_file, 'r') as f:
        return json.load(f)
