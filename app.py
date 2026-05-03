from flask import Flask, render_template, request, jsonify, Response
import scanner
import json

app = Flask(__name__)

@app.route('/')
def index():
    return render_template('index.html')


@app.route('/scan', methods=['POST'])
def scan():
    data = request.json
    url = data.get('url')
    permission_granted = data.get('permission_granted')
    if not permission_granted:
        return jsonify({"error": "Permission not granted to scan the target."}), 403
    if not url:
        return jsonify({"error": "Target URL is required."}), 400
    report = scanner.run_scan(url)
    return jsonify(report)

@app.route('/download/json', methods=['GET'])
def download_json():
    report = scanner.get_latest_report()
    if not report:
        return jsonify({"error": "No reports found."}), 404
    response = Response(
        response=json.dumps(report, indent=4),
        mimetype="application/json",
        status=200
    )
    response.headers["Content-Disposition"] = "attachment; filename=latest_scan_report.json"
    return response

@app.route('/health', methods=['GET'])
def health():
    return jsonify({"status": "healthy"}), 200

if __name__ == '__main__':
    app.run(debug=True, port=5000)
