import re
import time
import json
import base64
import hashlib
import requests
from datetime import datetime
from flask import Flask, request, jsonify, Response, url_for
from bs4 import BeautifulSoup
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad

app = Flask(__name__)

# ============================================================
# CONFIGURATION (hardcoded values)
# ============================================================

# Pakistan Database
TARGET_BASE = "https://pakistandatabase.com"
TARGET_PATH = "/databases/sim.php"
ALLOW_UPSTREAM = True
MIN_INTERVAL = 1.0
LAST_CALL = {"ts": 0.0}

# IMPDS Configuration
SECRET_SEED = "APIMPDS$9712Q"
IV_STR = "AP4123IMPDS@12768F"
IMPDS_URL = "http://impds.nic.in/impdsmobileapi/api/getrationcard"
TOKEN = "91f01a0a96c526d28e4d0c1189e80459"
IMPDS_USER_AGENT = "Dalvik/2.1.0 (Linux; U; Android 14; 22101320I Build/UKQ1.240624.001)"

# Vehicle/DL/Challan Configuration
VEHICLE_API = "https://rtovehicleinfo.com/new_project/api/vehicle-info"
CHALLAN_API = "https://vahanx.in/challan-search/"
DL_API = "https://vahanx.in/dl-search/"
HEADERS = {
    "Content-Type": "application/json",
    "x-api-key": "f70cc0cc33617d1903db6c69d008db1",
    "User-Agent": "Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 Chrome/129.0 Mobile Safari/537.36",
    "Connection": "Keep-Alive",
    "Accept-Encoding": "gzip"
}

# ============================================================
# PAKISTAN CNIC / MOBILE LOOKUP
# ============================================================
def is_mobile(value: str) -> bool:
    return bool(re.fullmatch(r"92\d{9,12}", (value or "").strip()))

def is_cnic(value: str) -> bool:
    return bool(re.fullmatch(r"\d{13}", (value or "").strip()))

def classify_query(value: str):
    v = value.strip()
    if is_mobile(v):
        return "mobile", v
    if is_cnic(v):
        return "cnic", v
    raise ValueError("Invalid query. Use mobile with country code (92...) or CNIC (13 digits).")

def rate_limit_wait():
    now = time.time()
    elapsed = now - LAST_CALL["ts"]
    if elapsed < MIN_INTERVAL:
        time.sleep(MIN_INTERVAL - elapsed)
    LAST_CALL["ts"] = time.time()

def fetch_upstream(query_value: str):
    if not ALLOW_UPSTREAM:
        raise PermissionError("Upstream fetching disabled.")
    rate_limit_wait()
    session = requests.Session()
    headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
        "Referer": TARGET_BASE.rstrip("/") + "/",
        "Accept-Language": "en-US,en;q=0.9",
    }
    url = TARGET_BASE.rstrip("/") + TARGET_PATH
    resp = session.post(url, headers=headers, data={"search_query": query_value}, timeout=20)
    resp.raise_for_status()
    return resp.text

def parse_table(html: str):
    soup = BeautifulSoup(html, "html.parser")
    table = soup.find("table", {"class": "api-response"}) or soup.find("table")
    if not table:
        return []
    tbody = table.find("tbody")
    if not tbody:
        return []
    results = []
    for tr in tbody.find_all("tr"):
        cols = [td.get_text(strip=True) for td in tr.find_all("td")]
        results.append({
            "mobile": cols[0] if len(cols) > 0 else None,
            "name": cols[1] if len(cols) > 1 else None,
            "cnic": cols[2] if len(cols) > 2 else None,
            "address": cols[3] if len(cols) > 3 else None,
        })
    return results

@app.route("/api/pakistan/lookup", methods=["GET", "POST"])
def pakistan_lookup():
    pretty = request.args.get("pretty") in ("1", "true", "True")
    q = None
    if request.method == "POST":
        data = request.get_json(force=True, silent=True) or {}
        q = data.get("query")
    else:
        q = request.args.get("query")
    if not q:
        return jsonify({"error": "Missing query parameter"}), 400
    try:
        qtype, normalized = classify_query(q)
        html = fetch_upstream(normalized)
        results = parse_table(html)
        return jsonify({
            "query": normalized,
            "query_type": qtype,
            "results_count": len(results),
            "results": results,

        })
    except Exception as e:
        return jsonify({"error": str(e)}), 500

# ============================================================
# IMPDS FUNCTIONS
# ============================================================
def get_md5_hex(input_string: str) -> str:
    return hashlib.md5(input_string.encode('iso-8859-1')).hexdigest()

def generate_session_id() -> str:
    timestamp = datetime.now().strftime("%Y%m%d%H%M%S")
    return "28" + timestamp

def generate_key_material(session_id: str) -> str:
    inner_hash = get_md5_hex(SECRET_SEED)
    combined_string = inner_hash + session_id
    return get_md5_hex(combined_string)

def derive_aes_key(key_material: str) -> bytes:
    sha256 = hashlib.sha256(key_material.encode('utf-8')).digest()
    return sha256[:16]

def encrypt_payload(plaintext_id: str, session_id: str) -> str:
    key_material = generate_key_material(session_id)
    aes_key = derive_aes_key(key_material)
    iv = IV_STR.encode('utf-8')[:16]
    cipher = AES.new(aes_key, AES.MODE_CBC, iv)
    data_bytes = plaintext_id.encode('utf-8')
    padded_data = pad(data_bytes, AES.block_size, style='pkcs7')
    ciphertext = cipher.encrypt(padded_data)
    b64_encoded_inner = base64.b64encode(ciphertext)
    b64_double_encoded = base64.b64encode(b64_encoded_inner)
    return b64_double_encoded.decode('utf-8')

@app.route("/api/family/search", methods=["GET"])
def impds_search():
    aadhaar = request.args.get("aadhaar")
    if not aadhaar or not aadhaar.isdigit() or len(aadhaar) != 12:
        return jsonify({"error": "Invalid Aadhaar number. Must be 12 digits."}), 400
    session_id = generate_session_id()
    encrypted_id = encrypt_payload(aadhaar, session_id)
    headers = {'User-Agent': IMPDS_USER_AGENT, 'Content-Type': 'application/json; charset=utf-8'}
    payload = {
        "id": encrypted_id,
        "idType": "U",
        "userName": "IMPDS",
        "token": TOKEN,
        "sessionId": session_id
    }
    try:
        response = requests.post(IMPDS_URL, headers=headers, json=payload, timeout=15)
        return jsonify(response.json()), 200
    except requests.exceptions.RequestException as e:
        return jsonify({"error": f"IMPDS network error: {str(e)}"}), 500

# ============================================================
# DL FUNCTIONS
# ============================================================
def extract_dl_data(html: str) -> dict:
    soup = BeautifulSoup(html, "html.parser")
    def get_value(label: str):
        el = soup.find("span", string=lambda x: x and x.strip().lower() == label.lower())
        if el:
            p_tag = el.find_next("p")
            return p_tag.get_text(strip=True) if p_tag else None
        return None
    return {
        "license_number": get_value("License Number"),
        "holder_name": get_value("Holder Name"),
        "father_name": get_value("Father's Name"),
        "dob": get_value("Date of Birth"),
        "gender": get_value("Gender"),
        "status": get_value("Current Status")
    }

@app.route("/api/search", methods=["GET"])
def dl_search():
    licence_no = request.args.get("licence")
    if not licence_no:
        return jsonify({"error": "Missing licence parameter"}), 400
    resp = requests.get(f"{DL_API}{licence_no}", timeout=15)
    if resp.status_code != 200:
        return jsonify({"error": "DL not found or service unavailable"}), 404
    data = extract_dl_data(resp.text)
    return jsonify(data)

# ============================================================
# VEHICLE / CHALLAN FUNCTIONS
# ============================================================
def extract_challan_data(html: str, vehicle_number: str) -> dict:
    soup = BeautifulSoup(html, "html.parser")
    challans = []
    for idx, card in enumerate(soup.select(".echallan-card"), start=1):
        challan_id = card.select_one(".echallan-card-header p")
        challan_id = challan_id.get_text(strip=True).replace("#", "") if challan_id else None
        status = card.select_one(".echallan-card-header span")
        status = status.get_text(strip=True) if status else "UNKNOWN"
        challans.append({
            "challan_no": idx,
            "number": challan_id,
            "status": status
        })
    return {"vehicle": vehicle_number.lower(), "total_challans": len(challans), "challans": challans}

@app.route("/api/search", methods=["GET"])
def vehicle_search():
    vehicle_no = request.args.get("vehicle")
    if not vehicle_no:
        return jsonify({"error": "Missing vehicle parameter"}), 400
    try:
        payload = {"vehicleId": vehicle_no}
        v_resp = requests.post(VEHICLE_API, headers=HEADERS, json=payload, timeout=15)
        vehicle_data = v_resp.json()
        c_resp = requests.get(f"{CHALLAN_API}{vehicle_no}", timeout=15)
        challan_data = extract_challan_data(c_resp.text, vehicle_no)
        return jsonify({
            "vehicle_info": vehicle_data,
            "challan_info": challan_data
        }), 200
    except Exception as e:
        return jsonify({"error": str(e)}), 500

# ============================================================
# HEALTH ENDPOINT
# ============================================================
@app.route("/health", methods=["GET"])
def health():
    return jsonify({"status": "ok"})

# ============================================================
# RUN APP
# ============================================================
if __name__ == "__main__":
    print(f"🚀 Combined API running |")
    app.run(host="0.0.0.0", port=5000, debug=True)
