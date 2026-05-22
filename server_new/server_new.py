from flask import Flask, jsonify, Response
import sqlite3
from flask import request
from datetime import datetime
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, utils
from cryptography.hazmat.primitives import serialization

from flask import render_template
from werkzeug.utils import secure_filename
import shutil

import hashlib
import base64
import os
import threading
import time

app = Flask(__name__)

#Store information of device
DATABASE = "devices.db"

#Check status ON/OFF of device
OFFLINE_TIMEOUT_SEC = 30

#version of firmware
CURRENT_FIRMWARE_NAME = None
FIRMWARE_VERSION = "0.0.0"
# =========================================================
# CONFIG
# =========================================================

FIRMWARE_PATH = CURRENT_FIRMWARE_NAME
PRIVATE_KEY_PATH = "private.pem"

CHUNK_SIZE = 512

# =========================================================
# LOAD RSA PRIVATE KEY
# =========================================================

with open(PRIVATE_KEY_PATH, "rb") as f:
    private_key = serialization.load_pem_private_key(
        f.read(),
        password=None
    )

# =========================================================
# GLOBAL
# =========================================================

firmware_data = b""

firmware_sha256 = b""

firmware_signature_b64 = ""

firmware_chunks = []

TOTAL_CHUNKS = 0

# =========================================================
# BUILD CHUNKS
# =========================================================

def build_firmware_chunks():

    global firmware_data
    global firmware_sha256
    global firmware_signature_b64
    global firmware_chunks
    global TOTAL_CHUNKS

    if not os.path.exists(CURRENT_FIRMWARE_NAME):
        raise Exception("Firmware file not found")

    # =====================================================
    # READ FIRMWARE
    # =====================================================

    with open(CURRENT_FIRMWARE_NAME, "rb") as f:
        firmware_data = f.read()

    print("====================================")
    print("Firmware loaded")
    print(f"Firmware size: {len(firmware_data)} bytes")
    print("====================================")

    # =====================================================
    # SHA256
    # =====================================================

    firmware_sha256 = hashlib.sha256(
        firmware_data
    ).digest()

    print("SHA256:")
    print(firmware_sha256.hex())

    # =====================================================
    # RSA SIGNATURE
    # =====================================================

    signature = private_key.sign(
        firmware_sha256,
        padding.PKCS1v15(),
        utils.Prehashed(hashes.SHA256())
    )

    firmware_signature_b64 = base64.b64encode(
        signature
    ).decode()

    print("RSA signature generated")

    # =====================================================
    # SPLIT HEX LINES
    # =====================================================

    lines = firmware_data.splitlines(
        keepends=True
    )

    # =====================================================
    # BUILD LINE-ALIGNED CHUNKS
    # =====================================================

    firmware_chunks = []

    current_chunk = b""

    for line in lines:

        # skip empty line
        if len(line) == 0:
            continue

        # prevent oversized line
        if len(line) > CHUNK_SIZE:
            raise Exception(
                f"HEX line too large: {len(line)}"
            )

        # push chunk if exceed
        if len(current_chunk) + len(line) > CHUNK_SIZE:

            firmware_chunks.append(current_chunk)

            current_chunk = b""

        current_chunk += line

    # last chunk
    if current_chunk:
        firmware_chunks.append(current_chunk)

    TOTAL_CHUNKS = len(firmware_chunks)

    print("====================================")
    print("Chunk build complete")
    print(f"Chunk size   : {CHUNK_SIZE}")
    print(f"Total chunks : {TOTAL_CHUNKS}")
    print("====================================")


# =========================================================
# BUILD METADATA
# =========================================================

def generate_metadata():

    return {

        "version": FIRMWARE_VERSION,

        "firmware_name": "app.hex",

        "size": len(firmware_data),

        "chunk_size": CHUNK_SIZE,

        "total_chunks": TOTAL_CHUNKS,

        # HEX STRING
        "sha256": firmware_sha256.hex(),

        # BASE64 STRING
        "signature": firmware_signature_b64
    }

# =========================================================
# INIT DATABASE
# =========================================================

def init_database():

    conn = sqlite3.connect(DATABASE)

    cursor = conn.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS devices (

            id INTEGER PRIMARY KEY AUTOINCREMENT,

            device_id TEXT UNIQUE,

            firmware_version TEXT,

            board TEXT,

            mac TEXT,

            ip_address TEXT,

            status TEXT,

            last_seen TEXT,

            created_at TEXT
        )
    """)

    conn.commit()

    conn.close()

    print("====================================")
    print("SQLite database initialized")
    print("====================================")

# =========================================================
# API: METADATA
# =========================================================

@app.route("/metadata")
def metadata():

    try:

        return jsonify(
            generate_metadata()
        )

    except Exception as e:

        return jsonify({
            "status": "error",
            "message": str(e)
        }), 500

# =========================================================
# API: FIRMWARE CHUNK
# =========================================================

@app.route("/firmware/<int:index>")
def firmware(index):

    if index < 0 or index >= TOTAL_CHUNKS:

        return jsonify({
            "status": "error",
            "message": "Chunk out of range"
        }), 404

    chunk = firmware_chunks[index]

    print(
        f"[SEND] Chunk {index}/{TOTAL_CHUNKS - 1} "
        f"({len(chunk)} bytes)"
    )

    return Response(
        chunk,
        mimetype="application/octet-stream"
    )

# =========================================================
# API: REGISTER DEVICE
# =========================================================

@app.route("/register", methods=["POST"])
def register_device():

    try:

        data = request.get_json()

        device_id = data.get("device_id")

        firmware_version = data.get(
            "firmware_version"
        )

        board = data.get("board")

        mac = data.get("mac")

        if not device_id:

            return jsonify({
                "status": "error",
                "message": "device_id missing"
            }), 400

        conn = sqlite3.connect(DATABASE)

        cursor = conn.cursor()

        now = datetime.now().isoformat()

        # ============================================
        # UPSERT DEVICE
        # ============================================

        cursor.execute("""

            INSERT INTO devices (

                device_id,
                firmware_version,
                board,
                mac,
                ip_address,
                status,
                last_seen,
                created_at

            )

            VALUES (?, ?, ?, ?, ?, ?, ?, ?)

            ON CONFLICT(device_id)

            DO UPDATE SET

                firmware_version=excluded.firmware_version,

                board=excluded.board,

                mac=excluded.mac,

                ip_address=excluded.ip_address,

                status='online',

                last_seen=excluded.last_seen

        """, (

            device_id,

            firmware_version,

            board,

            mac,

            request.remote_addr,

            "online",

            now,

            now
        ))

        conn.commit()

        conn.close()

        print("====================================")
        print("[DEVICE REGISTERED]")
        print(f"DEVICE : {device_id}")
        print(f"VERSION: {firmware_version}")
        print(f"IP     : {request.remote_addr}")
        print("====================================")

        return jsonify({
            "status": "ok"
        })

    except Exception as e:

        return jsonify({
            "status": "error",
            "message": str(e)
        }), 500

# =========================================================
# API: GET DEVICES
# =========================================================

@app.route("/devices")
def get_devices():

    conn = sqlite3.connect(DATABASE)

    conn.row_factory = sqlite3.Row

    cursor = conn.cursor()

    cursor.execute("""

        SELECT
            device_id,
            firmware_version,
            board,
            mac,
            ip_address,
            status,
            last_seen
        FROM devices

    """)

    rows = cursor.fetchall()

    conn.close()

    devices = []

    for row in rows:

        devices.append(dict(row))

    return jsonify(devices)

# =========================================================
# API: HEARTBEAT
# =========================================================

@app.route("/heartbeat", methods=["POST"])
def heartbeat():

    try:

        data = request.get_json()

        device_id = data.get("device_id")

        firmware_version = data.get(
            "firmware_version"
        )

        if not device_id:

            return jsonify({
                "status": "error",
                "message": "device_id missing"
            }), 400

        conn = sqlite3.connect(DATABASE)

        cursor = conn.cursor()

        now = datetime.now().isoformat()

        cursor.execute("""

            UPDATE devices

            SET

                firmware_version=?,

                ip_address=?,

                status='online',

                last_seen=?

            WHERE device_id=?

        """, (

            firmware_version,

            request.remote_addr,

            now,

            device_id
        ))

        conn.commit()

        conn.close()

        print(
            f"[HEARTBEAT] {device_id}"
        )

        return jsonify({
            "status": "ok"
        })

    except Exception as e:

        return jsonify({
            "status": "error",
            "message": str(e)
        }), 500

# =========================================================
# OFFLINE MONITOR
# =========================================================

def offline_monitor_task():

    while True:

        try:

            conn = sqlite3.connect(DATABASE)

            cursor = conn.cursor()

            now = datetime.now()

            cursor.execute("""

                SELECT
                    device_id,
                    last_seen

                FROM devices

            """)

            rows = cursor.fetchall()

            for row in rows:

                device_id = row[0]

                last_seen = row[1]

                if not last_seen:
                    continue

                last_seen_dt = datetime.fromisoformat(
                    last_seen
                )

                diff = (
                    now - last_seen_dt
                ).total_seconds()

                # =====================================
                # OFFLINE
                # =====================================

                if diff > OFFLINE_TIMEOUT_SEC:

                    cursor.execute("""

                        UPDATE devices

                        SET status='offline'

                        WHERE device_id=?

                    """, (device_id,))

                else:

                    cursor.execute("""

                        UPDATE devices

                        SET status='online'

                        WHERE device_id=?

                    """, (device_id,))

            conn.commit()

            conn.close()

        except Exception as e:

            print("[OFFLINE MONITOR ERROR]")
            print(e)

        time.sleep(5)


# =========================================================
# API: CHECK UPDATE
# =========================================================

@app.route("/check_update", methods=["POST"])
def check_update():

    try:

        data = request.get_json()

        device_id = data.get("device_id")

        current_version = data.get(
            "firmware_version"
        )

        if not device_id:

            return jsonify({
                "status": "error",
                "message": "device_id missing"
            }), 400

        # ============================================
        # VERSION COMPARE
        # ============================================

        update_available = (
            current_version != FIRMWARE_VERSION
        )

        print("====================================")
        print("[CHECK UPDATE]")
        print(f"DEVICE : {device_id}")
        print(f"CURRENT: {current_version}")
        print(f"LATEST : {FIRMWARE_VERSION}")
        print(f"UPDATE : {update_available}")
        print("====================================")

        return jsonify({

            "status": "ok",

            "update":
                update_available,

            "latest_version":
                FIRMWARE_VERSION
        })

    except Exception as e:

        return jsonify({
            "status": "error",
            "message": str(e)
        }), 500

@app.route("/")
def dashboard():

    return render_template(
        "index.html"
    )

@app.route("/deploy", methods=["POST"])
def deploy():

    global CURRENT_FIRMWARE_NAME
    global FIRMWARE_VERSION

    try:

        if "firmware" not in request.files:

            return jsonify({
                "status": "error",
                "message": "No firmware file"
            }), 400

        file = request.files["firmware"]

        version = request.form.get(
            "version"
        )

        if file.filename == "":

            return jsonify({
                "status": "error",
                "message": "Empty filename"
            }), 400

        # =====================================
        # CREATE UPLOADS FOLDER
        # =====================================

        os.makedirs(
            "uploads",
            exist_ok=True
        )

        # =====================================
        # SAVE FILE
        # =====================================

        filename = secure_filename(
            file.filename
        )

        upload_path = os.path.join(
            "uploads",
            filename
        )

        file.save(upload_path)

        # =====================================
        # COPY TO ACTIVE FIRMWARE
        # =====================================

        shutil.copy(
            upload_path,
            filename
        )

        # =====================================
        # UPDATE CURRENT FIRMWARE
        # =====================================

        CURRENT_FIRMWARE_NAME = filename

        FIRMWARE_VERSION = version

        # =====================================
        # REBUILD OTA
        # =====================================
    
        build_firmware_chunks()

        print("====================================")
        print("[NEW FIRMWARE DEPLOYED]")
        print(f"FILE   : {filename}")
        print(f"VERSION: {version}")
        print("====================================")

        return jsonify({

            "status": "ok",

            "firmware": filename,

            "version": version,

            "chunks": TOTAL_CHUNKS
        })

    except Exception as e:

        return jsonify({
            "status": "error",
            "message": str(e)
        }), 500

# =========================================================
# MAIN
# =========================================================

if __name__ == "__main__":

    init_database()

    if CURRENT_FIRMWARE_NAME:
        build_firmware_chunks()

    threading.Thread(
        target=offline_monitor_task,
        daemon=True
    ).start()

    app.run(
        host="0.0.0.0",
        port=5000,
        debug=False,
        threaded=True
    )