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
OTA_ENABLED = False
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
# GET HEX ADDRESSES from HEX FILE
# =========================================================

def get_hex_addresses(hex_path):

    upper_addr = 0

    min_addr = None
    max_addr = None

    with open(hex_path, "r") as f:

        for line in f:

            line = line.strip()

            if not line.startswith(":"):
                continue

            record_len = int(line[1:3], 16)

            addr = int(line[3:7], 16)

            record_type = int(line[7:9], 16)

            data = line[9:9 + record_len * 2]

            # ====================================
            # EXTENDED LINEAR ADDRESS
            # ====================================

            if record_type == 0x04:

                upper_addr = int(data, 16) << 16

            # ====================================
            # DATA RECORD
            # ====================================

            elif record_type == 0x00:

                absolute_addr = upper_addr + addr

                if min_addr is None:
                    min_addr = absolute_addr

                if max_addr is None:
                    max_addr = absolute_addr

                max_addr = max(
                    max_addr,
                    absolute_addr + record_len
                )

    return min_addr, max_addr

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
            active_addr TEXT,
            rollback_addr TEXT,
            ota_addr TEXT,

            active_slot TEXT,
            rollback_slot TEXT,
            firmware_version TEXT,

            board TEXT,

            mac TEXT,

            ip_address TEXT,

            status TEXT,

            last_seen TEXT,
            slot_a_version TEXT,
            slot_b_version TEXT,
            slot_c_version TEXT,

            firmware_state INTEGER,
            firmware_state_text TEXT,

            boot_confirmed INTEGER,
            boot_fail_count INTEGER,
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
        active_addr = data.get("active_addr")
        rollback_addr = data.get("rollback_addr")
        ota_addr = data.get("ota_addr")

        active_slot = data.get("active_slot")
        rollback_slot = data.get("rollback_slot")
        slot_a_version = data.get("slot_a_version")
        slot_b_version = data.get("slot_b_version")
        slot_c_version = data.get("slot_c_version")

        firmware_state = data.get("firmware_state")
        firmware_state_text = data.get("firmware_state_text")

        boot_confirmed = data.get("boot_confirmed")
        boot_fail_count = data.get("boot_fail_count")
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

            active_addr,
            rollback_addr,
            ota_addr,

            active_slot,
            rollback_slot,
            slot_a_version,
            slot_b_version,
            slot_c_version,

            firmware_state,
            firmware_state_text,

            boot_confirmed,
            boot_fail_count,
            created_at

        )

        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)

        ON CONFLICT(device_id)

        DO UPDATE SET

            firmware_version=excluded.firmware_version,

            board=excluded.board,
            mac=excluded.mac,

            ip_address=excluded.ip_address,

            status='online',

            last_seen=excluded.last_seen,

            active_addr=excluded.active_addr,
            rollback_addr=excluded.rollback_addr,
            ota_addr=excluded.ota_addr,

            active_slot=excluded.active_slot,
            rollback_slot=excluded.rollback_slot,
            slot_a_version=excluded.slot_a_version,
            slot_b_version=excluded.slot_b_version,
            slot_c_version=excluded.slot_c_version

    """, (

        device_id,
        firmware_version,

        board,
        mac,

        request.remote_addr,

        "online",

        now,

        active_addr,
        rollback_addr,
        ota_addr,

        active_slot,
        rollback_slot,

        slot_a_version,
        slot_b_version,
        slot_c_version,
        firmware_state,
        firmware_state_text,
        boot_confirmed,
        boot_fail_count,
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

        active_addr,
        rollback_addr,
        ota_addr,

        active_slot,
        rollback_slot,

        slot_a_version,
        slot_b_version,
        slot_c_version,

        firmware_state,
        firmware_state_text,

        boot_confirmed,
        boot_fail_count,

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
        active_addr = data.get("active_addr")
        rollback_addr = data.get("rollback_addr")
        ota_addr = data.get("ota_addr")

        active_slot = data.get("active_slot")
        rollback_slot = data.get("rollback_slot")
        slot_a_version = data.get("slot_a_version")
        slot_b_version = data.get("slot_b_version")
        slot_c_version = data.get("slot_c_version")

        firmware_state = data.get("firmware_state")
        firmware_state_text = data.get("firmware_state_text")

        boot_confirmed = data.get("boot_confirmed")
        boot_fail_count = data.get("boot_fail_count")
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
                active_addr=?,
                rollback_addr=?,
                ota_addr=?,

                active_slot=?,
                rollback_slot=?,
                slot_a_version=?,
                slot_b_version=?,
                slot_c_version=?,

                firmware_state=?,
                firmware_state_text=?,

                boot_confirmed=?,
                boot_fail_count=?,
                last_seen=?

            WHERE device_id=?

        """, (

            firmware_version,

            request.remote_addr,

            active_addr,
            rollback_addr,
            ota_addr,

            active_slot,
            rollback_slot,
            slot_a_version,
            slot_b_version,
            slot_c_version,
            firmware_state,
            firmware_state_text,
            boot_confirmed,
            boot_fail_count,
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
        min_addr, max_addr = get_hex_addresses(upload_path)
        # =====================================
        # CHECK SLOT CONFLICT
        # =====================================

        conn = sqlite3.connect(DATABASE)

        cursor = conn.cursor()

        cursor.execute("""

            SELECT
                device_id,
                active_addr,
                rollback_addr,
                ota_addr

            FROM devices

        """)

        devices = cursor.fetchall()

        for device in devices:

            device_id = device[0]

            active_addr = int(device[1], 16)
            rollback_addr = int(device[2], 16)
            ota_addr = int(device[3], 16)

            print(
                f"[CHECK] {device_id} "
                f"ACTIVE=0x{active_addr:08X} "
                f"ROLLBACK=0x{rollback_addr:08X} "
                f"OTA=0x{ota_addr:08X}"
            )

            #  firmware build vào khác OTA slot //tạm thời comment
            if min_addr != ota_addr:

                    conn.close()

                    return jsonify({

                        "status": "error",

                        "message":
                            f"Firmware targets ACTIVE slot or ROLLBACK slot "
                            f"of device {device_id}"

                    }), 400

        conn.close()
        print(f"HEX BASE : 0x{min_addr:08X}")
        print(f"HEX END  : 0x{max_addr:08X}")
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