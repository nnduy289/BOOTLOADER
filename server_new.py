from flask import Flask, jsonify, Response
import sqlite3
from flask import request
from datetime import datetime
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, utils
from cryptography.hazmat.primitives import serialization

import hashlib
import base64
import os

app = Flask(__name__)

#Store information of device
devices = {}

# =========================================================
# CONFIG
# =========================================================

FIRMWARE_PATH = "app.hex"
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

    if not os.path.exists(FIRMWARE_PATH):
        raise Exception("Firmware file not found")

    # =====================================================
    # READ FIRMWARE
    # =====================================================

    with open(FIRMWARE_PATH, "rb") as f:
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

        "version": "1.0.0",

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

        if not device_id:
            return jsonify({
                "status": "error",
                "message": "device_id missing"
            }), 400

        devices[device_id] = {

            "device_id":
                device_id,

            "firmware_version":
                data.get("firmware_version"),

            "board":
                data.get("board"),

            "ip":
                request.remote_addr,

            "status":
                "online"
        }

        print("====================================")
        print("[DEVICE REGISTERED]")
        print(devices[device_id])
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
# MAIN
# =========================================================

if __name__ == "__main__":

    build_firmware_chunks()

    app.run(
        host="0.0.0.0",
        port=5000,
        debug=True,
        threaded=True
    )