from flask import Flask, request, jsonify
from flask_cors import CORS
import psycopg2
from psycopg2.extras import Json
import os
import jwt
import datetime
import subprocess
from functools import wraps
from dotenv import load_dotenv
# =========================================================
# LOAD ENVIRONMENT VARIABLES
# =========================================================
load_dotenv()
DB_HOST = os.getenv("DB_HOST", "localhost")
DB_NAME = os.getenv("DB_NAME", "isms_db")
DB_USER = os.getenv("DB_USER", "postgres")
DB_PASSWORD = os.getenv("DB_PASSWORD", "")
DB_PORT = os.getenv("DB_PORT", "5432")
JWT_SECRET_KEY = os.getenv(
    "JWT_SECRET_KEY",
    "change_this_jwt_secret"
)
AGENT_API_KEY = os.getenv(
    "AGENT_API_KEY",
    "isms_agent_2026_secure_key"
)
ADMIN_USERNAME = os.getenv(
    "ADMIN_USERNAME",
    "admin"
)
ADMIN_PASSWORD = os.getenv(
    "ADMIN_PASSWORD",
    "admin123"
)
# =========================================================
# FLASK APPLICATION
# =========================================================
app = Flask(__name__)
CORS(
    app,
    resources={
        r"/*": {
            "origins": "*"
        }
    }
)
# =========================================================
# DATABASE CONNECTION
# =========================================================
def get_db_connection():
    return psycopg2.connect(
        host=DB_HOST,
        database=DB_NAME,
        user=DB_USER,
        password=DB_PASSWORD,
        port=DB_PORT
    )
# =========================================================
# INITIALIZE DATABASE
# =========================================================
def initialize_database():
    try:
        conn = get_db_connection()
        cur = conn.cursor()
        # -------------------------------------------------
        # USERS TABLE
        # -------------------------------------------------
        cur.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id SERIAL PRIMARY KEY,
                username VARCHAR(100) UNIQUE NOT NULL,
                password VARCHAR(255) NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)
        # -------------------------------------------------
        # ASSETS TABLE
        # -------------------------------------------------
        cur.execute("""
            CREATE TABLE IF NOT EXISTS assets (
                id SERIAL PRIMARY KEY,
                hostname TEXT,
                ip_address TEXT,
                operating_system JSONB,
                hardware JSONB,
                network JSONB,
                software JSONB,
                management JSONB,
                security_posture JSONB,
                user_context JSONB,
                device_identity JSONB,
                host_identity JSONB,
                discovery_timestamp TIMESTAMP,
                platform TEXT,
                agent_version TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)
        # Existing databases may already have the assets table without
        # created_at. Ensure the column exists before /assets is queried.
        cur.execute("""
            ALTER TABLE assets
            ADD COLUMN IF NOT EXISTS created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        """)
        cur.execute("""
            ALTER TABLE assets
            ADD COLUMN IF NOT EXISTS machine_guid TEXT,
            ADD COLUMN IF NOT EXISTS smbios_uuid TEXT,
            ADD COLUMN IF NOT EXISTS agent_enabled BOOLEAN DEFAULT TRUE,
            ADD COLUMN IF NOT EXISTS last_check_in TIMESTAMP WITH TIME ZONE,
            ADD COLUMN IF NOT EXISTS heartbeat_interval_seconds INTEGER DEFAULT 300,
            ADD COLUMN IF NOT EXISTS last_used TIMESTAMP WITH TIME ZONE,
            ADD COLUMN IF NOT EXISTS last_status_change TIMESTAMP WITH TIME ZONE,
            ADD COLUMN IF NOT EXISTS online_status TEXT DEFAULT 'UNKNOWN',
            ADD COLUMN IF NOT EXISTS alert_status TEXT DEFAULT 'NONE',
            ADD COLUMN IF NOT EXISTS device_last_seen TIMESTAMP WITH TIME ZONE
        """)
        # -------------------------------------------------
        # AUDITS TABLE
        # -------------------------------------------------
        cur.execute("""
            CREATE TABLE IF NOT EXISTS audits (
                id SERIAL PRIMARY KEY,
                audit_id TEXT UNIQUE NOT NULL,
                asset_id INTEGER,
                hostname TEXT,
                machine_guid TEXT,
                smbios_uuid TEXT,
                operating_system TEXT,
                os_version TEXT,
                audit_profile TEXT,
                compliance_standard TEXT,
                audit_timestamp TIMESTAMP WITH TIME ZONE,
                overall_score INTEGER,
                passed_count INTEGER,
                failed_count INTEGER,
                total_checks INTEGER,
                status TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)
        # -------------------------------------------------
        # AUDIT CHECKS TABLE
        # -------------------------------------------------
        cur.execute("""
            CREATE TABLE IF NOT EXISTS audit_checks (
                id SERIAL PRIMARY KEY,
                audit_id TEXT NOT NULL,
                check_id TEXT,
                check_name TEXT,
                category TEXT,
                expected_value TEXT,
                observed_value TEXT,
                status TEXT,
                severity TEXT,
                evidence TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)
        # -------------------------------------------------
        # FINDINGS AND CORRECTIVE / PREVENTIVE ACTIONS (CAPA)
        # -------------------------------------------------
        cur.execute("""
            CREATE TABLE IF NOT EXISTS findings_capa (
                id SERIAL PRIMARY KEY,
                finding_key TEXT UNIQUE NOT NULL,
                asset_id INTEGER,
                hostname TEXT,
                check_id TEXT,
                check_name TEXT,
                category TEXT,
                expected_value TEXT,
                observed_value TEXT,
                severity TEXT,
                evidence TEXT,
                audit_id TEXT,
                last_audit_status TEXT,
                corrective_action TEXT NOT NULL DEFAULT '',
                preventive_action TEXT NOT NULL DEFAULT '',
                status TEXT NOT NULL DEFAULT 'OPEN',
                last_checked TIMESTAMP WITH TIME ZONE,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                CONSTRAINT findings_capa_status_check
                    CHECK (status IN ('OPEN', 'IN_PROGRESS', 'RESOLVED'))
            )
        """)

        # -------------------------------------------------
        # CREATE ADMIN USER IF NOT PRESENT
        # -------------------------------------------------
        cur.execute(
            """
            SELECT id
            FROM users
            WHERE username = %s
            """,
            (ADMIN_USERNAME,)
        )
        existing_user = cur.fetchone()
        if not existing_user:
            cur.execute(
                """
                INSERT INTO users
                (
                    username,
                    password
                )
                VALUES
                (
                    %s,
                    %s
                )
                """,
                (
                    ADMIN_USERNAME,
                    ADMIN_PASSWORD
                )
            )
        conn.commit()
        cur.close()
        conn.close()
        print("PostgreSQL connected successfully!")
    except Exception as e:
        print("Database initialization error:")
        print(e)
# =========================================================
# JWT TOKEN CREATION
# =========================================================
def create_token(username):
    payload = {
        "username": username,
        "exp": datetime.datetime.now(
            datetime.timezone.utc
        ) + datetime.timedelta(hours=8)
    }
    token = jwt.encode(
        payload,
        JWT_SECRET_KEY,
        algorithm="HS256"
    )
    return token
# =========================================================
# JWT AUTHENTICATION DECORATOR
# =========================================================
def token_required(function):
    @wraps(function)
    def decorated(*args, **kwargs):
        auth_header = request.headers.get(
            "Authorization"
        )
        if not auth_header:
            return jsonify({
                "success": False,
                "message": "Authorization token is missing"
            }), 401
        try:
            parts = auth_header.split(" ")
            if len(parts) != 2:
                raise Exception(
                    "Invalid authorization format"
                )
            token = parts[1]
            decoded = jwt.decode(
                token,
                JWT_SECRET_KEY,
                algorithms=["HS256"]
            )
            request.current_user = decoded[
                "username"
            ]
        except jwt.ExpiredSignatureError:
            return jsonify({
                "success": False,
                "message": "Token has expired"
            }), 401
        except Exception:
            return jsonify({
                "success": False,
                "message": "Invalid token"
            }), 401
        return function(*args, **kwargs)
    return decorated
# =========================================================
# HOME
# =========================================================
@app.route("/", methods=["GET"])
def home():
    return "ISMS Backend is running!"
# =========================================================
# LOGIN
# =========================================================
@app.route("/login", methods=["POST"])
def login():
    try:
        data = request.get_json()
        if not data:
            return jsonify({
                "success": False,
                "message": "JSON data is missing"
            }), 400
        username = data.get("username")
        password = data.get("password")
        if not username or not password:
            return jsonify({
                "success": False,
                "message": "Username and password are required"
            }), 400
        conn = get_db_connection()
        cur = conn.cursor()
        cur.execute(
            """
            SELECT id, username, password
            FROM users
            WHERE username = %s
            """,
            (username,)
        )
        user = cur.fetchone()
        cur.close()
        conn.close()
        if not user:
            return jsonify({
                "success": False,
                "message": "Invalid username or password"
            }), 401
        user_id = user[0]
        db_username = user[1]
        db_password = user[2]
        if password != db_password:
            return jsonify({
                "success": False,
                "message": "Invalid username or password"
            }), 401
        token = create_token(
            db_username
        )
        return jsonify({
            "success": True,
            "message": "Login successful",
            "token": token,
            "user": {
                "id": user_id,
                "username": db_username
            }
        }), 200
    except Exception as e:
        print("Login error:", e)
        return jsonify({
            "success": False,
            "message": "Login failed",
            "error": str(e)
        }), 500
# =========================================================
# RECEIVE ASSET FROM WINDOWS AGENT
# =========================================================
@app.route(
    "/agent/assets",
    methods=["POST"]
)
def receive_agent_asset():
    try:
        api_key = request.headers.get("X-Agent-API-Key")
        if not api_key:
            return jsonify({
                "success": False,
                "message": "Agent API key is missing"
            }), 401
        if api_key != AGENT_API_KEY:
            return jsonify({
                "success": False,
                "message": "Invalid agent API key"
            }), 401
        data = request.get_json(force=True, silent=False)
        if not data:
            return jsonify({
                "success": False,
                "message": "JSON data is missing"
            }), 400
        device_identity = data.get("device_identity", {})
        host_identity = data.get("host_identity", {})
        hardware = data.get("hardware", {})
        network = data.get("network", [])
        os_info = data.get("os", {})
        management = data.get("management", [])
        security = data.get("security_posture", {})
        software = data.get("software", [])
        user_context = data.get("user_context", {})
        machine_guid = device_identity.get("Machine_GUID")
        smbios_uuid = device_identity.get("SMBIOS_UUID")
        if not machine_guid or not smbios_uuid:
            return jsonify({
                "success": False,
                "message": "Machine GUID and SMBIOS UUID are required"
            }), 400
        conn = get_db_connection()
        cur = conn.cursor()
        # Same machine = same GUID + SMBIOS UUID.
        # Update the existing asset instead of creating a duplicate.
        cur.execute(
            """
            SELECT id
            FROM assets
            WHERE machine_guid = %s
              AND smbios_uuid = %s
            LIMIT 1
            """,
            (machine_guid, smbios_uuid)
        )
        existing = cur.fetchone()
        if existing:
            asset_id = existing[0]
            cur.execute(
                """
                UPDATE assets
                SET
                    hostname = %s,
                    operating_system = %s,
                    hardware = %s,
                    network = %s,
                    software = %s,
                    management = %s,
                    security_posture = %s,
                    user_context = %s,
                    device_identity = %s,
                    host_identity = %s,
                    discovery_timestamp = %s,
                    platform = %s,
                    agent_version = %s
                WHERE id = %s
                """,
                (
                    host_identity.get("Hostname"),
                    Json(os_info),
                    Json(hardware),
                    Json(network),
                    Json(software),
                    Json(management),
                    Json(security),
                    Json(user_context),
                    Json(device_identity),
                    Json(host_identity),
                    data.get("discovery_timestamp"),
                    data.get("platform"),
                    data.get("agent_version", "1.0.0"),
                    asset_id
                )
            )
            action = "updated"
        else:
            cur.execute(
                """
                INSERT INTO assets
                (
                    hostname,
                    ip_address,
                    operating_system,
                    hardware,
                    network,
                    software,
                    management,
                    security_posture,
                    user_context,
                    device_identity,
                    host_identity,
                    discovery_timestamp,
                    platform,
                    agent_version,
                    machine_guid,
                    smbios_uuid,
                    agent_enabled,
                    last_check_in,
                    heartbeat_interval_seconds,
                    last_status_change,
                    online_status,
                    alert_status
                )
                VALUES
                (
                    %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s,
                    %s, %s, %s, %s, TRUE, NOW(), 300, NOW(), 'ONLINE', 'NONE'
                )
                RETURNING id
                """,
                (
                    host_identity.get("Hostname"),
                    None,
                    Json(os_info),
                    Json(hardware),
                    Json(network),
                    Json(software),
                    Json(management),
                    Json(security),
                    Json(user_context),
                    Json(device_identity),
                    Json(host_identity),
                    data.get("discovery_timestamp"),
                    data.get("platform"),
                    data.get("agent_version", "1.0.0"),
                    machine_guid,
                    smbios_uuid
                )
            )
            asset_id = cur.fetchone()[0]
            action = "created"
        conn.commit()
        cur.close()
        conn.close()
        return jsonify({
            "success": True,
            "message": f"Agent asset {action} successfully",
            "asset_id": asset_id,
            "action": action
        }), 201
    except Exception as e:
        print("Agent upload error:", str(e))
        return jsonify({
            "success": False,
            "message": "Failed to process agent asset",
            "error": str(e)
        }), 500
# =========================================================
# RECEIVE AGENT HEARTBEAT
# =========================================================
@app.route(
    "/agent/heartbeat",
    methods=["POST"]
)
def receive_agent_heartbeat():
    try:
        api_key = request.headers.get("X-Agent-API-Key")
        if api_key != AGENT_API_KEY:
            return jsonify({
                "success": False,
                "message": "Invalid agent API key"
            }), 401
        data = request.get_json(force=True, silent=False)
        machine_guid = data.get("machine_guid")
        smbios_uuid = data.get("smbios_uuid")
        agent_version = data.get("agent_version", "1.0.0")
        last_used_value = data.get("last_used")
        if not machine_guid or not smbios_uuid:
            return jsonify({
                "success": False,
                "message": "Machine GUID and SMBIOS UUID are required"
            }), 400
        conn = get_db_connection()
        cur = conn.cursor()
        cur.execute(
            """
            UPDATE assets
            SET
                agent_enabled = TRUE,
                last_check_in = NOW(),
                heartbeat_interval_seconds = 300,
                last_used = %s,
                online_status = 'ONLINE',
                alert_status = 'NONE',
                last_status_change = CASE
                    WHEN online_status <> 'ONLINE'
                         OR online_status IS NULL
                    THEN NOW()
                    ELSE last_status_change
                END,
                agent_version = %s
            WHERE machine_guid = %s
              AND smbios_uuid = %s
            RETURNING id
            """,
            (last_used_value, agent_version, machine_guid, smbios_uuid)
        )
        result = cur.fetchone()
        if not result:
            conn.rollback()
            cur.close()
            conn.close()
            return jsonify({
                "success": False,
                "message": "Asset not registered. Run asset discovery first."
            }), 404
        asset_id = result[0]
        conn.commit()
        cur.close()
        conn.close()
        return jsonify({
            "success": True,
            "message": "Heartbeat received",
            "asset_id": asset_id,
            "online_status": "ONLINE"
        }), 200
    except Exception as e:
        print("Heartbeat error:", str(e))
        return jsonify({
            "success": False,
            "message": "Failed to process heartbeat",
            "error": str(e)
        }), 500
# =========================================================
# RECEIVE ENDPOINT AUDIT
# =========================================================
@app.route(
    "/agent/audit",
    methods=["POST"]
)
def receive_agent_audit():
    try:
        # -------------------------------------------------
        # CHECK AGENT API KEY
        # -------------------------------------------------
        api_key = request.headers.get("X-Agent-API-Key")
        if api_key != AGENT_API_KEY:
            return jsonify({
                "success": False,
                "message": "Invalid agent API key"
            }), 401
        # -------------------------------------------------
        # READ JSON
        # -------------------------------------------------
        data = request.get_json(
            force=True,
            silent=False
        )
        if not data:
            return jsonify({
                "success": False,
                "message": "Audit JSON data is missing"
            }), 400
        # -------------------------------------------------
        # GET AUDIT INFORMATION
        # -------------------------------------------------
        audit_id = data.get("audit_id")
        hostname = data.get("hostname")
        machine_guid = data.get("machine_guid")
        smbios_uuid = data.get("smbios_uuid")
        if not audit_id:
            return jsonify({
                "success": False,
                "message": "audit_id is required"
            }), 400
        if not machine_guid or not smbios_uuid:
            return jsonify({
                "success": False,
                "message": "Machine GUID and SMBIOS UUID are required"
            }), 400
        # -------------------------------------------------
        # CONNECT DATABASE
        # -------------------------------------------------
        conn = get_db_connection()
        cur = conn.cursor()
        # -------------------------------------------------
        # FIND ASSET
        # -------------------------------------------------
        cur.execute(
            """
            SELECT id
            FROM assets
            WHERE machine_guid = %s
              AND smbios_uuid = %s
            LIMIT 1
            """,
            (
                machine_guid,
                smbios_uuid
            )
        )
        asset = cur.fetchone()
        if not asset:
            conn.rollback()
            cur.close()
            conn.close()
            return jsonify({
                "success": False,
                "message": "Asset not found. Run asset discovery first."
            }), 404
        asset_id = asset[0]
        # -------------------------------------------------
        # INSERT AUDIT
        # -------------------------------------------------
        cur.execute(
            """
            INSERT INTO audits
            (
                audit_id,
                asset_id,
                hostname,
                machine_guid,
                smbios_uuid,
                operating_system,
                os_version,
                audit_profile,
                compliance_standard,
                audit_timestamp,
                overall_score,
                passed_count,
                failed_count,
                total_checks,
                status
            )
            VALUES
            (
                %s, %s, %s, %s, %s, %s, %s,
                %s, %s, %s, %s, %s, %s, %s, %s
            )
            ON CONFLICT (audit_id)
            DO UPDATE SET
                asset_id = EXCLUDED.asset_id,
                hostname = EXCLUDED.hostname,
                operating_system = EXCLUDED.operating_system,
                os_version = EXCLUDED.os_version,
                audit_profile = EXCLUDED.audit_profile,
                compliance_standard = EXCLUDED.compliance_standard,
                audit_timestamp = EXCLUDED.audit_timestamp,
                overall_score = EXCLUDED.overall_score,
                passed_count = EXCLUDED.passed_count,
                failed_count = EXCLUDED.failed_count,
                total_checks = EXCLUDED.total_checks,
                status = EXCLUDED.status
            """,
            (
                audit_id,
                asset_id,
                hostname,
                machine_guid,
                smbios_uuid,
                data.get("operating_system"),
                data.get("os_version"),
                data.get("audit_profile"),
                data.get("compliance_standard"),
                data.get("audit_timestamp"),
                data.get("overall_score"),
                data.get("passed_count"),
                data.get("failed_count"),
                data.get("total_checks"),
                data.get("status")
            )
        )
        # -------------------------------------------------
        # REMOVE OLD CHECKS FOR THIS AUDIT
        # -------------------------------------------------
        cur.execute(
            """
            DELETE FROM audit_checks
            WHERE audit_id = %s
            """,
            (audit_id,)
        )
        # -------------------------------------------------
        # INSERT AUDIT CHECKS
        # -------------------------------------------------
        checks = data.get("checks", [])
        for check in checks:
            cur.execute(
                """
                INSERT INTO audit_checks
                (
                    audit_id,
                    check_id,
                    check_name,
                    category,
                    expected_value,
                    observed_value,
                    status,
                    severity,
                    evidence
                )
                VALUES
                (
                    %s, %s, %s, %s, %s,
                    %s, %s, %s, %s
                )
                """,
                (
                    audit_id,
                    check.get("check_id"),
                    check.get("check_name"),
                    check.get("category"),
                    check.get("expected_value"),
                    check.get("observed_value"),
                    check.get("status"),
                    check.get("severity"),
                    check.get("evidence", "")
                )
            )
        # -------------------------------------------------
        # SAVE
        # -------------------------------------------------
        conn.commit()
        cur.close()
        conn.close()
        return jsonify({
            "success": True,
            "message": "Endpoint audit received successfully",
            "audit_id": audit_id,
            "asset_id": asset_id,
            "checks_received": len(checks),
            "overall_score": data.get("overall_score"),
            "status": data.get("status")
        }), 201
    except Exception as e:
        print("Audit upload error:", str(e))
        return jsonify({
            "success": False,
            "message": "Failed to process endpoint audit",
            "error": str(e)
        }), 500
# =========================================================
# GET LATEST AUDIT FOR AN ASSET
# =========================================================
@app.route(
    "/audits/<int:asset_id>",
    methods=["GET"]
)
@token_required
def get_latest_audit(asset_id):
    try:
        conn = get_db_connection()
        cur = conn.cursor()
        # -------------------------------------------------
        # GET LATEST AUDIT
        # -------------------------------------------------
        cur.execute(
            """
            SELECT
                audit_id,
                asset_id,
                hostname,
                operating_system,
                os_version,
                audit_profile,
                compliance_standard,
                audit_timestamp,
                overall_score,
                passed_count,
                failed_count,
                total_checks,
                status
            FROM audits
            WHERE asset_id = %s
            ORDER BY audit_timestamp DESC, id DESC
            LIMIT 1
            """,
            (asset_id,)
        )
        audit = cur.fetchone()
        if not audit:
            cur.close()
            conn.close()
            return jsonify({
                "success": False,
                "message": "No audit result found for this asset"
            }), 404
        (
            audit_id,
            asset_id,
            hostname,
            operating_system,
            os_version,
            audit_profile,
            compliance_standard,
            audit_timestamp,
            overall_score,
            passed_count,
            failed_count,
            total_checks,
            status
        ) = audit
        # -------------------------------------------------
        # GET AUDIT CHECKS
        # -------------------------------------------------
        cur.execute(
            """
            SELECT
                id,
                audit_id,
                check_id,
                check_name,
                category,
                expected_value,
                observed_value,
                status,
                severity,
                evidence
            FROM audit_checks
            WHERE audit_id = %s
            ORDER BY id ASC
            """,
            (audit_id,)
        )
        check_rows = cur.fetchall()
        checks = []
        for row in check_rows:
            (
                check_db_id,
                check_audit_id,
                check_id,
                check_name,
                category,
                expected_value,
                observed_value,
                check_status,
                severity,
                evidence
            ) = row
            checks.append({
                "id": check_db_id,
                "audit_id": check_audit_id,
                "check_id": check_id,
                "check_name": check_name,
                "category": category,
                "expected_value": expected_value,
                "observed_value": observed_value,
                "status": check_status,
                "severity": severity,
                "evidence": evidence
            })
        cur.close()
        conn.close()
        # -------------------------------------------------
        # RETURN RESULT
        # -------------------------------------------------
        return jsonify({
            "success": True,
            "audit_id": audit_id,
            "asset_id": asset_id,
            "hostname": hostname,
            "operating_system": operating_system,
            "os_version": os_version,
            "audit_profile": audit_profile,
            "compliance_standard": compliance_standard,
            "audit_timestamp": audit_timestamp.isoformat()
                if audit_timestamp else None,
            "overall_score": overall_score,
            "passed_count": passed_count,
            "failed_count": failed_count,
            "total_checks": total_checks,
            "status": status,
            "checks": checks
        }), 200
    except Exception as e:
        print(
            "Get audit error:",
            str(e)
        )
        return jsonify({
            "success": False,
            "message":
                "Failed to retrieve audit result",
            "error":
                str(e)
        }), 500
# =========================================================
# FINDINGS AND CAPA (CORRECTIVE + PREVENTIVE ACTIONS)
# =========================================================
@app.route("/capa", methods=["GET"])
@token_required
def get_capa_records():
    """Return the signed-in user's CAPA records.

    The current prototype has a single admin login, so records are shared
    within this ISMS instance. Authentication is still required.
    """
    conn = None
    cur = None
    try:
        conn = get_db_connection()
        cur = conn.cursor()
        cur.execute("""
            SELECT
                finding_key, asset_id, hostname, check_id, check_name,
                category, expected_value, observed_value, severity, evidence,
                audit_id, last_audit_status, corrective_action,
                preventive_action, status, last_checked
            FROM findings_capa
            ORDER BY
                CASE status
                    WHEN 'OPEN' THEN 1
                    WHEN 'IN_PROGRESS' THEN 2
                    ELSE 3
                END, hostname, check_id
        """)
        rows = cur.fetchall()
        records = []
        for row in rows:
            records.append({
                "key": row[0],
                "asset_id": row[1],
                "hostname": row[2] or "Unknown asset",
                "check_id": row[3] or "",
                "check_name": row[4] or "",
                "category": row[5] or "General",
                "expected_value": row[6] or "Not specified",
                "observed_value": row[7] or "Not collected",
                "severity": row[8] or "Not specified",
                "evidence": row[9] or "",
                "audit_id": row[10] or "",
                "last_audit_status": row[11] or "",
                "corrective_action": row[12] or "",
                "preventive_action": row[13] or "",
                "status": row[14] or "OPEN",
                "last_checked": row[15].isoformat() if row[15] else None
            })
        return jsonify(records), 200
    except Exception as e:
        print("Get CAPA error:", str(e))
        return jsonify({
            "success": False,
            "message": "Failed to retrieve CAPA records",
            "error": str(e)
        }), 500
    finally:
        if cur:
            cur.close()
        if conn:
            conn.close()


@app.route("/capa", methods=["POST"])
@token_required
def save_capa_records():
    """Create or update one or more CAPA records."""
    conn = None
    cur = None
    try:
        payload = request.get_json(silent=True) or {}
        records = payload.get("findings", [])
        if not isinstance(records, list):
            return jsonify({"success": False, "message": "findings must be a list"}), 400

        conn = get_db_connection()
        cur = conn.cursor()
        saved_count = 0
        for item in records:
            if not isinstance(item, dict):
                continue
            finding_key = str(item.get("key") or item.get("finding_key") or "").strip()
            corrective_action = str(item.get("corrective_action") or "").strip()
            preventive_action = str(item.get("preventive_action") or "").strip()
            status = str(item.get("status") or "OPEN").upper()

            if not finding_key:
                continue
            if status not in ("OPEN", "IN_PROGRESS", "RESOLVED"):
                status = "OPEN"

            cur.execute("""
                INSERT INTO findings_capa (
                    finding_key, asset_id, hostname, check_id, check_name,
                    category, expected_value, observed_value, severity, evidence,
                    audit_id, last_audit_status, corrective_action,
                    preventive_action, status, last_checked, updated_at
                ) VALUES (
                    %s, %s, %s, %s, %s, %s, %s, %s, %s, %s,
                    %s, %s, %s, %s, %s, %s, CURRENT_TIMESTAMP
                )
                ON CONFLICT (finding_key) DO UPDATE SET
                    asset_id = EXCLUDED.asset_id,
                    hostname = EXCLUDED.hostname,
                    check_id = EXCLUDED.check_id,
                    check_name = EXCLUDED.check_name,
                    category = EXCLUDED.category,
                    expected_value = EXCLUDED.expected_value,
                    observed_value = EXCLUDED.observed_value,
                    severity = EXCLUDED.severity,
                    evidence = EXCLUDED.evidence,
                    audit_id = EXCLUDED.audit_id,
                    last_audit_status = EXCLUDED.last_audit_status,
                    corrective_action = EXCLUDED.corrective_action,
                    preventive_action = EXCLUDED.preventive_action,
                    status = EXCLUDED.status,
                    last_checked = EXCLUDED.last_checked,
                    updated_at = CURRENT_TIMESTAMP
            """, (
                finding_key, item.get("asset_id"), item.get("hostname"),
                item.get("check_id"), item.get("check_name"),
                item.get("category"), item.get("expected_value"),
                item.get("observed_value"), item.get("severity"),
                item.get("evidence"), item.get("audit_id"),
                item.get("last_audit_status"), corrective_action,
                preventive_action, status, item.get("last_checked")
            ))
            saved_count += 1

        conn.commit()
        return jsonify({
            "success": True,
            "message": "CAPA records saved successfully",
            "saved_count": saved_count
        }), 200
    except Exception as e:
        if conn:
            conn.rollback()
        print("Save CAPA error:", str(e))
        return jsonify({
            "success": False,
            "message": "Failed to save CAPA records",
            "error": str(e)
        }), 500
    finally:
        if cur:
            cur.close()
        if conn:
            conn.close()

# =========================================================
# REPORTS & ANALYTICS
# =========================================================
@app.route("/reports/summary", methods=["GET"])
@token_required
def get_reports_summary():
    """Return inventory, audit, severity, feature and time-based reports."""
    conn = None
    cur = None
    try:
        from_value = request.args.get("from")
        to_value = request.args.get("to")
        date_from = datetime.date.fromisoformat(from_value) if from_value else None
        date_to = datetime.date.fromisoformat(to_value) if to_value else None
        if date_from and date_to and date_from > date_to:
            return jsonify({"success": False, "message": "The From date must be on or before the To date."}), 400

        conn = get_db_connection()
        cur = conn.cursor()

        # Current system inventory and operating-system distribution.
        cur.execute("""
            SELECT
                COUNT(*) AS total,
                COUNT(*) FILTER (WHERE LOWER(COALESCE(platform, (COALESCE(NULLIF(BTRIM(operating_system::text), ''), '{}')::jsonb)->>'Platform', (COALESCE(NULLIF(BTRIM(operating_system::text), ''), '{}')::jsonb)->>'platform', (COALESCE(NULLIF(BTRIM(operating_system::text), ''), '{}')::jsonb)->>'Edition', (COALESCE(NULLIF(BTRIM(operating_system::text), ''), '{}')::jsonb)->>'ProductName', '')) LIKE '%windows%') AS windows_count,
                COUNT(*) FILTER (WHERE LOWER(COALESCE(platform, (COALESCE(NULLIF(BTRIM(operating_system::text), ''), '{}')::jsonb)->>'Platform', (COALESCE(NULLIF(BTRIM(operating_system::text), ''), '{}')::jsonb)->>'platform', (COALESCE(NULLIF(BTRIM(operating_system::text), ''), '{}')::jsonb)->>'Edition', (COALESCE(NULLIF(BTRIM(operating_system::text), ''), '{}')::jsonb)->>'ProductName', '')) LIKE '%linux%' OR LOWER(COALESCE(platform, (COALESCE(NULLIF(BTRIM(operating_system::text), ''), '{}')::jsonb)->>'Edition', '')) LIKE '%ubuntu%') AS linux_count
            FROM assets
        """)
        system_row = cur.fetchone()
        system_total = int(system_row[0] or 0)
        windows_count = int(system_row[1] or 0)
        linux_count = int(system_row[2] or 0)
        other_count = max(0, system_total - windows_count - linux_count)

        cur.execute("""
            SELECT COALESCE(
                NULLIF(platform, ''),
                NULLIF((COALESCE(NULLIF(BTRIM(operating_system::text), ''), '{}')::jsonb)->>'Edition', ''),
                NULLIF((COALESCE(NULLIF(BTRIM(operating_system::text), ''), '{}')::jsonb)->>'ProductName', ''),
                NULLIF((COALESCE(NULLIF(BTRIM(operating_system::text), ''), '{}')::jsonb)->>'Caption', ''),
                NULLIF((COALESCE(NULLIF(BTRIM(operating_system::text), ''), '{}')::jsonb)->>'Name', ''),
                'Unknown'
            ) AS os_name,
            COUNT(*)
            FROM assets
            GROUP BY 1
            ORDER BY COUNT(*) DESC, os_name
        """)
        os_distribution = [{"label": str(row[0]), "count": int(row[1])} for row in cur.fetchall()]

        # How many endpoint records contain each collected data group.
        parameter_columns = [
            ("Operating system", "operating_system"),
            ("Hardware", "hardware"),
            ("Network", "network"),
            ("Software", "software"),
            ("Management", "management"),
            ("Security posture", "security_posture"),
            ("User context", "user_context"),
            ("Device identity", "device_identity"),
            ("Host identity", "host_identity")
        ]
        parameter_storage = []
        for label, column in parameter_columns:
            # Column names come only from the fixed allow-list above.
            cur.execute(f"""
                SELECT COUNT(*) FROM assets
                WHERE {column} IS NOT NULL
                  AND BTRIM({column}::text) NOT IN ('{{}}', '[]', 'null', '')
            """)
            parameter_storage.append({"label": label, "count": int(cur.fetchone()[0] or 0)})

        # Date filter applies consistently to audit-driven reports.
        audit_conditions = []
        audit_params = []
        if date_from:
            audit_conditions.append("a.audit_timestamp >= %s::date")
            audit_params.append(date_from)
        if date_to:
            audit_conditions.append("a.audit_timestamp < (%s::date + INTERVAL '1 day')")
            audit_params.append(date_to)
        where_sql = (" WHERE " + " AND ".join(audit_conditions)) if audit_conditions else ""

        cur.execute(f"""
            SELECT
                COUNT(DISTINCT a.id),
                COUNT(DISTINCT a.asset_id),
                COUNT(*) FILTER (WHERE UPPER(COALESCE(a.status, '')) IN ('PASS', 'PASSED', 'SUCCESS', 'COMPLIANT')),
                COUNT(*) FILTER (WHERE UPPER(COALESCE(a.status, '')) IN ('FAIL', 'FAILED', 'NON_COMPLIANT')),
                COUNT(*) FILTER (WHERE UPPER(COALESCE(a.status, '')) NOT IN ('PASS', 'PASSED', 'SUCCESS', 'COMPLIANT', 'FAIL', 'FAILED', 'NON_COMPLIANT'))
            FROM audits a
            {where_sql}
        """, audit_params)
        audit_row = cur.fetchone()
        audit_total = int(audit_row[0] or 0)
        audited_assets = int(audit_row[1] or 0)
        passed_audits = int(audit_row[2] or 0)
        failed_audits = int(audit_row[3] or 0)
        mixed_audits = int(audit_row[4] or 0)

        cur.execute(f"""
            SELECT
                COUNT(*) FILTER (WHERE UPPER(COALESCE(c.status, '')) IN ('PASS', 'PASSED')),
                COUNT(*) FILTER (WHERE UPPER(COALESCE(c.status, '')) IN ('FAIL', 'FAILED')),
                COUNT(*) FILTER (WHERE UPPER(COALESCE(c.status, '')) NOT IN ('PASS', 'PASSED', 'FAIL', 'FAILED'))
            FROM audit_checks c
            JOIN audits a ON a.audit_id = c.audit_id
            {where_sql}
        """, audit_params)
        check_row = cur.fetchone()
        checks_passed = int(check_row[0] or 0)
        checks_failed = int(check_row[1] or 0)
        checks_not_assessed = int(check_row[2] or 0)

        cur.execute(f"""
            SELECT COALESCE(NULLIF(UPPER(TRIM(c.severity)), ''), 'UNSPECIFIED') AS severity, COUNT(*)
            FROM audit_checks c
            JOIN audits a ON a.audit_id = c.audit_id
            {where_sql}{' AND ' if where_sql else ' WHERE '}UPPER(COALESCE(c.status, '')) IN ('FAIL', 'FAILED')
            GROUP BY 1
            ORDER BY CASE COALESCE(NULLIF(UPPER(TRIM(c.severity)), ''), 'UNSPECIFIED')
                WHEN 'CRITICAL' THEN 1 WHEN 'HIGH' THEN 2 WHEN 'MEDIUM' THEN 3 WHEN 'LOW' THEN 4 ELSE 5 END
        """, audit_params)
        severity_alerts = [{"label": str(row[0]), "count": int(row[1])} for row in cur.fetchall()]

        cur.execute("""
            SELECT COALESCE(NULLIF(UPPER(TRIM(alert_status)), ''), 'NONE'), COUNT(*)
            FROM assets
            GROUP BY 1
            ORDER BY COUNT(*) DESC
        """)
        endpoint_alerts = [{"label": str(row[0]), "count": int(row[1])} for row in cur.fetchall() if str(row[0]).upper() not in ("NONE", "NO_ALERT", "OK")]

        cur.execute(f"""
            SELECT
                COALESCE(NULLIF(TRIM(c.category), ''), 'General') AS feature,
                COUNT(*),
                COUNT(*) FILTER (WHERE UPPER(COALESCE(c.status, '')) IN ('PASS', 'PASSED')),
                COUNT(*) FILTER (WHERE UPPER(COALESCE(c.status, '')) IN ('FAIL', 'FAILED')),
                COUNT(*) FILTER (WHERE UPPER(COALESCE(c.status, '')) NOT IN ('PASS', 'PASSED', 'FAIL', 'FAILED'))
            FROM audit_checks c
            JOIN audits a ON a.audit_id = c.audit_id
            {where_sql}
            GROUP BY 1
            ORDER BY feature
        """, audit_params)
        feature_reports = [{
            "feature": str(row[0]), "total_checks": int(row[1] or 0),
            "passed": int(row[2] or 0), "failed": int(row[3] or 0),
            "not_assessed": int(row[4] or 0)
        } for row in cur.fetchall()]

        cur.execute(f"""
            SELECT
                DATE(a.audit_timestamp) AS period,
                COUNT(*) AS total_audits,
                COUNT(*) FILTER (WHERE UPPER(COALESCE(a.status, '')) IN ('PASS', 'PASSED', 'SUCCESS', 'COMPLIANT')),
                COUNT(*) FILTER (WHERE UPPER(COALESCE(a.status, '')) IN ('FAIL', 'FAILED', 'NON_COMPLIANT'))
            FROM audits a
            {where_sql}
            GROUP BY DATE(a.audit_timestamp)
            ORDER BY period DESC
            LIMIT 60
        """, audit_params)
        audit_trend = [{
            "period": row[0].isoformat() if row[0] else None,
            "total_audits": int(row[1] or 0),
            "passed_audits": int(row[2] or 0),
            "failed_audits": int(row[3] or 0)
        } for row in cur.fetchall()]
        audit_trend.reverse()

        cur.execute(f"""
            SELECT a.audit_id, a.asset_id, COALESCE(a.hostname, ast.hostname, 'Unknown'),
                   COALESCE(a.operating_system, ast.platform, 'Unknown'),
                   a.audit_timestamp, COALESCE(a.status, 'Unknown'),
                   COALESCE(a.passed_count, 0), COALESCE(a.failed_count, 0),
                   COALESCE(a.total_checks, 0)
            FROM audits a
            LEFT JOIN assets ast ON ast.id = a.asset_id
            {where_sql}
            ORDER BY a.audit_timestamp DESC NULLS LAST, a.id DESC
            LIMIT 25
        """, audit_params)
        recent_audits = [{
            "audit_id": row[0], "asset_id": row[1], "hostname": row[2],
            "operating_system": row[3],
            "audit_timestamp": row[4].isoformat() if row[4] else None,
            "status": row[5], "passed_count": int(row[6] or 0),
            "failed_count": int(row[7] or 0), "total_checks": int(row[8] or 0)
        } for row in cur.fetchall()]

        return jsonify({
            "generated_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "date_range": {"from": date_from.isoformat() if date_from else None, "to": date_to.isoformat() if date_to else None},
            "systems": {"total": system_total, "windows": windows_count, "linux": linux_count, "other": other_count},
            "os_distribution": os_distribution,
            "parameter_storage": parameter_storage,
            "audits": {
                "total": audit_total, "assets_audited": audited_assets,
                "passed": passed_audits, "failed": failed_audits, "mixed": mixed_audits,
                "checks_passed": checks_passed, "checks_failed": checks_failed,
                "checks_not_assessed": checks_not_assessed
            },
            "severity_alerts": severity_alerts,
            "endpoint_alerts": endpoint_alerts,
            "feature_reports": feature_reports,
            "audit_trend": audit_trend,
            "recent_audits": recent_audits
        }), 200
    except ValueError:
        return jsonify({"success": False, "message": "Dates must use YYYY-MM-DD format."}), 400
    except Exception as e:
        print("Reports error:", str(e))
        return jsonify({"success": False, "message": "Failed to generate reports", "error": str(e)}), 500
    finally:
        if cur:
            cur.close()
        if conn:
            conn.close()

# =========================================================
# DEVICE REACHABILITY
# =========================================================
def check_device_reachable(hostname):
    """
    Simple independent device reachability check.
    This is separate from the agent heartbeat:
    - heartbeat tells us whether the agent is responding
    - ping tells us whether the device itself is reachable on the network
    This is useful for distinguishing:
    DEVICE REACHABLE + AGENT NOT RESPONDING
    from:
    DEVICE NOT REACHABLE
    """
    if not hostname:
        return False
    try:
        result = subprocess.run(
            ["ping", "-n", "1", "-w", "1000", str(hostname)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=2
        )
        return result.returncode == 0
    except Exception:
        return False
# =========================================================
# GET ASSETS FOR ANGULAR FRONTEND
# =========================================================
@app.route(
    "/assets",
    methods=["GET"]
)
@token_required
def get_assets():
    try:
        conn = get_db_connection()
        cur = conn.cursor()
        cur.execute(
            """
            SELECT
                id,
                hostname,
                operating_system,
                hardware,
                network,
                software,
                management,
                security_posture,
                user_context,
                device_identity,
                host_identity,
                discovery_timestamp,
                platform,
                agent_version,
                created_at,
                machine_guid,
                smbios_uuid,
                agent_enabled,
                last_check_in,
                heartbeat_interval_seconds,
                last_used,
                last_status_change,
                online_status,
                alert_status,
                device_last_seen
            FROM assets
            ORDER BY id DESC
            """
        )
        rows = cur.fetchall()
        assets = []
        for row in rows:
            (
                asset_id,
                hostname,
                operating_system,
                hardware,
                network,
                software,
                management,
                security_posture,
                user_context,
                device_identity,
                host_identity,
                discovery_timestamp,
                platform,
                agent_version,
                created_at,
                machine_guid,
                smbios_uuid,
                agent_enabled,
                last_check_in,
                heartbeat_interval_seconds,
                last_used,
                last_status_change,
                online_status,
                alert_status,
                device_last_seen
            ) = row
            status = online_status or "UNKNOWN"
            alert = alert_status or "NONE"
            # Independent device reachability check.
            # This does NOT use the heartbeat.
            device_reachable = check_device_reachable(hostname)
            if device_reachable:
                device_last_seen = datetime.datetime.now(
                    datetime.timezone.utc
                )
                cur.execute(
                    """
                    UPDATE assets
                    SET device_last_seen = %s
                    WHERE id = %s
                    """,
                    (device_last_seen, asset_id)
                )
            if agent_enabled is False:
                status = "AGENT_DISABLED"
                alert = "AGENT_DISABLED"
            elif last_check_in is None:
                if device_reachable:
                    status = "AGENT_NOT_RESPONDING"
                    alert = "AGENT_NOT_RESPONDING"
                else:
                    status = "OFFLINE"
                    alert = "DEVICE_OFFLINE"
            else:
                allowed_seconds = (heartbeat_interval_seconds or 300) * 2
                age_seconds = (
                    datetime.datetime.now(datetime.timezone.utc)
                    - last_check_in
                ).total_seconds()
                if age_seconds <= allowed_seconds:
                    status = "ONLINE"
                    alert = "NONE"
                elif device_reachable:
                    status = "AGENT_NOT_RESPONDING"
                    alert = "AGENT_NOT_RESPONDING"
                else:
                    status = "OFFLINE"
                    alert = "DEVICE_OFFLINE"
            assets.append({
                "id": asset_id,
                "hostname": hostname,
                "operating_system": operating_system,
                "hardware": hardware,
                "network": network,
                "software": software,
                "management": management,
                "security_posture": security_posture,
                "user_context": user_context,
                "device_identity": device_identity,
                "host_identity": host_identity,
                "discovery_timestamp": (
                    discovery_timestamp.isoformat()
                    if discovery_timestamp else None
                ),
                "platform": platform,
                "agent_version": agent_version,
                "created_at": (
                    created_at.isoformat()
                    if created_at else None
                ),
                "machine_guid": machine_guid,
                "smbios_uuid": smbios_uuid,
                "agent_enabled": agent_enabled,
                "last_check_in": (
                    last_check_in.isoformat()
                    if last_check_in else None
                ),
                "heartbeat_interval_seconds":
                    heartbeat_interval_seconds,
                "last_used": (
                    last_used.isoformat()
                    if last_used else None
                ),
                "last_status_change": (
                    last_status_change.isoformat()
                    if last_status_change else None
                ),
                "online_status": status,
                "alert_status": alert,
                "device_reachable": device_reachable,
                "device_last_seen": (
                    device_last_seen.isoformat()
                    if device_last_seen else None
                )
            })
        cur.close()
        conn.close()
        return jsonify(assets), 200
    except Exception as e:
        print("Get assets error:", e)
        return jsonify({
            "success": False,
            "message": "Failed to retrieve assets",
            "error": str(e)
        }), 500
# =========================================================
# LOGOUT
# =========================================================
@app.route(
    "/logout",
    methods=["POST"]
)
@token_required
def logout():
    return jsonify({
        "success": True,
        "message": "Logout successful"
    }), 200
# =========================================================
# START FLASK SERVER
# =========================================================
if __name__ == "__main__":
    initialize_database()
    app.run(
        host="0.0.0.0",
        port=5000,
        debug=True
    )
