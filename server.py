import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import secrets
import threading
import uuid


HOST = os.environ.get("AWOKEN_SERVER_HOST", "0.0.0.0")
PORT = int(os.environ.get("PORT", os.environ.get("AWOKEN_SERVER_PORT", "10000")))
DATA_DIR = os.path.join(os.path.dirname(__file__), "server_data")
USERS_FILE = os.path.join(DATA_DIR, "users.json")


lock = threading.Lock()
sessions = {}
parties = {}


def load_users():
    os.makedirs(DATA_DIR, exist_ok=True)
    if not os.path.exists(USERS_FILE):
        return {}
    with open(USERS_FILE, "r", encoding="utf-8") as file:
        return json.load(file)


def save_users(users):
    os.makedirs(DATA_DIR, exist_ok=True)
    with open(USERS_FILE, "w", encoding="utf-8") as file:
        json.dump(users, file, indent=2)


def hash_password(password, salt):
    value = (salt + password).encode("utf-8")
    return hashlib.sha256(value).hexdigest()


def require_user(data):
    token = data.get("token", "")
    username = sessions.get(token)
    if not username:
        return None, {"ok": False, "message": "Log in first."}
    return username, None


def public_party(party):
    return {
        "id": party["id"],
        "owner": party["owner"],
        "members": party["members"],
        "started": party["started"],
    }


def handle_command(data):
    command = data.get("command")

    with lock:
        users = load_users()

        if command == "register":
            username = data.get("username", "").strip()
            password = data.get("password", "")
            if len(username) < 3 or len(password) < 3:
                return {"ok": False, "message": "Use 3+ letters for user and password."}
            if username in users:
                return {"ok": False, "message": "That user already exists."}

            salt = secrets.token_hex(16)
            users[username] = {"salt": salt, "password": hash_password(password, salt)}
            save_users(users)
            token = secrets.token_hex(24)
            sessions[token] = username
            return {"ok": True, "message": "Account created.", "token": token, "username": username}

        if command == "login":
            username = data.get("username", "").strip()
            password = data.get("password", "")
            user = users.get(username)
            if not user or user["password"] != hash_password(password, user["salt"]):
                return {"ok": False, "message": "Wrong user or password."}

            token = secrets.token_hex(24)
            sessions[token] = username
            return {"ok": True, "message": "Logged in.", "token": token, "username": username}

        if command == "logout":
            sessions.pop(data.get("token", ""), None)
            return {"ok": True, "message": "Logged out."}

        username, error = require_user(data)
        if error:
            return error

        if command == "create_party":
            party_id = str(uuid.uuid4())[:8]
            parties[party_id] = {
                "id": party_id,
                "owner": username,
                "members": [username],
                "started": False,
            }
            return {"ok": True, "party": public_party(parties[party_id])}

        if command == "list_parties":
            return {"ok": True, "parties": [public_party(party) for party in parties.values()]}

        if command == "join_party":
            party = parties.get(data.get("party_id", ""))
            if not party:
                return {"ok": False, "message": "Party not found."}
            if username not in party["members"]:
                party["members"].append(username)
            return {"ok": True, "party": public_party(party)}

        if command == "start_party":
            party = parties.get(data.get("party_id", ""))
            if not party:
                return {"ok": False, "message": "Party not found."}
            if party["owner"] != username:
                return {"ok": False, "message": "Only the owner can start."}
            party["started"] = True
            return {"ok": True, "party": public_party(party)}

        if command == "party_status":
            party = parties.get(data.get("party_id", ""))
            if not party:
                return {"ok": False, "message": "Party not found."}
            return {"ok": True, "party": public_party(party)}

    return {"ok": False, "message": "Unknown command."}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, _format, *_args):
        return

    def send_json(self, status, payload):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.end_headers()
        self.wfile.write(body)

    def do_OPTIONS(self):
        self.send_json(200, {"ok": True})

    def do_GET(self):
        if self.path == "/" or self.path == "/health":
            self.send_json(200, {"ok": True, "message": "The Awoken server is running."})
        else:
            self.send_json(404, {"ok": False, "message": "Not found."})

    def do_POST(self):
        if self.path != "/api":
            self.send_json(404, {"ok": False, "message": "Not found."})
            return

        try:
            length = int(self.headers.get("Content-Length", "0"))
            data = json.loads(self.rfile.read(length).decode("utf-8"))
            response = handle_command(data)
            self.send_json(200, response)
        except Exception as exc:
            self.send_json(500, {"ok": False, "message": str(exc)})


if __name__ == "__main__":
    with ThreadingHTTPServer((HOST, PORT), Handler) as server:
        print(f"The Awoken HTTP server running on {HOST}:{PORT}")
        server.serve_forever()
