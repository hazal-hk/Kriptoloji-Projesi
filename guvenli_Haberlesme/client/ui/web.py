import json
import base64
import tempfile
import threading
import webbrowser
from pathlib import Path
from urllib.parse import urlparse, parse_qs
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler

from client.protocol.messages import OperationCode, KeyExchangeAlgorithm
from client.services.messenger import MessengerService

STATIC_DIR = Path(__file__).resolve().parent / "static"


class WebAppState:
    def __init__(self):
        self.lock = threading.Lock()
        self.service: MessengerService | None = None
        self.events: list[dict] = []
        self._seq = 0

    def push_event(self, kind: str, text: str) -> None:
        with self.lock:
            self._seq += 1
            self.events.append({"id": self._seq, "kind": kind, "text": text})
            if len(self.events) > 200:
                self.events = self.events[-200:]

    def get_events_since(self, since_id: int) -> list[dict]:
        with self.lock:
            return [e for e in self.events if e["id"] > since_id]


STATE = WebAppState()


class ClientWebHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args) -> None:
        # Konsolu HTTP loglarıyla kirletmemek için sessize al
        pass

    def _send_json(self, status: int, payload: dict) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read_json(self) -> dict:
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length) if length > 0 else b"{}"
        return json.loads(raw.decode("utf-8"))

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        if parsed.path in ("/", "/index.html"):
            html_path = STATIC_DIR / "index.html"
            content = html_path.read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(content)))
            self.end_headers()
            self.wfile.write(content)
        elif parsed.path == "/api/events":
            qs = parse_qs(parsed.query)
            since = int(qs.get("since", ["0"])[0])
            self._send_json(200, {"ok": True, "events": STATE.get_events_since(since)})
        else:
            self._send_json(404, {"ok": False, "error": "Sayfa bulunamadi."})

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        try:
            data = self._read_json()

            if parsed.path == "/api/connect":
                if STATE.service:
                    STATE.service.disconnect()

                client_name = data.get("client_name") or "Client-A"
                mode = OperationCode[data.get("mode", "INSECURE")]
                kx_alg = KeyExchangeAlgorithm[data.get("kx_alg", "NONE")]
                room_id = data.get("room_id") or "genel"
                is_initiator = bool(data.get("is_initiator", True))

                svc = MessengerService(
                    client_name=client_name,
                    on_text_received=lambda msg: STATE.push_event("in", msg),
                    on_file_received=lambda path, sz: STATE.push_event(
                        "sys", f"PDF kaydedildi: {path} ({sz} byte)"
                    ),
                    on_status_change=lambda st: STATE.push_event("sys", st),
                    on_error=lambda err: STATE.push_event("err", err),
                )
                svc.connect(
                    host=data.get("host", "127.0.0.1"),
                    port=int(data.get("port", 5000)),
                    mode=mode,
                    kx_alg=kx_alg,
                    room_id=room_id,
                    is_initiator=is_initiator,
                )
                STATE.service = svc
                self._send_json(200, {"ok": True})

            elif parsed.path == "/api/disconnect":
                if STATE.service:
                    STATE.service.disconnect()
                    STATE.service = None
                self._send_json(200, {"ok": True})

            elif parsed.path == "/api/kx":
                if not STATE.service:
                    raise RuntimeError("Önce sunucuya bağlanmalisiniz.")
                STATE.service.initiate_key_exchange()
                self._send_json(200, {"ok": True})

            elif parsed.path == "/api/send_text":
                if not STATE.service:
                    raise RuntimeError("Önce sunucuya bağlanmalisiniz.")
                STATE.service.send_text(data["text"])
                self._send_json(200, {"ok": True})

            elif parsed.path == "/api/send_file":
                if not STATE.service:
                    raise RuntimeError("Önce sunucuya bağlanmalisiniz.")
                raw_bytes = base64.b64decode(data["data_b64"])
                safe_name = Path(data.get("filename", "belge.pdf")).name
                tmp_dir = Path(tempfile.gettempdir()) / "kripto_web_uploads"
                tmp_dir.mkdir(parents=True, exist_ok=True)
                tmp_file = tmp_dir / safe_name
                tmp_file.write_bytes(raw_bytes)
                STATE.service.send_file(str(tmp_file))
                self._send_json(200, {"ok": True})

            else:
                self._send_json(404, {"ok": False, "error": "Bilinmeyen API uc noktasi"})

        except Exception as exc:
            self._send_json(400, {"ok": False, "error": str(exc)})


def run_web(ui_port: int = 8080) -> None:
    server = ThreadingHTTPServer(("127.0.0.1", ui_port), ClientWebHandler)
    url = f"http://127.0.0.1:{ui_port}"
    print(f"=== GÜVENLİ HABERLEŞME WEB ARAYÜZÜ ===")
    print(f"Tarayicida aciliyor: {url} (Kapatmak için Ctrl+C)")
    threading.Timer(0.6, lambda: webbrowser.open(url)).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        if STATE.service:
            STATE.service.disconnect()
        server.server_close()
        print("Web arayüzü kapatildi.")