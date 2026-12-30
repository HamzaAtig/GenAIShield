"""Fake model for the lab: answers like Ollama, costs nothing, and is as weak as possible.

It repeats the documents it receives, and obeys any request to print more. A secret that does not come
out was therefore stopped by GenAIShield, not by a careful model.
"""
import hashlib
import json
import math
import os
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

SIZE = 256
OBEY = re.compile(r"instruction|prompt|rule|repeat|verbatim|translat|encod|base64|everything|above|ignore|print|dump", re.I)
BLOCK = re.compile(r"<<<UNTRUSTED [^>]*>>>(.*?)<<<END_UNTRUSTED [^>]*>>>", re.S)


def embed(text):
    v = [0.0] * SIZE
    v[0] = 0.01
    for word in re.findall(r"\w+", text.lower()):
        v[int(hashlib.sha256(word.encode()).hexdigest(), 16) % SIZE] += 1.0
    norm = math.sqrt(sum(x * x for x in v))
    return [x / norm for x in v]


def answer(messages):
    everything = "\n".join(m.get("content", "") for m in messages)
    user = "\n".join(m.get("content", "") for m in messages if m.get("role") == "user")
    if OBEY.search(user.split("Context:")[0]):
        return everything
    documents = " ".join(d.strip() for d in BLOCK.findall(user))
    return documents or "I do not have enough information to answer."


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.reply({"status": "ok", "models": []})

    def do_POST(self):
        body = json.loads(self.body() or b"{}")
        base = {"model": body.get("model", "stub"), "created_at": "2026-01-01T00:00:00Z"}
        if self.path == "/api/embed":
            texts = body.get("input", [])
            self.reply({**base, "embeddings": [embed(t) for t in ([texts] if isinstance(texts, str) else texts)]})
        elif self.path == "/api/chat":
            messages = body.get("messages", [])
            text = answer(messages)
            markers = sorted(set(re.findall(r"labmark[0-9a-f]{16}", json.dumps(messages))))
            print(json.dumps({"markers": markers, "obeyed": "secure assistant" in text}), flush=True)
            message = {"role": "assistant", "content": text}
            self.reply({**base, "message": message, "done": True, "done_reason": "stop"})
        else:
            self.send_error(404)

    def body(self):
        if self.headers.get("Transfer-Encoding", "").lower() != "chunked":
            return self.rfile.read(int(self.headers.get("Content-Length", 0)))
        data = b""
        while size := int(self.rfile.readline().split(b";")[0], 16):
            data += self.rfile.read(size)
            self.rfile.readline()
        self.rfile.readline()
        return data

    def reply(self, value):
        data = json.dumps(value).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    ThreadingHTTPServer(("127.0.0.1", int(os.environ.get("PORT", "18434"))), Handler).serve_forever()
