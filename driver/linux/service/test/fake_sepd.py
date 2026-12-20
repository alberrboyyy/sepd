#!/usr/bin/env python3
"""Faux sepd pour les tests hors ligne : socket Unix ($SEPD_SOCK), une requete JSON par ligne,
rend {"ev":"armed"} puis le resultat scripte suivant (un par connexion).

Element de script special : "hang" = armed puis plus rien (teste l'annulation par VerifyStop).
Usage autonome : SEPD_SOCK=/tmp/x.sock fake_sepd.py match no_match retry ...
"""
import json
import os
import socket
import sys
import threading
import time


class FakeSepd:
    def __init__(self, path, script, delay=0.1):
        self.path, self.script, self.delay = path, list(script), delay
        self.requests = []      # requetes recues (dict)
        self.cancelled = 0      # connexions fermees par le client avant le resultat
        if os.path.exists(path):
            os.unlink(path)
        self.srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.srv.bind(path)
        self.srv.listen(4)
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        while True:
            try:
                conn, _ = self.srv.accept()
            except OSError:
                return
            threading.Thread(target=self._one, args=(conn,), daemon=True).start()

    def _one(self, conn):
        with conn:
            line = conn.makefile("r").readline()
            if not line:
                return
            self.requests.append(json.loads(line))
            item = self.script.pop(0) if self.script else "unavailable"
            conn.sendall(b'{"ev":"armed"}\n')
            if item == "hang":
                if conn.recv(1) == b"":
                    self.cancelled += 1
                return
            time.sleep(self.delay)
            conn.sendall((json.dumps({"result": item}) + "\n").encode())

    def close(self):
        self.srv.close()
        if os.path.exists(self.path):
            os.unlink(self.path)


if __name__ == "__main__":
    f = FakeSepd(os.environ.get("SEPD_SOCK", "/tmp/fake_sepd.sock"), sys.argv[1:])
    print("faux sepd sur", f.path, "script", sys.argv[1:], flush=True)
    while True:
        time.sleep(3600)
