#!/usr/bin/env python3
"""Shim fprintd minimal pour hyprlock : publie net.reactivated.Fprint sur le bus et relaie chaque
VerifyStart vers sepd (socket Unix, une requete JSON par ligne).

Ce qui est implemente = ce qu'hyprlock 0.9.7/0.9.8 appelle (src/auth/Fingerprint.cpp) :
  Manager.GetDefaultDevice, Device.Claim/VerifyStart/VerifyStop/Release, signaux VerifyStatus
  et VerifyFingerSelected. En plus, par politesse : Manager.GetDevices, Device.ListEnrolledFingers,
  org.freedesktop.DBus.Properties (Get/GetAll).

Resultat sepd -> VerifyStatus fprintd :
  match        -> verify-match        (done)
  no_match     -> verify-no-match     (done ; hyprlock fait VerifyStop puis relance VerifyStart)
  retry        -> verify-retry-scan   (pas done ; le shim redemande lui-meme a sepd)
  timeout      -> rien ; le shim redemande a sepd tant que la verification est active
  locked       -> verify-unknown-error (done ; hyprlock arrete l'empreinte jusqu'au prochain verrouillage)
  unavailable  -> verify-disconnected (done ; idem, message « device disconnected »)
  socket absente / fermee sans resultat -> verify-disconnected ; reponse illisible -> verify-unknown-error

Variables d'environnement (tests) : SEPD_SOCK (defaut /run/sepd/sock), SEPD_SHIM_BUS (system|session),
SEPD_SHIM_TIMEOUT_MS (timeout_ms envoye a sepd, defaut 30000).
"""
import json
import os
import pwd
import socket
import sys
import threading

import dbus
import dbus.mainloop.glib
import dbus.service
from gi.repository import GLib

SOCK = os.environ.get("SEPD_SOCK", "/run/sepd/sock")
BUS = os.environ.get("SEPD_SHIM_BUS", "system")
TIMEOUT_MS = int(os.environ.get("SEPD_SHIM_TIMEOUT_MS", "30000"))

NAME = "net.reactivated.Fprint"
MANAGER_PATH = "/net/reactivated/Fprint/Manager"
DEVICE_PATH = "/net/reactivated/Fprint/Device/0"
MANAGER_IFACE = NAME + ".Manager"
DEVICE_IFACE = NAME + ".Device"
PROPS_IFACE = "org.freedesktop.DBus.Properties"

FINAL = {
    "match": "verify-match",
    "no_match": "verify-no-match",
    "locked": "verify-unknown-error",
    "unavailable": "verify-disconnected",
}

PROPS = {
    "name": dbus.String("Touch ID (SEP, sepd)"),
    "num-enroll-stages": dbus.Int32(0),
    "scan-type": dbus.String("press"),
    "finger-present": dbus.Boolean(False),
    "finger-needed": dbus.Boolean(False),
}


def log(msg):
    print(msg, file=sys.stderr, flush=True)


def fprint_error(name, msg):
    return dbus.DBusException(msg, name=NAME + ".Error." + name)


class Job:
    """Une verification en cours (de VerifyStart a VerifyStop ou au resultat final)."""

    def __init__(self):
        self.lock = threading.Lock()
        self.sock = None
        self.stopped = False

    def stop(self):
        with self.lock:
            self.stopped = True
            if self.sock is not None:
                try:
                    self.sock.shutdown(socket.SHUT_RDWR)  # debloque le recv du fil
                except OSError:
                    pass

    def ask_sepd(self):
        """Une requete verify. Rend le resultat sepd (str), ou None si la verification a ete arretee."""
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(TIMEOUT_MS / 1000 + 15)  # garde si sepd ne repond jamais
        with self.lock:
            if self.stopped:
                s.close()
                return None
            self.sock = s
        try:
            s.connect(SOCK)
            s.sendall((json.dumps({"op": "verify", "timeout_ms": TIMEOUT_MS}) + "\n").encode())
            for line in s.makefile("r", encoding="utf-8"):
                msg = json.loads(line)
                if "result" in msg:
                    return str(msg["result"])
                # {"ev":"armed"} : rien a faire cote fprintd
            return None if self.stopped else "unavailable"  # EOF sans resultat
        except (OSError, socket.timeout):
            return None if self.stopped else "unavailable"
        except (ValueError, UnicodeDecodeError):
            return None if self.stopped else "error"
        finally:
            with self.lock:
                self.sock = None
            s.close()


class Manager(dbus.service.Object):
    @dbus.service.method(MANAGER_IFACE, out_signature="ao")
    def GetDevices(self):
        return dbus.Array([dbus.ObjectPath(DEVICE_PATH)], signature="o")

    @dbus.service.method(MANAGER_IFACE, out_signature="o")
    def GetDefaultDevice(self):
        return dbus.ObjectPath(DEVICE_PATH)


class Device(dbus.service.Object):
    def __init__(self, bus, path):
        super().__init__(bus, path)
        self.bus = bus
        self.owner = None  # nom unique du client qui a fait Claim
        self.watch = None
        self.job = None

    # --- utilitaires -------------------------------------------------------------------------
    def _check_owner(self, sender):
        if self.owner is None or sender != self.owner:
            raise fprint_error("ClaimDevice", "Device was not claimed by the caller")

    def _stop_job(self):
        if self.job is not None:
            self.job.stop()
            self.job = None

    def _release(self):
        self._stop_job()
        if self.watch is not None:
            self.watch.cancel()
            self.watch = None
        self.owner = None

    def _owner_changed(self, new_owner):
        if not new_owner and self.owner is not None:
            log("client %s parti : liberation" % self.owner)
            self._release()

    def _emit(self, job, status, done):
        # Boucle GLib. On n'emet que pour la verification courante (pas apres VerifyStop/Release).
        if job is self.job and not job.stopped:
            log("VerifyStatus %s done=%s" % (status, done))
            self.VerifyStatus(status, done)
            if done:
                self.job = None
        return False

    def _run(self, job):
        # Fil de travail : bloque sur la socket, ne touche au bus que via GLib.idle_add.
        while True:
            result = job.ask_sepd()
            if result is None:
                return
            log("sepd -> %s" % result)
            if result == "timeout":
                continue
            if result == "retry":
                GLib.idle_add(self._emit, job, "verify-retry-scan", False)
                continue
            GLib.idle_add(self._emit, job, FINAL.get(result, "verify-unknown-error"), True)
            return

    # --- methodes D-Bus ---------------------------------------------------------------------
    @dbus.service.method(DEVICE_IFACE, in_signature="s", sender_keyword="sender")
    def Claim(self, username, sender=None):
        uid = self.bus.get_unix_user(sender)
        if username and uid != 0 and username != pwd.getpwuid(uid).pw_name:
            raise fprint_error("PermissionDenied", "Not allowed to claim for another user")
        if self.owner is not None:
            if self.owner == sender:
                raise fprint_error("AlreadyInUse", "Device already claimed by the caller")
            raise fprint_error("AlreadyInUse", "Device already in use by another client")
        self.owner = sender
        self.watch = self.bus.watch_name_owner(sender, self._owner_changed)
        log("Claim par %s (uid %d)" % (sender, uid))

    @dbus.service.method(DEVICE_IFACE, sender_keyword="sender")
    def Release(self, sender=None):
        self._check_owner(sender)
        log("Release par %s" % sender)
        self._release()

    @dbus.service.method(DEVICE_IFACE, in_signature="s", sender_keyword="sender")
    def VerifyStart(self, finger_name, sender=None):
        self._check_owner(sender)
        if self.job is not None:
            raise fprint_error("AlreadyInUse", "Verification already in progress")
        self.job = Job()
        threading.Thread(target=self._run, args=(self.job,), daemon=True).start()
        self.VerifyFingerSelected("any")
        log("VerifyStart (%s)" % finger_name)

    @dbus.service.method(DEVICE_IFACE, sender_keyword="sender")
    def VerifyStop(self, sender=None):
        self._check_owner(sender)
        self._stop_job()  # sans erreur si rien en cours (hyprlock l'appelle apres un resultat final)

    @dbus.service.method(DEVICE_IFACE, in_signature="s", out_signature="as")
    def ListEnrolledFingers(self, username):
        # Le SEP ne dit pas quel doigt : un gabarit est enrole, on le presente comme "any".
        return dbus.Array(["any"], signature="s")

    @dbus.service.signal(DEVICE_IFACE, signature="s")
    def VerifyFingerSelected(self, finger_name):
        pass

    @dbus.service.signal(DEVICE_IFACE, signature="sb")
    def VerifyStatus(self, result, done):
        pass

    # --- proprietes ---------------------------------------------------------------------------
    @dbus.service.method(PROPS_IFACE, in_signature="ss", out_signature="v")
    def Get(self, interface, prop):
        if interface != DEVICE_IFACE or prop not in PROPS:
            raise dbus.DBusException("No such property", name="org.freedesktop.DBus.Error.InvalidArgs")
        return PROPS[prop]

    @dbus.service.method(PROPS_IFACE, in_signature="s", out_signature="a{sv}")
    def GetAll(self, interface):
        if interface != DEVICE_IFACE:
            return dbus.Dictionary({}, signature="sv")
        return dbus.Dictionary(PROPS, signature="sv")


def main():
    dbus.mainloop.glib.DBusGMainLoop(set_as_default=True)
    bus = dbus.SessionBus() if BUS == "session" else dbus.SystemBus()
    name = dbus.service.BusName(NAME, bus, do_not_queue=True)  # noqa: F841 (garde le nom)
    Manager(bus, MANAGER_PATH)
    Device(bus, DEVICE_PATH)
    log("pret : %s sur le bus %s, sepd = %s" % (NAME, BUS, SOCK))
    GLib.MainLoop().run()


if __name__ == "__main__":
    main()
