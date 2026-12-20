#!/usr/bin/env python3
"""Test hors ligne du shim fprintd. A lancer sous un bus de session jetable :

    dbus-run-session -- python3 driver/linux/service/test/test_shim.py

Lance fprintd_shim.py (bus de session, socket de test) et un faux sepd, puis rejoue pour chaque
scenario la logique d'hyprlock 0.9.8 (src/auth/Fingerprint.cpp) : GetDefaultDevice, Claim(""),
VerifyStart("any") ; sur verify-no-match : VerifyStop puis relance apres retry_delay tant que
retries < 3 ; verify-retry-scan : on attend ; match / unknown-error / disconnected : fin.
"""
import os
import subprocess
import sys
import tempfile
import time

import dbus
import dbus.mainloop.glib
from gi.repository import GLib

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from fake_sepd import FakeSepd  # noqa: E402

NAME = "net.reactivated.Fprint"
DEV_IFACE = NAME + ".Device"
TMP = tempfile.mkdtemp(prefix="shimtest-")
SOCK = os.path.join(TMP, "sock")
RETRY_DELAY_MS = 250  # defaut hyprlock


class Hyprlock:
    """Reproduit le comportement fingerprint d'hyprlock, sur sa propre connexion au bus."""

    def __init__(self):
        self.bus = dbus.bus.BusConnection(os.environ["DBUS_SESSION_BUS_ADDRESS"])
        self.statuses, self.retries, self.outcome = [], 0, None
        self.loop = GLib.MainLoop()
        mgr = self.bus.get_object(NAME, "/net/reactivated/Fprint/Manager")
        path = mgr.GetDefaultDevice(dbus_interface=NAME + ".Manager")
        self.dev = dbus.Interface(self.bus.get_object(NAME, path), DEV_IFACE)
        self.bus.add_signal_receiver(self.on_status, "VerifyStatus", DEV_IFACE, None, path,
                                     sender_keyword="sender")

    def on_status(self, result, done, sender=None):
        if sender != self.bus.get_name_owner(NAME):  # comme isSignalFromService()
            return
        self.statuses.append(str(result))
        if result == "verify-no-match":
            self.dev.VerifyStop()
            if self.retries >= 3:
                self.finish("fail: too many failed attempts")
            else:
                GLib.timeout_add(RETRY_DELAY_MS, self.restart)
        elif result == "verify-unknown-error":
            self.dev.VerifyStop()
            self.finish("fail: disabled (unknown error)")
        elif result == "verify-match":
            self.dev.VerifyStop()
            self.finish("unlock")
        elif result == "verify-disconnected":
            self.finish("abort: device disconnected")
        # verify-retry-scan : invite a reposer le doigt, verification toujours active

    def restart(self):
        self.dev.VerifyStart("any")
        self.retries += 1
        return False

    def finish(self, outcome):
        self.outcome = outcome
        self.loop.quit()

    def run(self, seconds=10):
        self.dev.Claim("")
        self.dev.VerifyStart("any")
        GLib.timeout_add(seconds * 1000, lambda: self.finish("TIMEOUT DU TEST") or False)
        self.loop.run()
        if not self.outcome.startswith("abort"):
            self.dev.Release()  # terminate() ; pas fait apres disconnected (abort)
        self.bus.close()


FAILS = []


def check(label, got, want):
    ok = got == want
    print("  %-4s %s = %r" % ("ok" if ok else "FAIL", label, got) + ("" if ok else "  (attendu %r)" % (want,)))
    if not ok:
        FAILS.append(label)


def scenario(title, script, want_statuses, want_outcome, want_requests, server=True):
    print("\n== %s  (sepd rend : %s)" % (title, ", ".join(script) if server else "socket absente"))
    fake = FakeSepd(SOCK, script) if server else None
    h = Hyprlock()
    h.run()
    check("statuts", h.statuses, want_statuses)
    check("issue", h.outcome, want_outcome)
    if fake:
        check("requetes sepd", len(fake.requests), want_requests)
        fake.close()
    time.sleep(0.2)  # laisse le shim traiter la deconnexion


def main():
    dbus.mainloop.glib.DBusGMainLoop(set_as_default=True)
    env = dict(os.environ, SEPD_SOCK=SOCK, SEPD_SHIM_BUS="session", SEPD_SHIM_TIMEOUT_MS="2000")
    shim = subprocess.Popen([sys.executable, os.path.join(HERE, "..", "fprintd_shim.py")], env=env,
                            stderr=open(os.path.join(TMP, "shim.log"), "w"))
    bus = dbus.SessionBus()
    for _ in range(50):
        if bus.name_has_owner(NAME):
            break
        time.sleep(0.1)
    try:
        scenario("match direct", ["match"], ["verify-match"], "unlock", 1)
        scenario("image ratee puis delai puis match", ["retry", "timeout", "match"],
                 ["verify-retry-scan", "verify-match"], "unlock", 3)
        scenario("refus puis match", ["no_match", "match"], ["verify-no-match", "verify-match"], "unlock", 2)
        scenario("3 refus puis sepd verrouille", ["no_match"] * 3 + ["locked"],
                 ["verify-no-match"] * 3 + ["verify-unknown-error"], "fail: disabled (unknown error)", 4)
        scenario("sepd indisponible", ["unavailable"], ["verify-disconnected"], "abort: device disconnected", 1)
        scenario("reponse inconnue", ["bogus"], ["verify-unknown-error"], "fail: disabled (unknown error)", 1)
        scenario("socket absente", [], ["verify-disconnected"], "abort: device disconnected", 0, server=False)

        print("\n== VerifyStop pendant une attente (sepd ne repond pas)")
        fake = FakeSepd(SOCK, ["hang"])
        h = Hyprlock()
        h.dev.Claim("")
        h.dev.VerifyStart("any")
        time.sleep(0.5)
        h.dev.VerifyStop()
        time.sleep(0.5)
        check("connexion sepd fermee par le shim", fake.cancelled, 1)
        check("statuts", h.statuses, [])
        h.dev.Release()
        h.bus.close()
        fake.close()

        print("\n== Claim concurrent, puis liberation automatique quand le client disparait")
        a, b = Hyprlock(), Hyprlock()
        a.dev.Claim("")
        try:
            b.dev.Claim("")
            err = None
        except dbus.DBusException as e:
            err = e.get_dbus_name()
        check("2e Claim", err, NAME + ".Error.AlreadyInUse")
        try:
            b.dev.VerifyStart("any")
            err = None
        except dbus.DBusException as e:
            err = e.get_dbus_name()
        check("VerifyStart sans Claim", err, NAME + ".Error.ClaimDevice")
        a.bus.close()  # hyprlock tue sans Release
        time.sleep(0.3)
        b.dev.Claim("")
        check("Claim apres disparition du 1er client", "ok", "ok")
        b.dev.Release()
        b.bus.close()

        print("\n== Proprietes et Manager")
        dev = bus.get_object(NAME, "/net/reactivated/Fprint/Device/0")
        props = dev.GetAll(DEV_IFACE, dbus_interface="org.freedesktop.DBus.Properties")
        check("scan-type", str(props["scan-type"]), "press")
        mgr = bus.get_object(NAME, "/net/reactivated/Fprint/Manager")
        check("GetDevices", [str(p) for p in mgr.GetDevices(dbus_interface=NAME + ".Manager")],
              ["/net/reactivated/Fprint/Device/0"])
        check("ListEnrolledFingers", [str(f) for f in dev.ListEnrolledFingers("", dbus_interface=DEV_IFACE)],
              ["any"])
    finally:
        shim.terminate()
        shim.wait()
    print("\n--- journal du shim ---")
    print(open(os.path.join(TMP, "shim.log")).read())
    print("RESULTAT :", "ECHEC " + ", ".join(FAILS) if FAILS else "tout est vert")
    sys.exit(1 if FAILS else 0)


if __name__ == "__main__":
    main()
