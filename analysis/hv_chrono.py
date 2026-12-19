#!/usr/bin/env python3
"""Chronologie appariée d'une trace SEP filtrée (trace_sep_filtered), EP 0x12 + EP 0x08 (+ tout autre EP).

Usage : hv_chrono.py SEP_LOG [--t0-line N] [--tmax S] [--eps 0x12,0x08]

- t relatif = ts - ts(ligne N) (défaut : 1re ligne message).
- EP 0x12 : TAG = op (nom via table sks_ipc_negotiation.md), réponse = TAG|0x80 même TYPE (compteur de txn) ;
  longueur corps = DATA>>16 ; notifications < TAG 0x00/0x01 (lock change).
- EP 0x08 : 0xfc = commande sbio (TYPE = op), réponse appariée = prochain < avec même TYPE ; TAG 0x01 = lockState.
- N'affiche aucun contenu de buffer : seulement seq/sha8 de la ligne `# ool`.
Lecture seule.
"""
import re
import sys

SKS = {
    0x00: "hello", 0x01: "create_keybag", 0x02: "copy_keybag", 0x03: "load_keybag", 0x04: "change_lock_state",
    0x05: "unload_keybag", 0x06: "copy_keybag_uuid", 0x07: "change_secret", 0x08: "kc_wrap", 0x09: "unwrap_pfk_data",
    0x0a: "null_d_key", 0x0b: "create_d_key", 0x0c: "unwrap_d_key", 0x0d: "make_system_keybag",
    0x0e: "set_public_backup_keybag", 0x0f: "rewrap_pfk_data", 0x10: "new_pfk_data", 0x11: "make_public_backup_bag",
    0x12: "escrow_keys_create", 0x13: "escrow_stash_create", 0x14: "escrow_stash_load", 0x15: "escrow_stash_commit",
    0x16: "escrow_stash_destroy", 0x17: "drain_backup_keys", 0x18: "device_state_transition",
    0x19: "get_device_state", 0x1a: "generic_operation", 0x1b: "client_terminate",
    0x1c: "authentication_token_create", 0x1d: "authentication_token_verify", 0x1e: "recover_with_escrow_bag",
    0x1f: "backup_pfk_data", 0x20: "fdr_hmac_data", 0x21: "verify_secret", 0x22: "perform_operation",
    0x23: "get_configuration", 0x24: "set_configuration", 0x25: "remote_session_operate", 0x26: "remote_session",
    0x27: "create_signing_key", 0x28: "sign_remote_signing_key", 0x29: "escrow_stash_enable", 0x2a: "set_env",
    0x2b: "escrow_stash_persist", 0x2c: "escrow_keys_unlock", 0x2d: "public_backup_handle_for_handle",
    0x2e: "unload_public_backup_keybag", 0x2f: "handle_timer_fire", 0x30: "unload_session_keybags",
    0x31: "new_media_key", 0x32: "unwrap_media_key", 0x33: "remote_peer_get_state", 0x34: "remote_peer_drop",
    0x35: "smartcard_register", 0x36: "smartcard_unregister", 0x37: "smartcard_request_unlock",
    0x38: "smartcard_unlock", 0x39: "get_s_key", 0x3a: "set_s_key", 0x3b: "migrate_s_key",
    0x3c: "invalidate_sync_bags", 0x3d: "copy_volume_cookie", 0x3e: "absinthe_collection",
    0x3f: "absinthe_generate", 0x40: "fv_new_vek", 0x41: "fv_unwrap_vek", 0x42: "fv_new_kek", 0x43: "fv_rewrap_kek",
    0x44: "fv_get_size", 0x45: "kc_unwrap", 0x46: "drop_auxiliary_auth", 0x47: "fv_set_protection",
    0x48: "fv_get_blob_state", 0x49: "invalidate_keybag", 0x4a: "keybag_persona_create",
    0x4b: "keybag_persona_delete", 0x4c: "keybag_persona_list", 0x4d: "get_capabilities",
    0x4e: "fv_new_sibling_vek", 0x4f: "fairplay_operation", 0x50: "volume_backup_operation",
    0x51: "identity_operation", 0x52: "identity_migrate_handle0", 0x53: "last_user_operation",
}

MSG = re.compile(r"^(\d+\.\d+) ([<>]) EP=0x([0-9a-f]+) TAG=0x([0-9a-f]+) TYPE=0x([0-9a-f]+) PARAM=0x([0-9a-f]+) DATA=0x([0-9a-f]+)")
OOL = re.compile(r"^# ool (\d+\.\d+) seq=(\d+) EP=0x([0-9a-f]+) dir=([<>]) buf=(\w) sha=(\w+).*?file=(\S+)")


def parse(path):
    msgs = []
    with open(path, errors="replace") as f:
        for ln, line in enumerate(f, 1):
            m = MSG.match(line)
            if m:
                ts, d, ep, tag, typ, par, data = m.groups()
                msgs.append(dict(ln=ln, ts=float(ts), dir=d, ep=int(ep, 16), tag=int(tag, 16), type=int(typ, 16),
                                 param=int(par, 16), data=int(data, 16), ool=None))
                continue
            o = OOL.match(line)
            if o and msgs:
                msgs[-1]["ool"] = dict(seq=int(o.group(2)), sha=o.group(6)[:8], file=o.group(7))
    return msgs


def pair(msgs):
    """Apparie requêtes/réponses. EP 0x12 : TAG|0x80 + même TYPE. EP 0x08 : 0xfc> ↔ prochain 0xfc< même TYPE."""
    used = set()
    for i, m in enumerate(msgs):
        if m["dir"] != ">":
            continue
        for j in range(i + 1, min(len(msgs), i + 400)):
            r = msgs[j]
            if j in used or r["dir"] != "<" or r["ep"] != m["ep"]:
                continue
            if m["ep"] == 0x12 and r["tag"] == (m["tag"] | 0x80) and r["type"] == m["type"]:
                m["resp"] = r; used.add(j); r["req"] = m; break
            if m["ep"] == 0x08 and m["tag"] == 0xfc and r["tag"] in (0xfc, 0xfe) and r["type"] == m["type"]:
                m["resp"] = r; used.add(j); r["req"] = m; break
    return msgs


def name(m):
    if m["ep"] == 0x12:
        if m["dir"] == ">":
            return SKS.get(m["tag"], "?")
        if m["tag"] & 0x80:
            return "rep " + SKS.get(m["tag"] & 0x7f, "?")
        return {0: "notif unlock", 1: "notif lock"}.get(m["tag"], "notif ?")
    if m["ep"] == 0x08:
        if m["tag"] == 0x01:
            return "lockState uid 0x%x = 0x%02x (bit2=%d)" % (m["data"], m["type"], (m["type"] >> 2) & 1)
        return "sbio"
    return ""


def main():
    a = sys.argv[1:]
    path = a[0]
    t0line = int(a[a.index("--t0-line") + 1]) if "--t0-line" in a else None
    tmax = float(a[a.index("--tmax") + 1]) if "--tmax" in a else 1e9
    tmin = float(a[a.index("--tmin") + 1]) if "--tmin" in a else -1e9
    eps = None
    if "--eps" in a:
        eps = {int(x, 16) for x in a[a.index("--eps") + 1].split(",")}
    msgs = pair(parse(path))
    t0 = next((m["ts"] for m in msgs if m["ln"] == t0line), msgs[0]["ts"]) if t0line else msgs[0]["ts"]
    for m in msgs:
        t = m["ts"] - t0
        if t < tmin or t > tmax or (eps and m["ep"] not in eps):
            continue
        if m.get("req"):  # réponse déjà imprimée avec sa requête
            continue
        ln = "L%-5d %+9.3f %s EP=%02x TAG=%02x TYPE=%02x P=%02x DATA=%08x" % (
            m["ln"], t, m["dir"], m["ep"], m["tag"], m["type"], m["param"], m["data"])
        extra = name(m)
        if m["ep"] == 0x12 and m["dir"] == ">":
            extra += " len=0x%x" % (m["data"] >> 16)
        if m["ool"]:
            extra += " [seq %d sha %s]" % (m["ool"]["seq"], m["ool"]["sha"])
        r = m.get("resp")
        if r:
            extra += "  -> L%d +%.1fms TAG=%02x P=%02x" % (r["ln"], (r["ts"] - m["ts"]) * 1e3, r["tag"], r["param"])
            if m["ep"] == 0x12:
                extra += " rlen=0x%x" % (r["data"] >> 16)
        elif m["dir"] == ">":
            extra += "  -> (pas de réponse appariée)"
        print(ln, extra)


if __name__ == "__main__":
    main()
