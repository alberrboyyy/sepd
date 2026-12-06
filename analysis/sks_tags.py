#!/usr/bin/env python3
"""Analyse EP 0x12 (SKS) par TAG = opération (table applekeystored_identity.md / sks_ipc_negotiation.md §2).

Lecture seule sur traces/. Affiche la séquence ordonnée des commandes AP->SEP (`>`) avec le nom
d'opération, la longueur (DATA bits16-31), et la réponse appariée (TAG|0x80, même TYPE) : PARAM
(code d'erreur si !=0) + longueur de réponse. Les `# ool` associées (nz, changed) sont résumées.

Usage : python3 analysis/sks_tags.py <dossier> --between <e1> <e2>
"""
import argparse, os, re, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import parse_trace as pt

# TAG -> opération (source: kext, applekeystored_identity.md §2)
OPS = {
 0x00:"hello",0x01:"create_keybag",0x02:"copy_keybag",0x03:"load_keybag",0x04:"change_lock_state",
 0x05:"unload_keybag",0x06:"copy_keybag_uuid",0x07:"change_secret",0x08:"kc_wrap",0x09:"unwrap_pfk_data",
 0x0a:"null_d_key",0x0b:"create_d_key",0x0c:"unwrap_d_key",0x0d:"make_system_keybag",0x0e:"set_public_backup_keybag",
 0x0f:"rewrap_pfk_data",0x10:"new_pfk_data",0x11:"make_public_backup_bag",0x12:"escrow_keys_create",
 0x13:"escrow_stash_create",0x14:"escrow_stash_load",0x15:"escrow_stash_commit",0x16:"escrow_stash_destroy",
 0x17:"drain_backup_keys",0x18:"device_state_transition",0x19:"get_device_state",0x1a:"generic_operation",
 0x1b:"client_terminate",0x1c:"authentication_token_create",0x1d:"authentication_token_verify",
 0x1e:"recover_with_escrow_bag",0x1f:"backup_pfk_data",0x20:"fdr_hmac_data",0x21:"verify_secret",
 0x22:"perform_operation",0x23:"get_configuration",0x24:"set_configuration",0x25:"remote_session_operate",
 0x26:"remote_session",0x27:"create_signing_key",0x28:"sign_remote_signing_key",0x29:"escrow_stash_enable",
 0x2a:"set_env",0x2b:"escrow_stash_persist",0x2c:"escrow_keys_unlock",0x2d:"public_backup_handle_for_handle",
 0x2e:"unload_public_backup_keybag",0x2f:"handle_timer_fire",0x30:"unload_session_keybags",0x31:"new_media_key",
 0x32:"unwrap_media_key",0x33:"remote_peer_get_state",0x34:"remote_peer_drop",0x35:"smartcard_register",
 0x36:"smartcard_unregister",0x37:"smartcard_request_unlock",0x38:"smartcard_unlock",0x39:"get_s_key",
 0x3a:"set_s_key",0x3b:"migrate_s_key",0x3c:"invalidate_sync_bags",0x3d:"copy_volume_cookie",
 0x3e:"absinthe_collection",0x3f:"absinthe_generate",0x40:"fv_new_vek",0x41:"fv_unwrap_vek",0x42:"fv_new_kek",
 0x43:"fv_rewrap_kek",0x44:"fv_get_size",0x45:"kc_unwrap",0x46:"drop_auxiliary_auth",0x47:"fv_set_protection",
 0x48:"fv_get_blob_state",0x49:"invalidate_keybag",0x4a:"keybag_persona_create",0x4b:"keybag_persona_delete",
 0x4c:"keybag_persona_list",0x4d:"get_capabilities",0x4e:"fv_new_sibling_vek",0x4f:"fairplay_operation",
 0x50:"volume_backup_operation",0x51:"identity_operation",0x52:"identity_migrate_handle0",0x53:"last_user_operation",
}

OOL_RE = re.compile(r"nz=(?P<nz>\d+).*?file=(?P<file>\S+)")

def op_name(tag):
    return OPS.get(tag & 0x7f, "?")

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("trace")
    ap.add_argument("--between", nargs=2)
    ap.add_argument("--counts", action="store_true", help="juste le décompte par opération")
    args = ap.parse_args()
    path = pt.resolve_trace_path(args.trace)
    msgs, _, _ = pt.parse_file_full(path)
    if args.between:
        marks = pt.load_marks(pt.marks_path_for(args.trace))
        s, e = pt.find_window(marks, *args.between)
        msgs = pt.filter_window(msgs, s.ts, e.ts)
    msgs = [m for m in msgs if m.ep == 0x12]

    if args.counts:
        from collections import Counter
        req = Counter((m.tag & 0x7f) for m in msgs if m.dir == ">")
        for tag in sorted(req):
            print("  TAG 0x%02x %-28s x%d" % (tag, op_name(tag), req[tag]))
        return

    # ordered requests with paired response (next `<` with same TYPE and TAG|0x80)
    by_line = {m.lineno: m for m in msgs}
    print("%-9s %-5s %-26s %-8s  %-10s | resp %-10s len=0x%s" % ("L","TAG","op","req_len","(DATA)","PARAM/err",""))
    for i, m in enumerate(msgs):
        if m.dir != ">":
            continue
        req_len = (m.data >> 16) & 0xffff
        # find response
        resp = None
        for n in msgs[i+1:i+6]:
            if n.dir == "<" and n.type == m.type and (n.tag & 0x7f) == (m.tag & 0x7f):
                resp = n; break
        rs = ""
        if resp:
            resp_len = (resp.data >> 16) & 0xffff
            err = resp.param
            errtxt = "OK" if err == 0 else ("err 0x%02x(%d)" % (err, err-256 if err>=128 else err))
            rs = "resp L%d PARAM=0x%02x %-14s resp_len=0x%x DATA=0x%08x" % (resp.lineno, err, errtxt, resp_len, resp.data)
        print("L%-7d 0x%02x  %-26s len=0x%-4x DATA=0x%08x | %s" % (
            m.lineno, m.tag, op_name(m.tag), req_len, m.data, rs))

if __name__ == "__main__":
    main()
