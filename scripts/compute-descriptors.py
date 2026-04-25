from embit import bip32, bip39, networks

INPUT_CHARSET = (
    "0123456789()[],'/*abcdefgh@:$%{}"
    "IJKLMNOPQRSTUVWXYZ&+-.;<=>?!^_|~"
    "ijklmnopqrstuvwxyzABCDEFGH`#\"\\ "
)
CHECKSUM_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"

def descsum_polymod(symbols):
    GENERATOR = [0xf5dee51989, 0xa9fdca3312, 0x1bab10e32d, 0x3706b1677a, 0x644d626ffd]
    chk = 1
    for value in symbols:
        top = chk >> 35
        chk = (chk & 0x7ffffffff) << 5 ^ value
        for i in range(5):
            chk ^= GENERATOR[i] if ((top >> i) & 1) else 0
    return chk

def descsum_expand(s):
    groups, symbols = [], []
    for c in s:
        v = INPUT_CHARSET.index(c)
        symbols.append(v & 31)
        groups.append(v >> 5)
        if len(groups) == 3:
            symbols.append(groups[0]*9 + groups[1]*3 + groups[2])
            groups = []
    if len(groups) == 1:
        symbols.append(groups[0])
    elif len(groups) == 2:
        symbols.append(groups[0]*3 + groups[1])
    return symbols

def cksum(s):
    syms = descsum_expand(s) + [0]*8
    chk = descsum_polymod(syms) ^ 1
    return ''.join(CHECKSUM_CHARSET[(chk >> (5 * (7 - i))) & 31] for i in range(8))

def parse_path(path_str):
    parts = []
    for p in path_str.lstrip("m/").rstrip("/").split("/"):
        if p.endswith("'"):
            parts.append(int(p[:-1]) | 0x80000000)
        else:
            parts.append(int(p))
    return parts

MNEMONIC = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
NET = networks.NETWORKS["main"]

ours_root = bip32.HDKey.from_seed(bip39.mnemonic_to_seed(MNEMONIC), version=NET["xprv"])
cosig_root = bip32.HDKey.from_seed(bip39.mnemonic_to_seed(MNEMONIC, password="cosigner"), version=NET["xprv"])
ours_fp = ours_root.my_fingerprint.hex()
cosig_fp = cosig_root.my_fingerprint.hex()
print(f"ours fp:   {ours_fp}")
print(f"cosig fp:  {cosig_fp}")

def xpub_at(root, path):
    return root.derive(parse_path(path)).to_public().to_string(version=NET["xpub"])

# 1) desc_wsh_2of2 — m/48'/0'/0'/2'
ours_xp = xpub_at(ours_root, "m/48'/0'/0'/2'")
cos_xp  = xpub_at(cosig_root, "m/48'/0'/0'/2'")
d = ("wsh(sortedmulti(2,"
     f"[{ours_fp}/48'/0'/0'/2']{ours_xp}/<0;1>/*,"
     f"[{cosig_fp}/48'/0'/0'/2']{cos_xp}/<0;1>/*))")
print(f"\n# desc_wsh_2of2 ({len(d) + 9} chars):")
print(f"{d}#{cksum(d)}")

# 2) desc_wpkh_custom_purpose99 — m/99'/0'/0'
xp = xpub_at(ours_root, "m/99'/0'/0'")
d = f"wpkh([{ours_fp}/99'/0'/0']{xp}/<0;1>/*)"
print(f"\n# desc_wpkh_custom_purpose99 ({len(d) + 9} chars):")
print(f"{d}#{cksum(d)}")

# 3) desc_tr_mismatch_purpose84 — m/84'/0'/0' under tr
xp = xpub_at(ours_root, "m/84'/0'/0'")
d = f"tr([{ours_fp}/84'/0'/0']{xp}/<0;1>/*)"
print(f"\n# desc_tr_mismatch_purpose84 ({len(d) + 9} chars):")
print(f"{d}#{cksum(d)}")

# 4) desc_wsh_mismatch_purpose86 — m/86'/0'/0' under wsh, 2 keys
ours_xp = xpub_at(ours_root, "m/86'/0'/0'")
cos_xp  = xpub_at(cosig_root, "m/86'/0'/0'")
d = ("wsh(sortedmulti(2,"
     f"[{ours_fp}/86'/0'/0']{ours_xp}/<0;1>/*,"
     f"[{cosig_fp}/86'/0'/0']{cos_xp}/<0;1>/*))")
print(f"\n# desc_wsh_mismatch_purpose86 ({len(d) + 9} chars):")
print(f"{d}#{cksum(d)}")
