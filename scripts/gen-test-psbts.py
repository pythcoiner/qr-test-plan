#!/usr/bin/env python3
"""Build the 9 raw PSBT fixtures that gen-qr.py expects.

Each PSBT is a single-input, two-output spend (one external, one
self-change for psbt_H) that exercises one row of PLAN.md §"Behavioural
spec → Signing". Inputs are synthetic — the prevout txid is hashed from
the fixture label so each PSBT round-trips through wally_psbt_from_bytes
deterministically.

Run:
    ./scripts/.venv/bin/python scripts/gen-test-psbts.py

Writes to test-fixtures/raw/psbt_*.bin (one file per fixture).
"""

from __future__ import annotations

import hashlib
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

from embit import bip32, bip39, ec, networks, script
from embit.psbt import PSBT, InputScope, OutputScope, DerivationPath
from embit.transaction import Transaction, TransactionInput, TransactionOutput

REPO_ROOT = Path(__file__).resolve().parent.parent
OUT_DIR = REPO_ROOT / "test-fixtures" / "raw"

MNEMONIC = (
    "abandon abandon abandon abandon abandon abandon abandon abandon "
    "abandon abandon abandon about"
)
NET = networks.NETWORKS["main"]

# Sane defaults for synthetic transactions
INPUT_VALUE_SATS = 100_000
FEE_SATS = 1_000
EXTERNAL_OUTPUT_VALUE = INPUT_VALUE_SATS - FEE_SATS
# A made-up external destination (not derivable from the test mnemonic).
EXTERNAL_BECH32 = "bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh"


def fake_prevout_txid(label: str) -> bytes:
    """Deterministic 32-byte txid for the synthetic input."""
    return hashlib.sha256(b"kern-test-fixture:" + label.encode()).digest()


def parse_path(path_str: str) -> list[int]:
    """`m/84'/0'/3'/0/12` → [0x80000054, 0x80000000, 0x80000003, 0, 12]."""
    parts = path_str.lstrip("m/").split("/")
    out = []
    for p in parts:
        if p.endswith("'") or p.endswith("h"):
            n = int(p[:-1]) | 0x80000000
        else:
            n = int(p)
        out.append(n)
    return out


def derive(root: bip32.HDKey, path: list[int]) -> bip32.HDKey:
    return root.derive(path)


def script_pubkey_for_purpose(child_pub: ec.PublicKey, purpose: int):
    """Build the standard scriptPubKey for the given BIP-purpose at this pubkey."""
    if purpose == 84:  # P2WPKH
        return script.p2wpkh(child_pub)
    if purpose == 86:  # P2TR (single-key, no script tree)
        return script.p2tr(child_pub)
    if purpose == 44:  # P2PKH
        return script.p2pkh(child_pub)
    if purpose == 49:  # P2SH-P2WPKH
        return script.p2sh(script.p2wpkh(child_pub))
    # 9999 — nonsense purpose; treat as P2WPKH on the wire (the fixture
    # tests refusal of the keypath, not the scriptPubKey shape).
    return script.p2wpkh(child_pub)


def build_psbt(
    label: str,
    *,
    in_path: str,
    out_path: str | None = None,
    fp_only_out_path: str | None = None,
    harness_out_path: str | None = None,
    swap_utxo_script: bool = False,
    extra_external_input: bool = False,
    extra_owned_input_path: str | None = None,
    extra_change_path: str | None = None,
) -> bytes:
    """Build a single-input PSBT with our keypath, optionally with a second
    'self' output for classification tests.

    `in_path`:               BIP32 path of the input we'd sign for.
    `out_path`:              if given, second output is this owned path
                             (psbt_H — owned-output classification).
    `fp_only_out_path`:      if given, second output keypath has our
                             fingerprint but the path is non-whitelisted
                             (psbt_I — fp-only must NOT be marked owned).
    `swap_utxo_script`:      replace the witness-utxo scriptPubKey with
                             a different valid scriptPubKey (psbt_G —
                             attacker swap).
    `extra_external_input`:  add a second input that does NOT belong to
                             us (no bip32_derivations; P2WPKH of a dummy
                             pubkey) — for the Partial-signing policy
                             gate (psbt_J — mixed inputs).
    `extra_change_path`:     unused; reserved for future tests.
    """
    seed = bip39.mnemonic_to_seed(MNEMONIC)
    root = bip32.HDKey.from_seed(seed, version=NET["xprv"])
    fp = root.child(0).fingerprint  # actually just root.my_fingerprint?
    fp = root.my_fingerprint

    # --- input pubkey/script
    in_path_ints = parse_path(in_path)
    in_purpose = (in_path_ints[0] & 0x7FFFFFFF) if in_path_ints[0] & 0x80000000 else in_path_ints[0]
    in_child = derive(root, in_path_ints)
    in_pub = in_child.key.get_public_key()
    in_spk = script_pubkey_for_purpose(in_pub, in_purpose)

    if swap_utxo_script:
        # Replace with a different valid P2WPKH at a fixed dummy pubkey.
        # The keypath in the PSBT still points at our key, but the UTXO
        # script doesn't match — the regenerate+verify step must reject.
        dummy_pub = derive(root, parse_path("m/84'/0'/0'/1/77")).key.get_public_key()
        in_spk_in_psbt = script.p2wpkh(dummy_pub)
    else:
        in_spk_in_psbt = in_spk

    # Legacy purposes (P2PKH=44, P2SH-P2WPKH=49) require a full prev tx
    # in the input scope (`non_witness_utxo`) for libwally to compute
    # the legacy sighash. Build a synthetic one whose vout 0 carries
    # the input's scriptPubKey + value, then use its real txid as the
    # spend's prevout. Segwit/taproot inputs keep the deterministic
    # `fake_prevout_txid` since `witness_utxo` alone is sufficient.
    prev_tx = None
    if in_purpose in (44, 49):
        prev_tx = Transaction(
            version=2,
            vin=[
                TransactionInput(
                    txid=b"\x00" * 32,
                    vout=0xFFFFFFFF,
                    sequence=0xFFFFFFFF,
                    script_sig=script.Script(b"\x01" + label[:1].encode() or b"\x01\x42"),
                )
            ],
            vout=[
                TransactionOutput(value=INPUT_VALUE_SATS, script_pubkey=in_spk_in_psbt),
            ],
            locktime=0,
        )
        in_txid = prev_tx.txid()
    else:
        in_txid = fake_prevout_txid(label)

    # --- unsigned tx skeleton
    txin = TransactionInput(
        txid=in_txid,
        vout=0,
        sequence=0xFFFFFFFD,  # RBF
    )

    EXTRA_INPUT_VALUE_SATS = 50_000
    extra_input_pub = None
    extra_input_spk = None
    inputs_list = [txin]
    if extra_external_input:
        # Second input at a P2WPKH of a dummy pubkey we derive but don't
        # claim ownership of. Its bip32_derivations will be left empty so
        # the classifier treats it as NOT owned.
        extra_input_pub = derive(root, parse_path("m/84'/0'/0'/1/99")).key.get_public_key()
        extra_input_spk = script.p2wpkh(extra_input_pub)
        inputs_list.append(
            TransactionInput(
                txid=fake_prevout_txid(label + "_extra"),
                vout=0,
                sequence=0xFFFFFFFD,
            )
        )

    # Second OWNED input on a different signing source (e.g. different
    # account or script type). Used by psbt_L to exercise the per-source
    # "Inputs(N): <amount> from <source>" review row when the same PSBT
    # has owned inputs under two distinct policies.
    extra_owned_pub = None
    extra_owned_path_ints = None
    extra_owned_purpose = None
    extra_owned_spk = None
    if extra_owned_input_path is not None:
        extra_owned_path_ints = parse_path(extra_owned_input_path)
        extra_owned_purpose = (extra_owned_path_ints[0] & 0x7FFFFFFF) \
            if extra_owned_path_ints[0] & 0x80000000 else extra_owned_path_ints[0]
        extra_owned_child = derive(root, extra_owned_path_ints)
        extra_owned_pub = extra_owned_child.key.get_public_key()
        extra_owned_spk = script_pubkey_for_purpose(extra_owned_pub, extra_owned_purpose)
        inputs_list.append(
            TransactionInput(
                txid=fake_prevout_txid(label + "_owned2"),
                vout=0,
                sequence=0xFFFFFFFD,
            )
        )

    total_input = INPUT_VALUE_SATS + (
        EXTRA_INPUT_VALUE_SATS if extra_external_input else 0
    ) + (
        EXTRA_INPUT_VALUE_SATS if extra_owned_input_path is not None else 0
    )
    outputs = [
        TransactionOutput(
            value=total_input - FEE_SATS,
            script_pubkey=script.address_to_scriptpubkey(EXTERNAL_BECH32),
        ),
    ]

    # Optional second self-output (psbt_H) — owned output at out_path
    self_out_pub = None
    self_out_path_ints = None
    if out_path is not None:
        self_out_path_ints = parse_path(out_path)
        self_out_pub = derive(root, self_out_path_ints).key.get_public_key()
        outputs.append(
            TransactionOutput(
                value=10_000,  # tiny self-output
                script_pubkey=script.p2wpkh(self_out_pub),
            )
        )
        # Re-balance external output to keep fee = FEE_SATS
        outputs[0].value = total_input - 10_000 - FEE_SATS

    # Optional fp-only output (psbt_I) — different external scriptPubKey
    # but the keypath in PSBT_OUT_BIP32_DERIVATION points at our fp on
    # a non-standard path. Keep the scriptPubKey as a vanilla external
    # P2WPKH at the wrong-path child to make it look "non-ours" via the
    # regenerate check.
    fp_only_out_pub = None
    fp_only_path_ints = None
    if fp_only_out_path is not None:
        fp_only_path_ints = parse_path(fp_only_out_path)
        fp_only_out_pub = derive(root, fp_only_path_ints).key.get_public_key()
        outputs.append(
            TransactionOutput(
                value=5_000,
                script_pubkey=script.p2wpkh(fp_only_out_pub),
            )
        )
        outputs[0].value = total_input - 5_000 - FEE_SATS

    # Optional harness output (psbt_K) — keypath claims our fp on
    # `harness_out_path`, but the spk is p2wpkh of a *different*
    # derived pubkey (m/0'/0'/0'/0/1234). derive(claimed) → spk
    # mismatch → classifier returns EXPECTED_OWNED. This exercises
    # the harness setting that protects against software-wallet
    # derivation bugs and attacker-supplied spks.
    harness_out_pub = None
    harness_path_ints = None
    if harness_out_path is not None:
        harness_path_ints = parse_path(harness_out_path)
        # Deliberately mismatched spk: use a pubkey from a totally
        # different path so derive(harness_path) cannot reproduce it.
        decoy_pub = derive(root, parse_path("m/0'/0'/0'/0/1234")).key.get_public_key()
        harness_out_pub = decoy_pub
        outputs.append(
            TransactionOutput(
                value=5_000,
                script_pubkey=script.p2wpkh(decoy_pub),
            )
        )
        outputs[0].value = total_input - 5_000 - FEE_SATS

    tx = Transaction(version=2, vin=inputs_list, vout=outputs, locktime=0)

    # --- PSBT scaffold
    psbt_obj = PSBT(tx)

    # --- input scope
    iscope = psbt_obj.inputs[0]
    fake_witness_utxo = TransactionOutput(
        value=INPUT_VALUE_SATS,
        script_pubkey=in_spk_in_psbt,
    )
    if prev_tx is not None:
        # Legacy (P2PKH/P2SH-P2WPKH): non_witness_utxo only. libwally's
        # psbt sighash routing treats any input carrying witness_utxo as
        # segwit-v0 (psbt.c:utxo_from_input + sighash_type), so leaving
        # witness_utxo set on a legacy input produces an invalid sighash.
        iscope.non_witness_utxo = prev_tx
    else:
        iscope.witness_utxo = fake_witness_utxo

    # BIP32 derivation fields: taproot inputs use PSBT_IN_TAP_* (0x16/0x17)
    # instead of the segwit-shaped PSBT_IN_BIP32_DERIVATION (0x06).
    # wally_psbt_sign returns WALLY_EINVAL (-2) if a taproot input only has
    # the segwit-shaped field, so route by purpose.
    if in_purpose == 86:
        xonly_pub = ec.PublicKey.from_xonly(in_pub.xonly())
        iscope.taproot_internal_key = xonly_pub
        iscope.taproot_bip32_derivations[xonly_pub] = (
            [],  # no script-path leaf hashes (BIP86 key-path spend)
            DerivationPath(fp, in_path_ints),
        )
    else:
        iscope.bip32_derivations[in_pub] = DerivationPath(fp, in_path_ints)

    # --- optional second input scope: external (no bip32_derivations set,
    # so the classifier sees it as not owned)
    if extra_external_input:
        iscope_ext = psbt_obj.inputs[1]
        iscope_ext.witness_utxo = TransactionOutput(
            value=EXTRA_INPUT_VALUE_SATS,
            script_pubkey=extra_input_spk,
        )

    # --- optional second OWNED input scope (psbt_L)
    if extra_owned_input_path is not None:
        eo_idx = len(inputs_list) - 1
        iscope_eo = psbt_obj.inputs[eo_idx]
        iscope_eo.witness_utxo = TransactionOutput(
            value=EXTRA_INPUT_VALUE_SATS,
            script_pubkey=extra_owned_spk,
        )
        if extra_owned_purpose == 86:
            xonly = ec.PublicKey.from_xonly(extra_owned_pub.xonly())
            iscope_eo.taproot_internal_key = xonly
            iscope_eo.taproot_bip32_derivations[xonly] = (
                [],
                DerivationPath(fp, extra_owned_path_ints),
            )
        else:
            iscope_eo.bip32_derivations[extra_owned_pub] = DerivationPath(
                fp, extra_owned_path_ints
            )

    # --- output scopes (BIP32 derivations for the self/fp-only outputs)
    if self_out_pub is not None:
        oscope: OutputScope = psbt_obj.outputs[1]
        oscope.bip32_derivations[self_out_pub] = DerivationPath(fp, self_out_path_ints)
    if fp_only_out_pub is not None:
        # Place at the trailing index regardless of whether self-out was
        # also present.
        idx = len(outputs) - 1
        oscope = psbt_obj.outputs[idx]
        oscope.bip32_derivations[fp_only_out_pub] = DerivationPath(fp, fp_only_path_ints)

    if harness_out_pub is not None:
        # Same pattern as fp_only — use the LAST output index; the
        # claim attaches to the decoy spk that derive(claim) won't
        # reproduce.
        idx = len(outputs) - 1
        oscope = psbt_obj.outputs[idx]
        oscope.bip32_derivations[harness_out_pub] = DerivationPath(fp, harness_path_ints)

    return psbt_obj.serialize()


def build_psbt_e_wsh_multisig(label: str) -> bytes:
    """Build the §6 multisig fixture: spend a P2WSH 2-of-2 output that
    matches the registered `desc_wsh_2of2` descriptor.

    Single input at `m/48'/0'/0'/2'/0/0` (chain=0, idx=0 — first
    receive address) of the test mnemonic + a derivable cosigner key
    (test mnemonic + passphrase "cosigner"). The registry-classifier
    in main/core/psbt.c::psbt_classify_input requires:

      - witness_utxo populated with the P2WSH scriptPubKey (the
        spk byte-compare path; see psbt_input_utxo_script()).
      - witness_script populated with the inner sortedmulti script
        (compared byte-for-byte against claim_regenerate(depth=1)).
      - bip32_derivations[ours_pub] mapping our pubkey to its full
        keypath (origin + multi_index + child_num). Cosigner deriv
        is optional for classification but included for correctness.
    """
    seed_ours = bip39.mnemonic_to_seed(MNEMONIC)
    seed_cosig = bip39.mnemonic_to_seed(MNEMONIC, password="cosigner")
    root_ours = bip32.HDKey.from_seed(seed_ours, version=NET["xprv"])
    root_cosig = bip32.HDKey.from_seed(seed_cosig, version=NET["xprv"])

    full_path = parse_path("m/48'/0'/0'/2'/0/0")
    pub_ours = derive(root_ours, full_path).key.get_public_key()
    pub_cosig = derive(root_cosig, full_path).key.get_public_key()

    # sortedmulti — sort the 33-byte SEC pubkeys lexicographically before
    # building the witness script.
    sec_a, sec_b = sorted([pub_ours.sec(), pub_cosig.sec()])
    witness_script_bytes = (
        bytes([0x52])              # OP_2 (m=2)
        + bytes([0x21]) + sec_a    # 33-byte push pubkey A
        + bytes([0x21]) + sec_b    # 33-byte push pubkey B
        + bytes([0x52])            # OP_2 (n=2)
        + bytes([0xae])            # OP_CHECKMULTISIG
    )
    witness_script = script.Script(witness_script_bytes)
    p2wsh_spk = script.p2wsh(witness_script)

    txin = TransactionInput(
        txid=fake_prevout_txid(label),
        vout=0,
        sequence=0xFFFFFFFD,
    )
    outputs = [
        TransactionOutput(
            value=INPUT_VALUE_SATS - FEE_SATS,
            script_pubkey=script.address_to_scriptpubkey(EXTERNAL_BECH32),
        ),
    ]

    tx = Transaction(version=2, vin=[txin], vout=outputs, locktime=0)
    psbt_obj = PSBT(tx)

    iscope = psbt_obj.inputs[0]
    iscope.witness_utxo = TransactionOutput(
        value=INPUT_VALUE_SATS, script_pubkey=p2wsh_spk
    )
    iscope.witness_script = witness_script
    iscope.bip32_derivations[pub_ours] = DerivationPath(
        root_ours.my_fingerprint, full_path
    )
    iscope.bip32_derivations[pub_cosig] = DerivationPath(
        root_cosig.my_fingerprint, full_path
    )

    return psbt_obj.serialize()


def build_psbt_m_mixed_singlesig_multisig(label: str) -> bytes:
    """psbt_M — two owned inputs from two different signing sources:
       0: singlesig P2WPKH at m/84'/0'/0'/0/0  (Native SegWit @ acct 0)
       1: multisig P2WSH 2-of-2 at m/48'/0'/0'/2'/0/0 (matches ms_2of2)

    Exercises the per-source review row when one PSBT mixes a registry
    descriptor and a whitelist policy. Output is a single external
    spend; total fee is 1000 sats.
    """
    seed_ours = bip39.mnemonic_to_seed(MNEMONIC)
    seed_cosig = bip39.mnemonic_to_seed(MNEMONIC, password="cosigner")
    root_ours = bip32.HDKey.from_seed(seed_ours, version=NET["xprv"])
    root_cosig = bip32.HDKey.from_seed(seed_cosig, version=NET["xprv"])

    # --- input 0: BIP84 singlesig
    ss_path = parse_path("m/84'/0'/0'/0/0")
    ss_pub = derive(root_ours, ss_path).key.get_public_key()
    ss_spk = script.p2wpkh(ss_pub)

    # --- input 1: P2WSH 2-of-2 sortedmulti
    ms_path = parse_path("m/48'/0'/0'/2'/0/0")
    ms_pub_ours = derive(root_ours, ms_path).key.get_public_key()
    ms_pub_cosig = derive(root_cosig, ms_path).key.get_public_key()
    sec_a, sec_b = sorted([ms_pub_ours.sec(), ms_pub_cosig.sec()])
    witness_script = script.Script(
        bytes([0x52])
        + bytes([0x21]) + sec_a
        + bytes([0x21]) + sec_b
        + bytes([0x52])
        + bytes([0xae])
    )
    ms_spk = script.p2wsh(witness_script)

    txins = [
        TransactionInput(txid=fake_prevout_txid(label + "_ss"), vout=0,
                         sequence=0xFFFFFFFD),
        TransactionInput(txid=fake_prevout_txid(label + "_ms"), vout=0,
                         sequence=0xFFFFFFFD),
    ]
    total = INPUT_VALUE_SATS * 2
    outputs = [
        TransactionOutput(
            value=total - FEE_SATS,
            script_pubkey=script.address_to_scriptpubkey(EXTERNAL_BECH32),
        ),
    ]
    tx = Transaction(version=2, vin=txins, vout=outputs, locktime=0)
    psbt_obj = PSBT(tx)

    # input 0: singlesig
    iscope0 = psbt_obj.inputs[0]
    iscope0.witness_utxo = TransactionOutput(value=INPUT_VALUE_SATS,
                                             script_pubkey=ss_spk)
    iscope0.bip32_derivations[ss_pub] = DerivationPath(
        root_ours.my_fingerprint, ss_path)

    # input 1: multisig
    iscope1 = psbt_obj.inputs[1]
    iscope1.witness_utxo = TransactionOutput(value=INPUT_VALUE_SATS,
                                             script_pubkey=ms_spk)
    iscope1.witness_script = witness_script
    iscope1.bip32_derivations[ms_pub_ours] = DerivationPath(
        root_ours.my_fingerprint, ms_path)
    iscope1.bip32_derivations[ms_pub_cosig] = DerivationPath(
        root_cosig.my_fingerprint, ms_path)

    return psbt_obj.serialize()


def main() -> int:
    OUT_DIR.mkdir(parents=True, exist_ok=True)

    fixtures = [
        ("psbt_A_bip84_acct3",          dict(in_path="m/84'/0'/3'/0/12")),
        ("psbt_B_bip86",                dict(in_path="m/86'/0'/0'/1/4")),
        ("psbt_C_bip44_acct100",        dict(in_path="m/44'/0'/100'/0/0")),
        ("psbt_D_bip84_idx100",         dict(in_path="m/84'/0'/0'/0/100")),
        ("psbt_F_nonstandard_purpose",  dict(in_path="m/9999'/0'/0'/0/0")),
        ("psbt_G_attacker_swapped_utxo", dict(in_path="m/84'/0'/0'/0/0", swap_utxo_script=True)),
        ("psbt_H_output_classification", dict(in_path="m/84'/0'/0'/0/0", out_path="m/84'/0'/0'/1/3")),
        ("psbt_I_fp_only",              dict(in_path="m/84'/0'/0'/0/0", fp_only_out_path="m/1234'/0'/0'/0/0")),
        ("psbt_J_mixed_inputs",         dict(in_path="m/84'/0'/0'/0/0", extra_external_input=True)),
        ("psbt_K_expected_owned",       dict(in_path="m/84'/0'/0'/0/0", harness_out_path="m/1234'/0'/0'/0/0")),
        ("psbt_L_multisource_singlesig", dict(in_path="m/84'/0'/0'/0/0",
                                              extra_owned_input_path="m/84'/0'/3'/0/12")),
    ]

    for label, kwargs in fixtures:
        data = build_psbt(label, **kwargs)
        path = OUT_DIR / f"{label}.bin"
        path.write_bytes(data)
        print(f"  wrote {path.relative_to(REPO_ROOT)}  ({len(data)} bytes)")

    # Multisig fixture (§6) — separate builder, different shape.
    for label, builder in (
        ("psbt_E_wsh_multisig", build_psbt_e_wsh_multisig),
        ("psbt_M_mixed_singlesig_multisig", build_psbt_m_mixed_singlesig_multisig),
    ):
        data = builder(label)
        path = OUT_DIR / f"{label}.bin"
        path.write_bytes(data)
        print(f"  wrote {path.relative_to(REPO_ROOT)}  ({len(data)} bytes)")

    return 0


if __name__ == "__main__":
    sys.exit(main())
