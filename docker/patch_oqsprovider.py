#!/usr/bin/env python3
"""
patch_oqsprovider.py — Habilita coexistência simultânea entre OpenSSL 3.5+ 'default'
e 'oqsprovider' para o sub-experimento comparativo de providers do TCC.
"""
import pathlib
import sys

root = pathlib.Path(sys.argv[1])

p1 = root / "oqsprov" / "oqsprov.c"
s1 = p1.read_text(encoding="utf-8")
# 1. Remove OIDs of pure ML-KEM already registered natively by OpenSSL 3.5+,
#    preventing c_obj_create() failure from re-pushing mlkem512/768/1024 to rt_disabled_algs.
for oid, alg in (
    ("2.16.840.1.101.3.4.4.1", "mlkem512"),
    ("2.16.840.1.101.3.4.4.2", "mlkem768"),
    ("2.16.840.1.101.3.4.4.3", "mlkem1024"),
):
    s1 = s1.replace(f'"{oid}",\n    "{alg}",', f'NULL,\n    "{alg}",')
for alg in (
    "mlkem512",
    "mlkem768",
    "X25519MLKEM768",
    "SecP256r1MLKEM768",
    "SecP384r1MLKEM1024",
    "mlkem1024",
):
    target = f'sk_OPENSSL_STRING_push(rt_disabled_algs, "{alg}");'
    s1 = s1.replace(target, f"/* keep {alg} enabled for TCC provider benchmark */")
p1.write_text(s1, encoding="utf-8")

p2 = root / "oqsprov" / "oqsprov_capabilities.c"
s2 = p2.read_text(encoding="utf-8")
s2 = s2.replace("{512, 128,", "{65200, 128,")
s2 = s2.replace("{513, 192,", "{65201, 192,")
s2 = s2.replace("{0x11ec, 192,", "{65202, 192,")
s2 = s2.replace("{0x11eb, 192,", "{65203, 192,")
s2 = s2.replace("{514, 256,", "{65204, 256,")
s2 = s2.replace("{0x11ED, 256,", "{65205, 256,")
s2 = s2.replace(
    "OQS_GROUP_ENTRY(mlkem512, mlkem512, mlkem512, 16)",
    "OQS_GROUP_ENTRY(oqs_mlkem512, oqs_mlkem512, mlkem512, 16)",
)
s2 = s2.replace(
    "OQS_GROUP_ENTRY(mlkem768, mlkem768, mlkem768, 20)",
    "OQS_GROUP_ENTRY(oqs_mlkem768, oqs_mlkem768, mlkem768, 20)",
)
s2 = s2.replace(
    "OQS_GROUP_ENTRY(X25519MLKEM768, X25519MLKEM768, X25519MLKEM768, 24)",
    "OQS_GROUP_ENTRY(x25519_mlkem768, x25519_mlkem768, X25519MLKEM768, 24)",
)
s2 = s2.replace(
    "OQS_GROUP_ENTRY(SecP256r1MLKEM768, SecP256r1MLKEM768, SecP256r1MLKEM768,\n                    25)",
    "OQS_GROUP_ENTRY(p256_mlkem768, p256_mlkem768, SecP256r1MLKEM768, 25)",
)
s2 = s2.replace(
    "OQS_GROUP_ENTRY(mlkem1024, mlkem1024, mlkem1024, 26)",
    "OQS_GROUP_ENTRY(oqs_mlkem1024, oqs_mlkem1024, mlkem1024, 26)",
)
s2 = s2.replace(
    "OQS_GROUP_ENTRY(SecP384r1MLKEM1024, SecP384r1MLKEM1024, SecP384r1MLKEM1024,\n                    28)",
    "OQS_GROUP_ENTRY(p384_mlkem1024, p384_mlkem1024, SecP384r1MLKEM1024, 28)",
)
p2.write_text(s2, encoding="utf-8")
print("[patch_oqsprovider] Patch aplicado com sucesso.")
