"""Génère data/oui.tsv.gz (préfixes MAC -> fabricant) depuis le fichier « manuf » de
Wireshark, lui-même tiré du registre public de l'IEEE.

Usage : python tools/gen_oui.py <fichier manuf>
Source : https://www.wireshark.org/download/automated/data/manuf
(mis à jour chaque semaine ; ne pas le télécharger plus souvent).

Format produit, une ligne par bloc : `PRÉFIXE_HEX<TAB>BITS<TAB>Fabricant`
(BITS = 24, 28 ou 36 selon la taille du bloc attribué).
"""
import gzip, pathlib, sys

src = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8", errors="replace")
rows = []
for line in src.splitlines():
    if not line or line.startswith("#"):
        continue
    parts = line.split("\t")
    prefix = parts[0].strip()
    bits = 24
    if "/" in prefix:
        prefix, b = prefix.split("/")
        bits = int(b)
    hexp = prefix.replace(":", "").replace("-", "").upper()
    # Le nom complet est en 3e colonne ; repli sur le nom court.
    name = (parts[2] if len(parts) > 2 and parts[2].strip() else parts[1] if len(parts) > 1 else "").strip()
    if not name or not all(c in "0123456789ABCDEF" for c in hexp):
        continue
    hexp = hexp[: (bits + 3) // 4]
    rows.append(f"{hexp}\t{bits}\t{name}")
out = pathlib.Path(__file__).resolve().parent.parent / "data" / "oui.tsv.gz"
out.write_bytes(gzip.compress(("\n".join(rows) + "\n").encode("utf-8"), 9, mtime=0))
print(f"{len(rows)} blocs -> {out} ({out.stat().st_size} octets)")
