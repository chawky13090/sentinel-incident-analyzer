#!/usr/bin/env python3
"""Validation des exports générés (docs/examples) avec des outils tiers indépendants.

- PDF  : pdfinfo (poppler) + pdftotext (contenu, accents, pagination)
- DOCX : python-docx (ouverture) + conversion LibreOffice headless
- XLSX : openpyxl (ouverture, types de cellules, absence de formules) + LibreOffice
Usage : python3 -I scripts/validate-exports.py [dossier]
"""
import subprocess, sys, tempfile, pathlib, zipfile, re

root = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else "docs/examples")
failures = []
report = []

def check(cond, msg):
    (report if cond else failures).append(("OK  " if cond else "FAIL") + " " + msg)

for pdf in sorted(root.glob("*.pdf")):
    info = subprocess.run(["pdfinfo", str(pdf)], capture_output=True, text=True)
    check(info.returncode == 0 and "Pages:" in info.stdout, f"{pdf.name}: pdfinfo ouvre le document ({re.search(r'Pages:\s+(\d+)', info.stdout).group(1) if 'Pages:' in info.stdout else '?'} pages)")
    check("Syntax Error" not in info.stderr, f"{pdf.name}: aucune erreur de syntaxe signalée")
    txt = subprocess.run(["pdftotext", "-layout", str(pdf), "-"], capture_output=True, text=True).stdout
    check("Page 1 /" in txt, f"{pdf.name}: pagination présente")
    check(any(c in txt for c in "éèàç"), f"{pdf.name}: caractères accentués extraits correctement")
    raw = pdf.read_bytes()
    check(not re.search(rb"/(JavaScript|JS|Launch|URI|OpenAction|EmbeddedFile)\b", raw), f"{pdf.name}: aucun contenu actif")

try:
    import docx, openpyxl
except ImportError:
    docx = openpyxl = None

for d in sorted(root.glob("*.docx")):
    with zipfile.ZipFile(d) as z:
        check(z.testzip() is None, f"{d.name}: archive ZIP intègre (CRC)")
        names = z.namelist()
        check(not any("vbaProject" in n or n.endswith(".bin") for n in names), f"{d.name}: aucune macro")
        check(not any(b'TargetMode="External"' in z.read(n) for n in names if n.endswith(".rels")), f"{d.name}: aucune relation externe")
    if docx:
        doc = docx.Document(str(d))
        check(len(doc.paragraphs) > 3 and len(doc.tables) > 0, f"{d.name}: python-docx ouvre le document ({len(doc.paragraphs)} paragraphes, {len(doc.tables)} tableaux)")

for x in sorted(root.glob("*.xlsx")):
    with zipfile.ZipFile(x) as z:
        check(z.testzip() is None, f"{x.name}: archive ZIP intègre (CRC)")
        check(not any(b"<f>" in z.read(n) for n in z.namelist() if n.startswith("xl/worksheets/")), f"{x.name}: aucune formule")
    if openpyxl:
        wb = openpyxl.load_workbook(str(x))
        total = sum(ws.max_row for ws in wb.worksheets)
        check(len(wb.sheetnames) >= 1, f"{x.name}: openpyxl ouvre le classeur ({len(wb.sheetnames)} feuilles, {total} lignes)")
        bad = [c.coordinate for ws in wb.worksheets for row in ws.iter_rows() for c in row if c.data_type == "f"]
        check(not bad, f"{x.name}: aucune cellule de type formule")

with tempfile.TemporaryDirectory() as tmp:
    targets = [str(p) for p in sorted(root.glob("*.docx")) + sorted(root.glob("*.xlsx"))]
    r = subprocess.run(["soffice", "--headless", "--norestore", f"-env:UserInstallation=file://{tmp}/profile", "--convert-to", "pdf", "--outdir", tmp, *targets], capture_output=True, text=True, timeout=300)
    for t in targets:
        out = pathlib.Path(tmp) / (pathlib.Path(t).stem + ".pdf")
        ok = out.exists() and out.stat().st_size > 1000
        pages = ""
        if ok:
            pages = re.search(r"Pages:\s+(\d+)", subprocess.run(["pdfinfo", str(out)], capture_output=True, text=True).stdout)
            pages = f", {pages.group(1)} pages" if pages else ""
        check(ok, f"{pathlib.Path(t).name}: ouvert et converti par LibreOffice{pages}")

print("\n".join(report + failures))
print(f"\n{len(report)} contrôles réussis, {len(failures)} échecs")
sys.exit(1 if failures else 0)
