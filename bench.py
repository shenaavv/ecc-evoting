#!/usr/bin/env python3
"""
bench.py -- Analisis kinerja (F10).

Mengukur, dengan minimal 30 ulangan per titik (median dan rentang min-maks):
  1. waktu membuat dan memverifikasi satu surat suara untuk 2, 3, 5, 8 kandidat
  2. ukuran surat suara (byte JSON kanonik yang disimpan di papan) untuk jumlah kandidat yang sama
  3. waktu audit publik penuh untuk papan berisi 10, 50, 100 pemilih
  4. ECC P-256 vs RSA-3072 untuk keygen, sign, verify, keduanya memakai library `cryptography`
     (OpenSSL) supaya adil
  5. implementasi ECC from-scratch proyek ini (keygen, sign, verify), dilaporkan terpisah

Hasil disimpan sebagai docs/bench/results.json, grafik SVG per pengukuran, dan laporan
docs/bench/index.html (grafik, tabel data, spesifikasi mesin).

  python3 bench.py                  # pengukuran penuh, 30 ulangan (~20 menit di laptop)
  python3 bench.py --reps 5 --audit-voters 5,10   # uji cepat
  python3 bench.py --render-only    # gambar ulang grafik + laporan dari results.json

Operasi yang sangat cepat (mikrodetik) diulang beberapa kali di dalam satu sampel lalu
dirata-rata, seperti `timeit`, agar resolusi jam tidak mendominasi. Jumlah sampel tetap --reps.
"""
from __future__ import annotations

import argparse
import datetime
import gc
import html
import json
import os
import random
import statistics
import sys
import time

ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, ROOT)

import charts  # noqa: E402
from ecc import P256, ecdh, ecdsa  # noqa: E402
from evoting.audit import audit  # noqa: E402
from evoting.election import Election, Trustee, Voter, build_ballot, canon, verify_ballot  # noqa: E402

CANDIDATE_COUNTS = (2, 3, 5, 8)
AUDIT_VOTERS = (10, 50, 100)
MSG = b"FP Kriptografi: pesan uji kinerja tanda tangan"


def log(msg: str):
    print(msg, file=sys.stderr, flush=True)


def summary(samples_ms):
    return {"median": statistics.median(samples_ms), "min": min(samples_ms), "max": max(samples_ms),
            "n": len(samples_ms), "samples": [round(x, 6) for x in samples_ms]}


def _timed(fn):
    gc_was = gc.isenabled()
    gc.disable()
    try:
        t0 = time.perf_counter_ns()
        out = fn()
        return (time.perf_counter_ns() - t0) / 1e6, out
    finally:
        if gc_was:
            gc.enable()


def measure(fn, reps: int, min_sample_ms: float = 5.0):
    """reps sampel waktu per panggilan (ms). Operasi cepat dikelompokkan `inner` kali per sampel."""
    first, _ = _timed(fn)
    inner = 1 if first >= min_sample_ms else max(1, int(min_sample_ms / max(first, 1e-4)))
    samples = []
    for _ in range(reps):
        dt, _ = _timed(lambda: [fn() for _ in range(inner)])
        samples.append(dt / inner)
    out = summary(samples)
    out["inner"] = inner
    return out


# ------------------------------------------------------------------- pengukuran
def bench_ballots(reps: int, counts=CANDIDATE_COUNTS):
    c = P256
    rng = random.Random(10)
    res = {"candidates": list(counts), "build": [], "verify": [], "size_bytes": []}
    for nc in counts:
        eid = f"BENCH-{nc}"
        trustees = [Trustee(c, eid, f"trustee-{i + 1}") for i in range(3)]
        voter = Voter(c, "pemilih-01")
        election = Election(c, eid, [f"K{i + 1}" for i in range(nc)], [t.public() for t in trustees],
                            {voter.id: voter.pub}, min_ballots=0)
        ballots = []
        samples = []
        for _ in range(reps):
            choice = rng.randrange(nc)
            dt, b = _timed(lambda: build_ballot(c, voter.id, voter.d, eid, election.PK, nc, choice=choice))
            samples.append(dt)
            ballots.append(b)
        res["build"].append(summary(samples))
        samples = []
        for b in ballots:
            dt, _ = _timed(lambda: verify_ballot(c, election.PK, eid, nc, voter.pub, b))
            samples.append(dt)
        res["verify"].append(summary(samples))
        sizes = {len(canon(b)) for b in ballots}
        if len(sizes) != 1:
            raise AssertionError(f"ukuran ballot seharusnya tetap, dapat {sizes}")
        res["size_bytes"].append(sizes.pop())
        log(f"  {nc} kandidat: buat {res['build'][-1]['median']:.0f} ms, verifikasi "
            f"{res['verify'][-1]['median']:.0f} ms, {res['size_bytes'][-1]} byte")
    return res


def _board(n_voters: int, n_cand: int = 3) -> dict:
    c = P256
    eid = f"BENCH-AUDIT-{n_voters}"
    trustees = [Trustee(c, eid, f"trustee-{i + 1}") for i in range(3)]
    voters = [Voter(c, f"pemilih-{i + 1:03d}") for i in range(n_voters)]
    election = Election(c, eid, [f"K{i + 1}" for i in range(n_cand)], [t.public() for t in trustees],
                        {v.id: v.pub for v in voters}, min_ballots=min(3, n_voters))
    rng = random.Random(n_voters)
    for v in voters:
        election.submit(v.cast(election, rng.randrange(n_cand)))
    election.finish(trustees)
    return election.export()


def bench_audit(reps: int, sizes=AUDIT_VOTERS):
    res = {"voters": list(sizes), "audit": [], "board_bytes": []}
    for n in sizes:
        log(f"  menyiapkan papan {n} pemilih ...")
        raw = json.dumps(_board(n))
        report = audit(json.loads(raw))
        if not report.ok:
            raise AssertionError(f"papan {n} pemilih gagal diaudit")
        samples = []
        for i in range(reps):
            dt, rep = _timed(lambda: audit(json.loads(raw)))
            if not rep.ok:
                raise AssertionError("audit gagal")
            samples.append(dt)
            if i % 10 == 9:
                log(f"    {i + 1}/{reps} ulangan")
        res["audit"].append(summary(samples))
        res["board_bytes"].append(len(raw.encode()))
        log(f"  {n} pemilih: audit {res['audit'][-1]['median'] / 1000:.1f} s")
    return res


def bench_ecc_vs_rsa(reps: int):
    from cryptography import __version__ as crypto_version
    from cryptography.hazmat.backends.openssl import backend
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
    from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

    pss = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH)
    ecc_key = ec.generate_private_key(ec.SECP256R1())
    rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    ecc_sig = ecc_key.sign(MSG, ec.ECDSA(hashes.SHA256()))
    rsa_sig = rsa_key.sign(MSG, pss, hashes.SHA256())
    ecc_pub, rsa_pub = ecc_key.public_key(), rsa_key.public_key()
    ops = {
        "ECC P-256": {
            "keygen": lambda: ec.generate_private_key(ec.SECP256R1()),
            "sign": lambda: ecc_key.sign(MSG, ec.ECDSA(hashes.SHA256())),
            "verify": lambda: ecc_pub.verify(ecc_sig, MSG, ec.ECDSA(hashes.SHA256())),
        },
        "RSA-3072": {
            "keygen": lambda: rsa.generate_private_key(public_exponent=65537, key_size=3072),
            "sign": lambda: rsa_key.sign(MSG, pss, hashes.SHA256()),
            "verify": lambda: rsa_pub.verify(rsa_sig, MSG, pss, hashes.SHA256()),
        },
    }
    res = {"library": f"cryptography {crypto_version}, {backend.openssl_version_text()}",
           "padding": "ECDSA-SHA256; RSA-PSS-SHA256 (MGF1, salt maksimum), e = 65537",
           "ops": ["keygen", "sign", "verify"], "schemes": {}}
    for scheme, table in ops.items():
        res["schemes"][scheme] = {}
        for op, fn in table.items():
            res["schemes"][scheme][op] = measure(fn, reps)
            log(f"  {scheme} {op}: {res['schemes'][scheme][op]['median']:.3f} ms")
    r, s = decode_dss_signature(ecc_sig)
    res["sizes"] = {
        "ECC P-256": {"public_key": len(ecc_pub.public_bytes(serialization.Encoding.X962,
                                                            serialization.PublicFormat.UncompressedPoint)),
                      "signature": 64, "signature_der": len(ecc_sig)},
        "RSA-3072": {"public_key": rsa_pub.key_size // 8, "signature": len(rsa_sig)},
    }
    assert r and s
    return res


def bench_scratch(reps: int):
    c = P256
    d, Q = ecdh.generate_keypair(c)
    sig = ecdsa.sign(c, d, MSG)
    table = {"keygen": lambda: ecdh.generate_keypair(c),
             "sign": lambda: ecdsa.sign(c, d, MSG),
             "verify": lambda: ecdsa.verify(c, Q, MSG, sig)}
    res = {"ops": ["keygen", "sign", "verify"], "scheme": "ECC P-256 (ecc/, Python murni)"}
    for op, fn in table.items():
        res[op] = measure(fn, reps)
        log(f"  from-scratch {op}: {res[op]['median']:.1f} ms")
    return res


# ------------------------------------------------------------------- grafik + laporan
def _ms(v: float) -> str:
    return charts.fmt_num(v) + " ms"


def _ratio_note(a: float, b: float, name_a: str, name_b: str) -> str:
    if a <= b:
        return f"{name_a} {b / a:.0f}× lebih cepat" if b / a >= 10 else f"{name_a} {b / a:.1f}× lebih cepat"
    return f"{name_b} {a / b:.0f}× lebih cepat" if a / b >= 10 else f"{name_b} {a / b:.1f}× lebih cepat"


def _series(stats, scale=1.0):
    return {"med": [s["median"] / scale for s in stats], "lo": [s["min"] / scale for s in stats],
            "hi": [s["max"] / scale for s in stats]}


def render(results: dict, out_dir: str):
    spec = results["machine"]
    note = f"Mesin: {charts.spec_line(spec)}"
    reps = results["reps"]
    figs = []

    b = results["ballots"]
    figs.append(("ballot_time", "Waktu buat dan verifikasi surat suara", charts.range_lines(
        "Waktu membuat dan memverifikasi satu surat suara",
        f"Median dan rentang min-maks dari {reps} ulangan; implementasi Python from-scratch, P-256",
        b["candidates"],
        [dict(name="buat (enkripsi + bukti ZK + tanda tangan)", label="buat", **_series(b["build"])),
         dict(name="verifikasi (server / auditor)", label="verifikasi", **_series(b["verify"]))],
        "jumlah kandidat", "waktu (ms)", end_fmt=_ms, note=note),
        ["kandidat", "buat median (ms)", "buat min-maks (ms)", "verifikasi median (ms)", "verifikasi min-maks (ms)"],
        [[n, f"{x['median']:.1f}", f"{x['min']:.1f} - {x['max']:.1f}", f"{y['median']:.1f}",
          f"{y['min']:.1f} - {y['max']:.1f}"] for n, x, y in zip(b["candidates"], b["build"], b["verify"])]))

    figs.append(("ballot_size", "Ukuran surat suara", charts.columns(
        "Ukuran satu surat suara di papan pengumuman",
        "JSON kanonik: ciphertext + bukti OR per kandidat, bukti jumlah, tanda tangan ECDSA",
        [str(n) for n in b["candidates"]], b["size_bytes"], "jumlah kandidat", "byte",
        value_fmt=lambda v: f"{v:.0f} B", note="Ukuran tetap untuk jumlah kandidat yang sama (hex panjang tetap, F6)"),
        ["kandidat", "byte", "rata-rata byte per kandidat"],
        [[n, s, f"{s / n:.0f}"] for n, s in zip(b["candidates"], b["size_bytes"])]))

    a = results["audit"]
    figs.append(("audit_time", "Waktu audit penuh", charts.range_lines(
        "Waktu audit publik penuh terhadap jumlah pemilih",
        f"3 kandidat, 3 trustee; median dan rentang dari {reps} ulangan; semua bukti, rantai hash, dan hasil dicek",
        a["voters"], [dict(name="audit penuh", label="audit", **_series(a["audit"], 1000.0))],
        "jumlah pemilih (surat suara di papan)", "waktu (s)",
        end_fmt=lambda v: charts.fmt_num(v) + " s", note=note),
        ["pemilih", "median (s)", "min-maks (s)", "ukuran papan (KB)"],
        [[n, f"{s['median'] / 1000:.2f}", f"{s['min'] / 1000:.2f} - {s['max'] / 1000:.2f}", f"{nb / 1024:.0f}"]
         for n, s, nb in zip(a["voters"], a["audit"], a["board_bytes"])]))

    e = results.get("ecc_vs_rsa")
    if e:
        ops = e["ops"]
        ecc_s, rsa_s = e["schemes"]["ECC P-256"], e["schemes"]["RSA-3072"]
        figs.append(("ecc_vs_rsa", "ECC P-256 vs RSA-3072", charts.dot_rows(
            "ECC P-256 vs RSA-3072, keduanya lewat library cryptography (OpenSSL)",
            f"Median dan rentang min-maks dari {reps} sampel per operasi; sumbu waktu logaritmik",
            ops, [dict(name="ECC P-256", **_series([ecc_s[o] for o in ops])),
                  dict(name="RSA-3072", **_series([rsa_s[o] for o in ops]))],
            "waktu per operasi (ms, skala log)",
            notes=[_ratio_note(ecc_s[o]["median"], rsa_s[o]["median"], "ECC", "RSA") for o in ops],
            end_fmt=_ms, note=f"{e['library']} · {spec['cpu']}"),
            ["operasi", "ECC median (ms)", "ECC min-maks (ms)", "RSA median (ms)", "RSA min-maks (ms)"],
            [[o, f"{ecc_s[o]['median']:.4f}", f"{ecc_s[o]['min']:.4f} - {ecc_s[o]['max']:.4f}",
              f"{rsa_s[o]['median']:.4f}", f"{rsa_s[o]['min']:.4f} - {rsa_s[o]['max']:.4f}"] for o in ops]))

    s = results["scratch"]
    ops = s["ops"]
    series = [dict(name="from-scratch (Python murni)", **_series([s[o] for o in ops]))]
    notes = None
    if e:
        series.append(dict(name="OpenSSL (cryptography)", **_series([e["schemes"]["ECC P-256"][o] for o in ops])))
        notes = [_ratio_note(e["schemes"]["ECC P-256"][o]["median"], s[o]["median"], "OpenSSL", "Python")
                 for o in ops]
    figs.append(("scratch", "Implementasi from-scratch", charts.dot_rows(
        "ECDSA P-256 from-scratch proyek ini, dibandingkan OpenSSL",
        f"Median dan rentang min-maks dari {reps} sampel; sumbu waktu logaritmik",
        ops, series, "waktu per operasi (ms, skala log)", notes=notes, end_fmt=_ms, note=note),
        ["operasi", "from-scratch median (ms)", "min-maks (ms)"],
        [[o, f"{s[o]['median']:.2f}", f"{s[o]['min']:.2f} - {s[o]['max']:.2f}"] for o in ops]))

    os.makedirs(out_dir, exist_ok=True)
    for key, _t, svg, _h, _r in figs:
        with open(os.path.join(out_dir, key + ".svg"), "w", encoding="utf-8") as f:
            f.write(svg)
    with open(os.path.join(out_dir, "index.html"), "w", encoding="utf-8") as f:
        f.write(_report_html(results, figs, out_dir))


PAGE_CSS = """
:root { color-scheme: light; --bg: #f9f9f9; --card: #ffffff; --ink1: #191919; --ink2: #666666;
        --line: rgba(11,11,11,0.10); --grid: #e7e7e7; }
@media (prefers-color-scheme: dark) {
  :root:where(:not([data-theme="light"])) { color-scheme: dark; --bg: #0b0b0b; --card: #191919; --ink1: #efefef;
        --ink2: #9c9c9c; --line: rgba(255,255,255,0.10); --grid: #303030; }
}
:root[data-theme="dark"] { color-scheme: dark; --bg: #0b0b0b; --card: #191919; --ink1: #efefef;
        --ink2: #9c9c9c; --line: rgba(255,255,255,0.10); --grid: #303030; }
body { margin: 0; background: var(--bg); color: var(--ink1);
       font: 15px/1.55 system-ui, -apple-system, "Segoe UI", sans-serif; }
main { max-width: 820px; margin: 0 auto; padding: 32px 20px 64px; }
h1 { font-size: 26px; margin: 0 0 4px; } h2 { font-size: 18px; margin: 0 0 8px; }
.lead, .muted { color: var(--ink2); }
figure { background: var(--card); border: 1px solid var(--line); border-radius: 12px; margin: 20px 0;
         padding: 12px; overflow-x: auto; }
figure svg { display: block; max-width: 100%; height: auto; }
figcaption { padding: 4px 6px 0; color: var(--ink2); font-size: 14px; }
details { margin: 8px 6px 4px; } summary { cursor: pointer; color: var(--ink2); font-size: 14px; }
table { border-collapse: collapse; margin-top: 8px; font-size: 13px; font-variant-numeric: tabular-nums; }
th, td { text-align: left; padding: 4px 12px 4px 0; border-bottom: 1px solid var(--grid); }
th { color: var(--ink2); font-weight: 600; }
dl { display: grid; grid-template-columns: max-content 1fr; gap: 2px 16px; font-size: 14px; }
dt { color: var(--ink2); } dd { margin: 0; }
"""

def _slope(xs, ys):
    a, b, _r = charts.fit_line(list(zip(xs, ys)))
    return a, b


def captions(results) -> dict:
    """Keterangan grafik dihitung dari data, supaya tetap benar bila diukur ulang di mesin lain."""
    out = {}
    b = results["ballots"]
    _, sb = _slope(b["candidates"], [x["median"] for x in b["build"]])
    _, sv = _slope(b["candidates"], [x["median"] for x in b["verify"]])
    out["ballot_time"] = (f"Waktu tumbuh linear dengan jumlah kandidat: tiap kandidat tambahan menambah sekitar "
                          f"{sb:.0f} ms saat membuat dan {sv:.0f} ms saat verifikasi, karena tiap kandidat punya "
                          f"satu ciphertext dan satu bukti OR sendiri.")
    a0, sz = _slope(b["candidates"], b["size_bytes"])
    out["ballot_size"] = (f"Sekitar {sz:.0f} byte per kandidat (ciphertext dua titik + bukti OR) ditambah sekitar "
                          f"{a0:.0f} byte tetap (bukti jumlah, tanda tangan, identitas).")
    a = results["audit"]
    _, sa = _slope(a["voters"], [x["median"] for x in a["audit"]])
    out["audit_time"] = (f"Audit tumbuh linear, sekitar {sa:.0f} ms per surat suara, karena tiap surat suara "
                         f"diverifikasi ulang (tanda tangan, bukti OR per kandidat, bukti jumlah).")
    e = results.get("ecc_vs_rsa")
    if e:
        ecc, rsa_ = e["schemes"]["ECC P-256"], e["schemes"]["RSA-3072"]
        parts = []
        for op in e["ops"]:
            x, y = ecc[op]["median"], rsa_[op]["median"]
            parts.append(f"{op}: ECC {y / x:.0f}× lebih cepat" if x < y else f"{op}: RSA {x / y:.1f}× lebih cepat")
        tail = ""
        if rsa_["verify"]["median"] < ecc["verify"]["median"]:
            tail = (" Verifikasi RSA dengan eksponen publik kecil (e = 65537) justru lebih cepat, jadi klaim "
                    "'ECC selalu lebih cepat' tidak tepat untuk verifikasi.")
        out["ecc_vs_rsa"] = ("Pada tingkat keamanan setara (~128 bit, slide 46): " + "; ".join(parts) + "." + tail
                             + " Keygen RSA paling bervariasi karena harus mencari dua bilangan prima acak.")
    s_ = results["scratch"]
    if e:
        ratios = [s_[op]["median"] / e["schemes"]["ECC P-256"][op]["median"] for op in s_["ops"]]
        out["scratch"] = (f"Implementasi from-scratch {min(ratios):.0f}-{max(ratios):.0f}× lebih lambat dari OpenSSL. "
                          "Kode ini untuk belajar: aritmetika affine di Python murni dengan satu invers modular per "
                          "operasi titik (dan Montgomery ladder untuk nonce tanda tangan), sedangkan OpenSSL memakai "
                          "kode C/assembly yang dioptimalkan dan tabel prakomputasi.")
    return out


def _report_html(results, figs, out_dir) -> str:
    spec = results["machine"]
    caps = captions(results)
    rows = [("CPU", f"{spec['cpu']} ({spec['cores']} thread)"), ("RAM", f"{spec.get('ram_gb')} GB"),
            ("Sistem operasi", spec["os"]), ("Python", f"{spec['implementation']} {spec['python']}"),
            ("Ulangan per titik", str(results["reps"])), ("Diukur", results["date"])]
    if results.get("ecc_vs_rsa"):
        rows.append(("Library pembanding", results["ecc_vs_rsa"]["library"]))
        rows.append(("Skema", results["ecc_vs_rsa"]["padding"]))
    parts = [f"<!DOCTYPE html>\n<html lang=\"id\">\n<head>\n<meta charset=\"utf-8\">\n"
             f"<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n"
             f"<title>Analisis kinerja ECC E-Voting</title>\n<style>{PAGE_CSS}\n{charts.DARK_CSS}</style>\n</head>\n"
             f"<body>\n<main>\n<h1>Analisis kinerja</h1>\n<p class=\"lead\">Dibuat oleh <code>python3 bench.py</code>. "
             f"Setiap titik adalah median, garis tipis adalah rentang min-maks. Arahkan kursor ke titik untuk "
             f"melihat angkanya, atau buka tabel data di bawah tiap grafik.</p>\n<dl>"]
    parts += [f"<dt>{html.escape(k)}</dt><dd>{html.escape(str(v))}</dd>" for k, v in rows]
    parts.append("</dl>")
    for key, title, svg, head, body in figs:
        table = ("<table><thead><tr>" + "".join(f"<th>{html.escape(str(h))}</th>" for h in head) + "</tr></thead><tbody>"
                 + "".join("<tr>" + "".join(f"<td>{html.escape(str(c))}</td>" for c in r) + "</tr>" for r in body)
                 + "</tbody></table>")
        parts.append(f"<figure id=\"{key}\">\n{svg}<figcaption>{html.escape(caps.get(key, ''))}</figcaption>\n"
                     f"<details><summary>Tabel data: {html.escape(title)}</summary>{table}</details>\n</figure>")
    sizes = (results.get("ecc_vs_rsa") or {}).get("sizes")
    if sizes:
        e, r = sizes["ECC P-256"], sizes["RSA-3072"]
        parts.append("<h2>Ukuran kunci dan tanda tangan</h2><table><thead><tr><th></th><th>ECC P-256</th>"
                     "<th>RSA-3072</th></tr></thead><tbody>"
                     f"<tr><td>kunci publik</td><td>{e['public_key']} B</td><td>{r['public_key']} B (modulus)</td></tr>"
                     f"<tr><td>tanda tangan</td><td>{e['signature']} B (r, s; DER {e['signature_der']} B)</td>"
                     f"<td>{r['signature']} B</td></tr></tbody></table>")
    parts.append("</main>\n</body>\n</html>\n")
    return "\n".join(parts)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Analisis kinerja ECC e-voting (F10)")
    ap.add_argument("--reps", type=int, default=30, help="ulangan per titik (default 30, minimum brief)")
    ap.add_argument("--audit-voters", default=",".join(map(str, AUDIT_VOTERS)),
                    help="jumlah pemilih untuk uji audit, pisah koma (default 10,50,100)")
    ap.add_argument("--out", default=os.path.join(ROOT, "docs", "bench"), help="folder keluaran")
    ap.add_argument("--render-only", action="store_true", help="gambar ulang dari results.json tanpa mengukur")
    args = ap.parse_args(argv)
    path = os.path.join(args.out, "results.json")
    if args.render_only:
        with open(path, encoding="utf-8") as f:
            results = json.load(f)
        render(results, args.out)
        print(f"Grafik dan laporan diperbarui di {args.out}")
        return 0
    if args.reps < 1:
        ap.error("--reps minimal 1")
    voters = [int(x) for x in args.audit_voters.split(",") if x.strip()]
    results = {"reps": args.reps, "machine": charts.machine_spec(),
               "date": datetime.datetime.now().strftime("%Y-%m-%d %H:%M")}
    t0 = time.perf_counter()
    log("[1/4] surat suara (buat, verifikasi, ukuran)")
    results["ballots"] = bench_ballots(args.reps)
    log("[2/4] audit penuh")
    results["audit"] = bench_audit(args.reps, voters)
    log("[3/4] ECC P-256 vs RSA-3072 (cryptography)")
    try:
        results["ecc_vs_rsa"] = bench_ecc_vs_rsa(args.reps)
    except ImportError:
        log("  library `cryptography` tidak terpasang; perbandingan RSA dilewati (pip install cryptography)")
        results["ecc_vs_rsa"] = None
    log("[4/4] ECC from-scratch")
    results["scratch"] = bench_scratch(args.reps)
    results["seconds"] = round(time.perf_counter() - t0, 1)
    os.makedirs(args.out, exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(results, f, indent=1)
    render(results, args.out)
    print(f"Selesai dalam {results['seconds']:.0f} s. Hasil: {path}, laporan: {os.path.join(args.out, 'index.html')}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
