"""
main.py - IoT Multi-Protocol Traffic Analyzer
Jalankan: streamlit run main.py
"""
import base64
import io
from pathlib import Path

import numpy as np
import pandas as pd
import plotly.express as px
import streamlit as st

st.set_page_config(page_title="IoT Multi-Protocol Traffic Analyzer", layout="wide")

# =====================================================================
# TEMA
# =====================================================================
BIRU = "#3358F4"
NAVY = "#1B2540"
ABU = "#6B7A99"
WARNA_PROTO = {"HTTP": "#3358F4", "COAP": "#8FA4FF", "MQTT": "#1B2540"}
WARNA_LABEL = {"Normal": "#3358F4", "Anomali": "#E5484D", "Campuran": "#F5A524"}
px.defaults.template = "plotly_white"

# Ukuran logo di atas menu & lebar sidebar (ubah angka ini jika ingin lebih besar/kecil)
TINGGI_LOGO_REM = 4.5
LEBAR_SIDEBAR_PX = 320

st.markdown(f"""
<style>
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&display=swap');
html, body, [class*="css"], .stApp {{ font-family: 'Inter', sans-serif; }}
.stApp {{ background: #F8FAFC; }}
.block-container {{ padding-top: 3.5rem; }}
[data-testid="stHeader"] {{ background: transparent; }}
h1, h2, h3, h4 {{ color: {NAVY}; }}

/* Halaman upload */
.badge {{ display:inline-block; padding:6px 22px; border-radius:8px; background:#E8ECFF;
         color:{BIRU}; font-size:.8rem; font-weight:600; letter-spacing:.06em; }}
.judul {{ font-size:2.8rem; font-weight:800; color:{NAVY}; margin:10px 0 0 0; }}
.sub {{ color:{ABU}; font-size:1.05rem; margin-bottom:24px; }}
[data-testid="stFileUploaderDropzone"] {{ border:2px dashed #A5B4FC; border-radius:14px;
         background:#F8F9FF; padding:36px 16px; }}
[data-testid="stFileUploaderDropzone"] button {{ background:{BIRU}; color:white; border:none;
         border-radius:10px; padding:10px 28px; font-weight:600; }}
div.stButton > button[kind="primary"] {{ background:{BIRU}; border:none; border-radius:10px;
         padding:12px 0; font-weight:600; color:white; }}
div.stButton > button[kind="primary"]:disabled {{ background:#E3E8F2; color:#8A96AD; }}

/* Kartu */
[data-testid="stVerticalBlockBorderWrapper"] {{ background:white; border-radius:14px;
         border:1px solid #E3E8F5; }}
[data-testid="stSidebar"] {{ background:white; border-right:1px solid #E3E8F5; }}
[data-testid="stMetric"] {{ background:white; border:1px solid #E3E8F5; border-radius:12px;
         padding:14px 16px; }}
.bar-atas {{ display:flex; justify-content:space-between; align-items:center; background:white;
         border:1px solid #E3E8F5; border-radius:12px; padding:12px 18px; margin-bottom:18px; }}
.brand {{ font-weight:700; color:{NAVY}; font-size:1rem; }}
.status {{ display:inline-block; border:1px solid #E3E8F5; background:#F8FAFC; border-radius:8px;
         padding:6px 12px; font-size:.78rem; color:{ABU}; }}

/* Logo */
.logo-baris {{ display:flex; align-items:center; justify-content:center; gap:14px; }}
.logo-baris img {{ height:44px; width:auto; }}
.logo-teks {{ font-weight:800; color:{NAVY}; font-size:1.05rem; letter-spacing:.02em; }}
[data-testid="stSidebar"][aria-expanded="true"] {{ min-width:{LEBAR_SIDEBAR_PX}px !important;
         width:{LEBAR_SIDEBAR_PX}px !important; }}
[data-testid="stSidebarHeader"] {{ height:auto; padding-top:1.2rem; padding-bottom:.6rem; }}
[data-testid="stSidebarHeader"] img {{ height:{TINGGI_LOGO_REM}rem !important; width:auto;
         max-width:100%; object-fit:contain; object-position:left center; }}
[data-testid="stSidebar"] .logo-baris {{ flex-wrap:wrap; margin:6px 0 12px 0; }}
</style>
""", unsafe_allow_html=True)

# =====================================================================
# KATEGORI SKENARIO
# =====================================================================
KATEGORI = [
    "Abnormal Publishing/Request",
    "Abnormal Subscription/Observe/Polling",
    "Abnormal Topic/Resource/Endpoint",
    "Connection Burst",
    "Mixed Traffic",
    "Normal Traffic",
]

# Nama skenario di dataset -> kategori
PETA_SKENARIO = {
    "s1_normal": "Normal Traffic",
    "s2_connburst": "Connection Burst",
    "s3_pubreq": "Abnormal Publishing/Request",
    "s4_subpoll": "Abnormal Subscription/Observe/Polling",
    "s5_topic": "Abnormal Topic/Resource/Endpoint",
    "s6_campuran": "Mixed Traffic",
}

# Cadangan jika nama skenario berbeda: tebak dari kata kunci
KATA_KUNCI = [
    ("Mixed Traffic", ["mix", "campur"]),
    ("Connection Burst", ["burst", "connection"]),
    ("Abnormal Publishing/Request", ["publish", "request", "flood", "pubreq"]),
    ("Abnormal Subscription/Observe/Polling", ["subscri", "observe", "poll"]),
    ("Abnormal Topic/Resource/Endpoint", ["topic", "resource", "endpoint"]),
    ("Normal Traffic", ["normal"]),
]
PETA_AWALAN = {
    "S1": "Normal Traffic",
    "S2": "Connection Burst",
    "S3": "Abnormal Publishing/Request",
    "S4": "Abnormal Subscription/Observe/Polling",
    "S5": "Abnormal Topic/Resource/Endpoint",
    "S6": "Mixed Traffic",
}

INDIKATOR = [
    ("packet_rate", "Packet Rate (paket/detik)"),
    ("byte_rate", "Byte Rate (byte/detik)"),
    ("connection_rate", "Connection Rate (koneksi/detik)"),
    ("session_duration", "Session Duration (detik)"),
]

NAMA_KOLOM = {
    "protokol": "protocol",
    "durasi_sesi_rata": "session_duration",
    "time": "timestamp",
    "Timestamp": "timestamp",
}


def tebak_kategori(teks) -> str:
    r = str(teks).strip().lower()
    if r in PETA_SKENARIO:
        return PETA_SKENARIO[r]
    for kategori, kata in KATA_KUNCI:
        if any(k in r for k in kata):
            return kategori
    return PETA_AWALAN.get(r.split("_")[0].upper(), "Normal Traffic")


def rapikan_label(v) -> str:
    t = str(v).strip().lower()
    if t in ("anomali", "anomaly", "abnormal", "attack", "1"):
        return "Anomali"
    if t in ("normal", "0"):
        return "Normal"
    return str(v).strip().capitalize()


# =====================================================================
# MEMBACA DATASET (boleh banyak file)
# =====================================================================
def baca_satu(nama: str, isi: bytes) -> pd.DataFrame:
    buf = io.BytesIO(isi)
    if nama.lower().endswith((".xlsx", ".xls")):
        d = pd.read_excel(buf)
    else:
        d = pd.read_csv(buf)
    d = d.rename(columns=NAMA_KOLOM)
    # jika ada kolom ganda, lebur jadi satu
    for kol in list(d.columns[d.columns.duplicated()].unique()):
        gabung = d[kol].bfill(axis=1).iloc[:, 0]
        d = d.loc[:, d.columns != kol].copy()
        d[kol] = gabung
    return d


@st.cache_data(show_spinner=False)
def baca_dataset(daftar_nama: tuple, daftar_isi: tuple) -> pd.DataFrame:
    bagian = []
    for nama, isi in zip(daftar_nama, daftar_isi):
        d = baca_satu(nama, isi)
        d["sumber_file"] = nama
        bagian.append(d)
    return pd.concat(bagian, ignore_index=True)


# =====================================================================
# LOGO
# =====================================================================
FOLDER_LOGO = Path(__file__).parent / "assets"


def logo_html(nama: str, teks_cadangan: str) -> str:
    for ext, mime in [("png", "image/png"), ("jpg", "image/jpeg"), ("jpeg", "image/jpeg"),
                      ("webp", "image/webp"), ("svg", "image/svg+xml")]:
        p = FOLDER_LOGO / f"{nama}.{ext}"
        if p.exists():
            b64 = base64.b64encode(p.read_bytes()).decode()
            return f'<img src="data:{mime};base64,{b64}" alt="{teks_cadangan}">'
    return f'<span class="logo-teks">{teks_cadangan}</span>'


def logo_baris() -> str:
    return ('<div class="logo-baris">' + logo_html("ragoons", ".RAGOONS")
            + logo_html("pnj", "PNJ") + '</div>')


def _daftar_logo():
    hasil = []
    for nama in ["ragoons", "pnj"]:
        for ext in ("png", "jpg", "jpeg", "webp"):
            p = FOLDER_LOGO / f"{nama}.{ext}"
            if p.exists():
                hasil.append((str(p), p.stat().st_mtime))
                break
    return tuple(hasil)


@st.cache_resource(show_spinner=False)
def _gabung_logo(daftar):
    """Gabungkan logo RAGOONS dan PNJ menjadi satu gambar horizontal."""
    from PIL import Image
    tinggi, lebar_maks, jarak = 120, 340, 30
    gambar = []
    for path, _ in daftar:
        im = Image.open(path).convert("RGBA")
        skala = min(tinggi / im.height, lebar_maks / im.width)
        gambar.append(im.resize((max(1, int(im.width * skala)),
                                 max(1, int(im.height * skala))), Image.LANCZOS))
    total = sum(i.width for i in gambar) + jarak * (len(gambar) - 1)
    kanvas = Image.new("RGBA", (total, tinggi), (255, 255, 255, 0))
    x = 0
    for im in gambar:
        kanvas.paste(im, (x, (tinggi - im.height) // 2), im)
        x += im.width + jarak
    return kanvas


def logo_gabungan():
    daftar = _daftar_logo()
    return _gabung_logo(daftar) if daftar else None


def tata(fig, tinggi=320):
    fig.update_layout(height=tinggi, margin=dict(l=10, r=10, t=40, b=10),
                      paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
                      title_font=dict(size=14, color=NAVY), legend_title_text="")
    return fig


# =====================================================================
# HALAMAN-HALAMAN (memakai data hasil filter `f`)
# =====================================================================
def bar_atas():
    st.markdown(
        f'<div class="bar-atas"><span class="brand"><span style="color:{BIRU}">●</span> '
        f'IoT Traffic</span><span class="status">{len(f):,} jendela · '
        f'{f["protocol"].nunique()} protokol</span></div>', unsafe_allow_html=True)


def kartu_metrik():
    k1, k2, k3, k4 = st.columns(4)
    k1.metric("Jendela Observasi (10 detik)", f"{len(f):,}")
    k2.metric("Normal", f"{int((f['label'] == 'Normal').sum()):,}")
    k3.metric("Anomali", f"{int((f['label'] == 'Anomali').sum()):,}")
    k4.metric("Protokol", f["protocol"].nunique())


def ringkasan_otomatis():
    total = len(f)
    n_anom = int((f["label"] == "Anomali").sum())
    poin = [f"**{n_anom:,}** dari **{total:,}** jendela ({n_anom / total * 100:.1f}%) "
            f"berlabel anomali."]
    if n_anom and (f["label"] == "Normal").any():
        m = f.groupby(["protocol", "label"])["packet_rate"].mean().unstack("label")
        if {"Normal", "Anomali"} <= set(m.columns):
            rasio = (m["Anomali"] / m["Normal"].replace(0, np.nan)).dropna()
            if not rasio.empty:
                p = rasio.idxmax()
                poin.append(f"Lonjakan packet rate saat anomali paling besar terjadi pada "
                            f"**{p}**: sekitar **{rasio[p]:.1f}×** dibanding traffic normal.")
    per_kat = f[f["label"] == "Anomali"]["kategori"].value_counts()
    if not per_kat.empty:
        poin.append(f"Skenario dengan jendela anomali terbanyak: **{per_kat.index[0]}** "
                    f"({int(per_kat.iloc[0]):,} jendela).")
    for p in poin:
        st.markdown(f"- {p}")


def halaman_dashboard():
    bar_atas()
    st.title("IoT Multi-Protocol Traffic Analyzer")
    st.caption("Perbandingan traffic normal dan anomali pada MQTT, CoAP, dan HTTP "
               "berdasarkan behavioral indicators.")
    kartu_metrik()

    st.subheader("Ringkasan Otomatis")
    with st.container(border=True):
        ringkasan_otomatis()

    st.subheader("Halaman")
    st.markdown("Pilih halaman di menu sebelah kiri:")
    st.markdown(
        "1. **Overview**: jumlah data per protokol dan persentase anomali\n"
        "2. **Skenario dan Timeline**: distribusi skenario dan packet rate dari waktu ke waktu\n"
        "3. **Behavioral Indicators**: perbandingan normal vs anomali\n"
        "4. **Performa**: throughput, ukuran paket, keteraturan interval, korelasi, "
        "dan jendela paling ekstrem\n"
        "5. **Dataset Explorer**: tabel data lengkap")


def halaman_overview():
    bar_atas()
    st.title("Traffic Overview")
    kartu_metrik()

    kiri, kanan = st.columns(2)
    with kiri:
        with st.container(border=True):
            per_proto = f.groupby(["protocol", "label"]).size().reset_index(name="jumlah")
            st.plotly_chart(tata(px.bar(
                per_proto, x="protocol", y="jumlah", color="label", barmode="group",
                title="Jumlah Jendela Observasi per Protokol",
                color_discrete_map=WARNA_LABEL)), key="ov_bar")
    with kanan:
        with st.container(border=True):
            persen = (f.groupby("protocol")["label"]
                      .apply(lambda s: (s == "Anomali").mean() * 100)
                      .reset_index(name="persen_anomali"))
            st.plotly_chart(tata(px.bar(
                persen, x="protocol", y="persen_anomali", color="protocol",
                title="Persentase Jendela Anomali per Protokol",
                color_discrete_map=WARNA_PROTO,
                labels={"persen_anomali": "% anomali"})), key="ov_persen")


def halaman_skenario():
    bar_atas()
    st.title("Skenario & Timeline")
    tab_s, tab_t = st.tabs(["Skenario", "Traffic Timeline"])

    with tab_s:
        kiri, kanan = st.columns(2)
        with kiri:
            with st.container(border=True):
                per_s = f.groupby(["kategori", "protocol"]).size().reset_index(name="jumlah")
                st.plotly_chart(tata(px.bar(
                    per_s, x="kategori", y="jumlah", color="protocol",
                    title="Distribusi Data Berdasarkan Skenario",
                    color_discrete_map=WARNA_PROTO,
                    category_orders={"kategori": KATEGORI}), 380), key="sk_bar")
        with kanan:
            with st.container(border=True):
                per_l = f.groupby(["kategori", "label"]).size().reset_index(name="jumlah")
                st.plotly_chart(tata(px.bar(
                    per_l, x="kategori", y="jumlah", color="label",
                    title="Komposisi Normal vs Anomali per Skenario",
                    color_discrete_map=WARNA_LABEL,
                    category_orders={"kategori": KATEGORI}), 380), key="sk_label")

    with tab_t:
        with st.container(border=True):
            metrik = st.selectbox("Metrik", [k for k, _ in INDIKATOR], key="tl_metrik")
            st.plotly_chart(tata(px.scatter(
                f, x=sumbu_waktu, y=metrik, color="label", symbol="protocol",
                title=f"{metrik.replace('_', ' ').title()} Timeline",
                color_discrete_map=WARNA_LABEL), 420), key="tl_scatter")


def halaman_behavioral():
    bar_atas()
    st.title("Behavioral Indicators")
    st.caption("Perbandingan indikator perilaku antara traffic normal dan anomali.")
    tab_g, tab_r = st.tabs(["Grafik", "Rata-rata"])

    with tab_g:
        k1, k2 = st.columns(2)
        for i, (kolom, judul) in enumerate(INDIKATOR):
            with (k1 if i % 2 == 0 else k2):
                with st.container(border=True):
                    st.plotly_chart(tata(px.box(
                        f, x="label", y=kolom, color="protocol", title=judul,
                        color_discrete_map=WARNA_PROTO,
                        category_orders={"label": ["Normal", "Anomali"]}), 340),
                        key=f"bx_{kolom}")

    with tab_r:
        kolom_ind = [k for k, _ in INDIKATOR]
        with st.container(border=True):
            st.markdown("**Rata-rata per tipe traffic dan protokol**")
            rata = f.groupby(["label", "protocol"])[kolom_ind].mean().round(3)
            st.dataframe(rata)
        with st.container(border=True):
            st.markdown("**Rasio anomali terhadap normal (kali lipat)**")
            st.caption("Nilai 10 berarti rata-rata anomali 10 kali lebih besar dari normal.")
            if {"Normal", "Anomali"} <= set(f["label"]):
                r = f.groupby(["protocol", "label"])[kolom_ind].mean()
                n = r.xs("Normal", level="label")
                a = r.xs("Anomali", level="label")
                st.dataframe((a / n.replace(0, np.nan)).round(1))
            else:
                st.info("Rasio butuh data Normal dan Anomali sekaligus pada filter ini.")


def halaman_performa():
    bar_atas()
    st.title("Performa Traffic")
    st.caption("Throughput, ukuran paket, keteraturan interval, korelasi antar indikator, "
               "dan jendela waktu paling ekstrem.")
    t1, t2, t3, t4, t5 = st.tabs(
        ["Throughput", "Ukuran Paket", "Keteraturan", "Korelasi", "Jendela Ekstrem"])

    with t1:
        thr = f.groupby(["protocol", "label"])[["packet_rate", "byte_rate"]].mean().reset_index()
        c1, c2 = st.columns(2)
        for kolom, judul, wadah in [("packet_rate", "Rata-rata Packet Rate (paket/detik)", c1),
                                    ("byte_rate", "Rata-rata Byte Rate (byte/detik)", c2)]:
            with wadah:
                with st.container(border=True):
                    st.plotly_chart(tata(px.bar(
                        thr, x="protocol", y=kolom, color="label", barmode="group",
                        title=judul, color_discrete_map=WARNA_LABEL)), key=f"thr_{kolom}")

    with t2:
        if {"byte_total", "packet_count"} <= set(f.columns):
            g = f[f["packet_count"] > 0].copy()
            g["ukuran_rata_paket"] = g["byte_total"] / g["packet_count"]
            with st.container(border=True):
                st.plotly_chart(tata(px.box(
                    g, x="protocol", y="ukuran_rata_paket", color="label",
                    title="Ukuran Rata-rata Paket (byte)",
                    color_discrete_map=WARNA_LABEL), 380), key="ukuran")
                st.caption("Dihitung dari byte_total ÷ packet_count. Menunjukkan overhead "
                           "tiap protokol.")
        else:
            st.info("Kolom byte_total dan packet_count tidak ada di dataset.")

    with t3:
        if {"interval_mean", "interval_std"} <= set(f.columns):
            g = f[f["interval_mean"] > 0].copy()
            g["variasi_interval"] = g["interval_std"] / g["interval_mean"]
            cv = g.groupby(["protocol", "label"])["variasi_interval"].mean().reset_index()
            with st.container(border=True):
                st.plotly_chart(tata(px.bar(
                    cv, x="protocol", y="variasi_interval", color="label", barmode="group",
                    title="Variasi Interval Antar Paket (std ÷ mean)",
                    color_discrete_map=WARNA_LABEL), 380), key="interval")
                st.caption("Semakin kecil, traffic semakin teratur. Nilai besar berarti "
                           "pola kirim tidak beraturan (mirip jitter).")
        else:
            st.info("Kolom interval_mean dan interval_std tidak ada di dataset.")

    with t4:
        num = f.select_dtypes("number").drop(
            columns=[c for c in ["jendela", "waktu_detik"] if c in f.columns])
        num = num.loc[:, num.std() > 0]
        if num.shape[1] >= 2:
            with st.container(border=True):
                st.plotly_chart(tata(px.imshow(
                    num.corr().round(2), text_auto=True, zmin=-1, zmax=1,
                    color_continuous_scale="Blues", aspect="auto",
                    title="Korelasi Antar Indikator"), 560), key="korelasi")
        else:
            st.info("Data numerik tidak cukup untuk menghitung korelasi.")

    with t5:
        kolom_ind = [k for k, _ in INDIKATOR]
        z = (f[kolom_ind] - f[kolom_ind].mean()) / f[kolom_ind].std(ddof=0).replace(0, np.nan)
        g = f.copy()
        g["skor_ekstrem"] = z.abs().max(axis=1).round(2)
        top = g.sort_values("skor_ekstrem", ascending=False).head(10)
        tampil = [c for c in ["timestamp", "run_id", "protocol", "label", "kategori"]
                  + kolom_ind + ["skor_ekstrem"] if c in top.columns]
        with st.container(border=True):
            st.markdown("**10 jendela dengan nilai paling menyimpang**")
            st.caption("Skor ekstrem = nilai z-score absolut terbesar di antara empat "
                       "behavioral indicators.")
            st.dataframe(top[tampil], hide_index=True)


def halaman_dataset():
    bar_atas()
    st.title("Dataset Explorer")
    st.caption(f"{len(f):,} baris setelah filter")
    hasil = f.sort_values(sumbu_waktu)
    with st.container(border=True):
        st.dataframe(hasil, hide_index=True, height=520)
    st.download_button("Unduh data terfilter (CSV)",
                       hasil.to_csv(index=False).encode("utf-8"),
                       file_name="data_terfilter.csv", mime="text/csv")


# =====================================================================
# STATE
# =====================================================================
if "mulai" not in st.session_state:
    st.session_state.mulai = False
    st.session_state.nama_file = []
    st.session_state.isi_file = []

# =====================================================================
# HALAMAN AWAL: Upload Your Dataset
# =====================================================================
if not st.session_state.mulai:
    _, tengah, _ = st.columns([1, 2, 1])
    with tengah:
        st.markdown('<div style="display:flex; justify-content:center; width:100%; '
                    'margin:10px 0;">' + logo_baris() + '</div>', unsafe_allow_html=True)
        st.markdown(
            '<div style="text-align:center; margin-top:30px;">'
            '<span class="badge">GET STARTED</span>'
            '<div class="judul">Upload Your Dataset</div>'
            '<div class="sub">Mulai proses analisis dengan mengunggah dataset Anda.</div>'
            '</div>', unsafe_allow_html=True)

        with st.container(border=True):
            berkas = st.file_uploader(
                "Dataset", type=["csv", "xlsx"], accept_multiple_files=True,
                label_visibility="collapsed")
            st.markdown(
                f'<div style="text-align:center; color:{ABU}; font-size:0.85rem;">'
                'Supported formats: CSV, XLSX · bisa lebih dari 1 file</div>',
                unsafe_allow_html=True)

        if st.button("Lanjutkan Analisis →", type="primary",
                     disabled=not berkas, width="stretch"):
            st.session_state.nama_file = [b.name for b in berkas]
            st.session_state.isi_file = [b.getvalue() for b in berkas]
            st.session_state.mulai = True
            st.rerun()
    st.stop()

# =====================================================================
# MUAT & SIAPKAN DATA
# =====================================================================
try:
    df = baca_dataset(tuple(st.session_state.nama_file),
                      tuple(st.session_state.isi_file)).copy()
except Exception as e:
    st.error(f"Dataset tidak bisa dibuka: {e}")
    st.stop()

kolom_wajib = ["protocol", "packet_rate", "byte_rate", "connection_rate", "session_duration"]
kurang = [k for k in kolom_wajib if k not in df.columns]
if kurang:
    st.error(f"Kolom berikut tidak ditemukan: {kurang}")
    st.info(f"Kolom yang ada di file: {list(df.columns)}")
    st.stop()
if "scenario" not in df.columns and "run_id" not in df.columns:
    st.error("Dataset harus punya kolom 'scenario' atau 'run_id'.")
    st.stop()

df["protocol"] = df["protocol"].astype(str).str.upper()
if "scenario" not in df.columns:
    df["scenario"] = df["run_id"].astype(str)
df["scenario"] = df["scenario"].astype(str)
df["kategori"] = df["scenario"].apply(tebak_kategori)

if "label" in df.columns:
    df["label"] = df["label"].apply(rapikan_label)
else:
    df["label"] = df["kategori"].apply(
        lambda k: "Normal" if k == "Normal Traffic" else "Anomali")

for kol in ["packet_rate", "byte_rate", "connection_rate", "session_duration",
            "packet_count", "byte_total", "interval_mean", "interval_std"]:
    if kol in df.columns:
        df[kol] = pd.to_numeric(df[kol], errors="coerce")

if "timestamp" in df.columns:
    df["timestamp"] = pd.to_datetime(df["timestamp"], errors="coerce")
    sumbu_waktu = "timestamp"
elif "jendela" in df.columns:
    df["waktu_detik"] = pd.to_numeric(df["jendela"], errors="coerce") * 10
    sumbu_waktu = "waktu_detik"
else:
    df["waktu_detik"] = range(len(df))
    sumbu_waktu = "waktu_detik"

# =====================================================================
# NAVIGASI + FILTER SIDEBAR
# =====================================================================
pg = st.navigation([
    st.Page(halaman_dashboard, title="Dashboard", default=True),
    st.Page(halaman_overview, title="Overview", url_path="overview"),
    st.Page(halaman_skenario, title="Skenario dan Timeline", url_path="skenario"),
    st.Page(halaman_behavioral, title="Behavioral Indicators", url_path="behavioral"),
    st.Page(halaman_performa, title="Performa", url_path="performa"),
    st.Page(halaman_dataset, title="Dataset Explorer", url_path="dataset"),
])

gambar_logo = logo_gabungan()
if gambar_logo is not None:
    st.logo(gambar_logo, size="large")  # tampil di paling atas sidebar, di atas menu
else:
    st.sidebar.markdown(logo_baris(), unsafe_allow_html=True)
st.sidebar.header("Dashboard Filter")
st.sidebar.caption(f"Dataset ({len(st.session_state.nama_file)} file): "
                   + ", ".join(st.session_state.nama_file))
if st.sidebar.button("Ganti dataset", width="stretch"):
    st.session_state.mulai = False
    st.session_state.nama_file = []
    st.session_state.isi_file = []
    st.rerun()

semua_proto = sorted(df["protocol"].unique())
proto = st.sidebar.multiselect("Protokol", semua_proto, default=semua_proto)

semua_label = sorted(df["label"].unique())
label_pilihan = st.sidebar.multiselect("Tipe Traffic", semua_label, default=semua_label)

pilihan = st.sidebar.selectbox("Scenario", ["All"] + KATEGORI)

f = df[df["protocol"].isin(proto) & df["label"].isin(label_pilihan)]
if pilihan != "All":
    f = f[f["kategori"] == pilihan]

if f.empty:
    st.warning("Tidak ada data untuk filter yang dipilih. "
               "Skenario ini mungkin belum ada di dataset.")
    st.stop()

pg.run()