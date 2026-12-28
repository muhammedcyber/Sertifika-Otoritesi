"""
Sertifika Otoritesi ile Şifreli Mesajlaşma
gui.py : Üç programın ortak arayüz parçaları (sade, açık tema — mesajlaşma uygulaması tarzı)

İçindekiler:
  Ui          : pencere iskeleti (başlık çubuğu, durum etiketi, buton/giriş kutusu yardımcıları)
  NetworkMap  : CA, A ve B'yi gösteren canlı ağ haritası (mesajlar paket olarak uçar)
  LogView     : saat damgalı, renkli protokol akışı
  StepList    : bağlantı adımları listesi (○ bekliyor, ● sürüyor, ✓ tamam, ✕ hata)
  Banner      : anlaşılır hata / bilgi kutusu
  ScrollFrame : kaydırılabilir alan (sohbet balonları için)

Ağ işlemleri arka plan thread'lerinde çalışır. Tkinter'a sadece ana thread
dokunabildiği için ekran güncellemeleri bir kuyruk (queue) üzerinden yapılır.
"""

import datetime
import math
import queue
import sys
import time
import tkinter as tk
from tkinter import ttk

# ---------------------------------------------------------------- renkler (açık tema)
BG = "#07090c"        # pencere zemini (siyah)
SURFACE = "#0e1216"   # kartlar
SUBTLE = "#141a20"    # hafif açık alanlar
BORDER = "#1e262e"
TEXT = "#d7e0e6"
MUTED = "#7d8b96"
FAINT = "#4e5b66"
GREEN = "#4ade80"
RED = "#f87171"
AMBER = "#fbbf24"
BLUE = "#22d3ee"      # Client 1 (camgöbeği)
TEAL = "#4ade80"      # Client 2 (terminal yeşili)
PURPLE = "#c084fc"    # CA (mor)
MAGENTA = "#f472b6"
CHAT_BG = "#080b0e"   # sohbet zemini
CHAT_INK = "#10171c"  # zemindeki desen

FONT = "Segoe UI"
MONO = "Consolas"     # Windows 11'de "Cascadia Mono" varsa o kullanılır (Ui.__init__)

AYLAR = ["Ocak", "Şubat", "Mart", "Nisan", "Mayıs", "Haziran", "Temmuz", "Ağustos", "Eylül",
         "Ekim", "Kasım", "Aralık"]

NODE_COLORS = {"CA": PURPLE, "A": BLUE, "B": TEAL, "M": RED}
NODE_NAMES = {"CA": "Sertifika Otoritesi", "A": "Client 1", "B": "Client 2", "M": "Saldırgan"}


def mix(c1, c2, t):
    """İki renk arasında karışım (t=0 -> c1, t=1 -> c2)."""
    a = [int(c1[i:i + 2], 16) for i in (1, 3, 5)]
    b = [int(c2[i:i + 2], 16) for i in (1, 3, 5)]
    return "#" + "".join(f"{int(x + (y - x) * t):02x}" for x, y in zip(a, b))


def tint(c, t=0.88):
    """Rengin koyu zemine karışmış tonu."""
    return mix(c, "#0e1216", t)


def _dpi_aware():
    """Windows'ta yazıların bulanık görünmemesi için (yüksek çözünürlüklü ekranlar)."""
    if sys.platform == "win32":
        try:
            import ctypes
            ctypes.windll.shcore.SetProcessDpiAwareness(1)
        except Exception:
            pass


# ================================================================ PENCERE İSKELETİ
class Ui:
    ANIM_TIME = 0.9  # paket animasyonu süresi (saniye): gözle izlenebilir hız

    def __init__(self, title, accent, slot):
        """slot: 0=CA, 1=Client 1, 2=Client 2 (tek PC testinde pencerenin yeri)."""
        _dpi_aware()
        self.root = tk.Tk()
        self.root.title(title)
        self.root.configure(bg=BG)
        self.accent = accent
        self.s = self.root.winfo_fpixels("1i") / 96  # ekran ölçeği (%100, %150 ...)
        from tkinter import font as tkfont
        fams = set(tkfont.families(self.root))
        self.mono = next((f for f in ("Cascadia Mono", "Consolas", "DejaVu Sans Mono")
                          if f in fams), "Courier")
        self.q = queue.Queue()
        self.fields, self.cfg, self.steps = {}, {}, None
        self.active_step = None
        self.net = None
        self.logview = None
        self._place(slot)
        st = ttk.Style(self.root)
        st.theme_use("clam")
        st.configure("Light.Vertical.TScrollbar", background=BORDER, troughcolor="#050709",
                     bordercolor="#050709", lightcolor=BORDER, darkcolor=BORDER,
                     arrowcolor=MUTED, gripcount=0)
        self.root.after(30, self._poll)

    def px(self, n):
        return max(1, int(n * self.s))

    def _place(self, slot):
        sw, sh = self.root.winfo_screenwidth(), self.root.winfo_screenheight()
        if "--test" in sys.argv:  # tek bilgisayarda test: 3 pencere yan yana
            w, h = sw // 3, sh - self.px(90)
            self.root.geometry(f"{w}x{h}+{slot * w}+0")
        else:
            w, h = min(self.px(1340), sw - 40), min(self.px(840), sh - self.px(80))
            self.root.geometry(f"{w}x{h}+{(sw - w) // 2}+{max(0, (sh - h) // 2 - 20)}")
        self.root.minsize(self.px(820), self.px(600))

    # ---------------------------------------------------------------- thread-güvenli UI
    def ui(self, fn):
        """Ekranı değiştiren işi ana thread'e gönder."""
        self.q.put(fn)

    def _poll(self):
        while not self.q.empty():
            try:
                self.q.get()()
            except tk.TclError:
                pass
        self.root.after(30, self._poll)

    def v(self, key):
        """Butona basıldığı andaki ayar değeri (thread-güvenli kopya)."""
        return self.cfg[key]

    def snapshot(self):
        self.cfg = {k: e.get().strip() for k, e in self.fields.items()}

    # ---------------------------------------------------------------- yapı taşları
    def label(self, parent, text="", size=10, bold=False, fg=TEXT, bg=SURFACE, mono=False, **kw):
        # okunabilirlik için tüm yazılar bir punto büyük
        return tk.Label(parent, text=text, bg=bg, fg=fg,
                        font=(self.mono if mono else FONT, size + 1, "bold" if bold else "normal"),
                        **kw)

    def avatar(self, parent, text, color, size=40, bg=SURFACE):
        d = self.px(size)
        c = tk.Canvas(parent, width=d, height=d, bg=bg, highlightthickness=0)
        c.create_oval(1, 1, d - 1, d - 1, fill=color, outline="")
        c.create_text(d / 2, d / 2, text=text, fill="white",
                      font=(FONT, max(8, size // 4), "bold"))
        return c

    def entry(self, parent, default="", width=14):
        e = tk.Entry(parent, width=width, bg="#050709", fg=TEXT, insertbackground=self.accent,
                     relief="flat", font=(FONT, 11), highlightthickness=1,
                     highlightbackground=BORDER, highlightcolor=self.accent,
                     disabledbackground=SUBTLE, disabledforeground=FAINT)
        e.insert(0, default)
        return e

    def button(self, parent, text, cmd, kind="primary", small=False):
        """kind: primary (dolu renkli) | secondary (beyaz, çerçeveli) | ghost (sade)"""
        acc = self.accent
        bg, fg, hover = {"primary": (acc, "#041008", mix(acc, "#ffffff", 0.15)),
                         "secondary": (SURFACE, TEXT, SUBTLE),
                         "ghost": (SURFACE, MUTED, SUBTLE)}[kind]
        b = tk.Button(parent, text=text, command=cmd, bg=bg, fg=fg, activebackground=hover,
                      activeforeground=fg, relief="flat", bd=0, cursor="hand2",
                      font=(FONT, 10 if small else 11, "bold" if kind == "primary" else "normal"),
                      padx=self.px(12), pady=self.px(4 if small else 9),
                      disabledforeground="#0a0d10" if kind == "primary" else FAINT,
                      highlightthickness=1 if kind == "secondary" else 0,
                      highlightbackground=BORDER)
        b.kind, b.base_bg, b.hover = kind, bg, hover
        b.bind("<Enter>", lambda e: b["state"] == "normal" and b.config(bg=hover))
        b.bind("<Leave>", lambda e: b.config(bg=self._btn_bg(b)))
        return b

    def _btn_bg(self, b):
        if b["state"] == "normal":
            return b.base_bg
        return tint(self.accent, 0.5) if b.kind == "primary" else SUBTLE

    def set_enabled(self, b, on, text=None):
        b.config(state="normal" if on else "disabled")
        b.config(bg=self._btn_bg(b), cursor="hand2" if on else "arrow")
        if text:
            b.config(text=text)

    def card(self, parent, title=None, subtitle=None, expand=False, pad=16):
        """Beyaz kart. İçerik çerçevesini döner (başlık satırı .head ile erişilir)."""
        outer = tk.Frame(parent, bg=SURFACE, highlightthickness=1, highlightbackground=BORDER)
        outer.pack(fill="both" if expand else "x", expand=expand, pady=(0, self.px(12)))
        body = tk.Frame(outer, bg=SURFACE)
        body.head = None
        if title:
            head = tk.Frame(outer, bg=SURFACE)
            head.pack(fill="x", padx=self.px(pad), pady=(self.px(12), 0))
            self.label(head, "// ", 10, True, self.accent, mono=True).pack(side="left")
            self.label(head, title, 11, True, mono=True).pack(side="left")
            if subtitle:
                self.label(head, subtitle, 9, fg=MUTED).pack(side="left", padx=(self.px(8), 0))
            body.head = head
        body.pack(fill="both", expand=expand, padx=self.px(pad), pady=self.px(12))
        return body

    def header(self, initials, title, subtitle):
        """Üst çubuk: avatar, başlık, durum etiketi. Sağdaki ek butonlar için çerçeve döner."""
        tk.Frame(self.root, bg=self.accent, height=self.px(2)).pack(fill="x")
        bar = tk.Frame(self.root, bg=SURFACE)
        bar.pack(fill="x")
        tk.Frame(self.root, bg=BORDER, height=1).pack(fill="x")
        inner = tk.Frame(bar, bg=SURFACE)
        inner.pack(fill="x", padx=self.px(16), pady=self.px(10))
        self.avatar(inner, initials, self.accent, 38).pack(side="left")
        t = tk.Frame(inner, bg=SURFACE)
        t.pack(side="left", padx=self.px(12))
        self.label(t, title, 13, True, mono=True).pack(anchor="w")
        self.label(t, "> " + subtitle, 9, fg=MUTED, mono=True).pack(anchor="w")
        right = tk.Frame(inner, bg=SURFACE)
        right.pack(side="right")
        self.status = tk.Label(right, bg=SUBTLE, fg=MUTED, font=(self.mono, 10, "bold"),
                               padx=self.px(12), pady=self.px(5))
        self.status.pack(side="right")
        self.set_status("Hazır", MUTED)
        return right

    def set_status(self, text, color):
        self.ui(lambda: self.status.config(text=f"[ {text.upper()} ]", fg=color,
                                           bg=tint(color, 0.9) if color != MUTED else SUBTLE))

    # ---------------------------------------------------------------- adımlar / log / harita
    def set_step(self, key, state, detail=None):
        if state == "active":
            self.active_step = key
        elif self.active_step == key:
            self.active_step = None
        if self.steps:
            self.ui(lambda: self.steps.set(key, state, detail))

    def log(self, text, tag="info"):
        if self.logview:
            stamp = datetime.datetime.now().strftime("%H:%M:%S")
            self.ui(lambda: self.logview.add(stamp, text, tag))

    def phase(self, text):
        self.log("$ " + text, "phase")

    def anim(self, src, dst, label, wait=True):
        """Ağ haritasında paket uçur. wait=True ise bu thread animasyon bitene kadar bekler;
        böylece protokol adım adım izlenebilir."""
        if not self.net:
            return
        self.ui(lambda: self.net.fly(src, dst, label, self.ANIM_TIME))
        if wait:
            time.sleep(self.ANIM_TIME + 0.15)

    def mark(self, node, text, color=GREEN):
        if self.net:
            self.ui(lambda: self.net.mark(node, text, color))

    def run(self):
        self.root.mainloop()


# ================================================================ AĞ HARİTASI
class NetworkMap:
    """PDF'teki üçgen diyagramın canlı hâli: CA üstte, A sol altta, B sağ altta.
    Saldırgan programında (me="M") A ile B'nin arasına M düğümü eklenir."""

    def __init__(self, ui, parent, me, height=200):
        self.ui, self.me = ui, me
        self.c = tk.Canvas(parent, bg="#050709", height=ui.px(height), highlightthickness=0)
        self.c.pack(fill="x")
        self.status = {"CA": "", "A": "", "B": "", "M": ""}
        self.status_color = {"CA": MUTED, "A": MUTED, "B": MUTED, "M": MUTED}
        self.with_m = me == "M"
        self.hot = None
        self.c.bind("<Configure>", lambda e: self.draw())

    def pos(self, n):
        w = max(self.c.winfo_width(), 300)
        h = max(self.c.winfo_height(), 150)
        p = self.ui.px
        return {"CA": (w / 2, p(36)), "A": (w * 0.16, h - p(62)),
                "B": (w * 0.84, h - p(62)), "M": (w / 2, h - p(62))}[n]

    def draw(self):
        c, p = self.c, self.ui.px
        c.delete("static")
        w, h = c.winfo_width(), c.winfo_height()
        for gx in range(0, w, p(22)):
            c.create_line(gx, 0, gx, h, fill="#0b1014", tags="static")
        for gy in range(0, h, p(22)):
            c.create_line(0, gy, w, gy, fill="#0b1014", tags="static")
        edges = (("CA", "A"), ("CA", "B"), ("A", "M"), ("M", "B")) if self.with_m else \
            (("CA", "A"), ("CA", "B"), ("A", "B"))
        for a, b in edges:
            (x1, y1), (x2, y2) = self.pos(a), self.pos(b)
            hot = self.hot == {a, b}
            c.create_line(x1, y1, x2, y2, fill=TEAL if hot else "#1f2a30",
                          width=p(2) if hot else 1, dash=() if hot else (4, 4), tags="static")
        (x1, y1), (x2, _) = self.pos("A"), self.pos("B")
        if not self.with_m:
            c.create_text((x1 + x2) / 2, y1 + p(11), text="doğrudan kanal · CA bu trafiği görmez",
                          fill=FAINT, font=(FONT, 9), tags="static")
        for n in (("CA", "A", "M", "B") if self.with_m else ("CA", "A", "B")):
            self._node(n)
        c.tag_lower("static")

    def _node(self, n):
        c, p = self.c, self.ui.px
        x, y = self.pos(n)
        r, col = p(19), NODE_COLORS[n]
        if n == self.me:
            c.create_oval(x - r - p(5), y - r - p(5), x + r + p(5), y + r + p(5),
                          outline=tint(col, 0.6), width=p(2), tags="static")
        c.create_oval(x - r - p(9), y - r - p(9), x + r + p(9), y + r + p(9),
                      outline=tint(col, 0.85), width=p(4), tags="static")
        c.create_oval(x - r, y - r, x + r, y + r, fill=tint(col, 0.8), outline=col,
                      width=p(2) if n == self.me else 1, tags="static")
        c.create_text(x, y, text=n, fill=col, font=(FONT, 10, "bold"), tags="static")
        name = NODE_NAMES[n] + (" (ben)" if n == self.me else "")
        if n == "CA":
            c.create_text(x + r + p(10), y - p(7), text=name, fill=TEXT, anchor="w",
                          font=(FONT, 10, "bold"), tags="static")
            c.create_text(x + r + p(10), y + p(10), text=self.status[n], anchor="w",
                          fill=self.status_color[n], font=(FONT, 9), tags="static")
        else:
            c.create_text(x, y + r + p(12), text=name, fill=TEXT, font=(FONT, 10, "bold"),
                          tags="static")
            c.create_text(x, y + r + p(27), text=self.status[n], fill=self.status_color[n],
                          font=(FONT, 9), tags="static")

    def mark(self, node, text, color):
        self.status[node], self.status_color[node] = text, color
        self.draw()

    def fly(self, src, dst, label, duration):
        """src'den dst'ye etiketli paket uçur."""
        c, p = self.c, self.ui.px
        (x1, y1), (x2, y2) = self.pos(src), self.pos(dst)
        col = NODE_COLORS[src]
        self.hot = {src, dst}
        self.draw()
        r = p(5)
        dot = c.create_oval(0, 0, 0, 0, fill=col, outline="")
        bg = c.create_rectangle(0, 0, 0, 0, fill="#050709", outline=col)
        txt = c.create_text(0, 0, text=label, fill=col, font=(self.ui.mono, 10, "bold"))
        t0 = time.time()

        def step():
            t = min(1.0, (time.time() - t0) / duration)
            e = t * t * (3 - 2 * t)  # yumuşak hızlanma/yavaşlama
            x, y = x1 + (x2 - x1) * e, y1 + (y2 - y1) * e
            c.coords(dot, x - r, y - r, x + r, y + r)
            c.coords(txt, x, y - p(17))
            bx = c.bbox(txt)
            if bx:
                c.coords(bg, bx[0] - p(5), bx[1] - p(2), bx[2] + p(5), bx[3] + p(2))
            if t < 1:
                c.after(16, step)
            else:
                for i in (dot, bg, txt):
                    c.delete(i)
                self.hot = None
                self.draw()
        step()


# ================================================================ LOG
class LogView:
    """Protokol akışı. Mesaj satırları (→ / ←) kalın, açıklamalar normal yazılır."""
    TAGS = {"info": TEXT, "dim": "#8b98a3", "send": "#22d3ee", "recv": "#f0abfc",
            "ok": "#4ade80", "err": RED, "step": "#fbbf24", "time": "#3f4b55"}

    def __init__(self, ui, parent):
        m = ui.mono
        wrap = tk.Frame(parent, bg="#050709", highlightthickness=1, highlightbackground=BORDER)
        wrap.pack(fill="both", expand=True)
        self.t = tk.Text(wrap, bg="#050709", fg=TEXT, font=(m, 10), relief="flat", bd=0,
                         wrap="word", highlightthickness=0, state="disabled", cursor="arrow",
                         spacing1=ui.px(2), spacing3=ui.px(2), padx=ui.px(4))
        sb = ttk.Scrollbar(wrap, orient="vertical", command=self.t.yview,
                           style="Light.Vertical.TScrollbar")
        self.t.configure(yscrollcommand=sb.set)
        sb.pack(side="right", fill="y")
        self.t.pack(side="left", fill="both", expand=True)
        for tag, c in self.TAGS.items():
            self.t.tag_config(tag, foreground=c)
        for tag in ("send", "recv", "ok", "err", "step"):
            self.t.tag_config(tag, font=(m, 10, "bold"))
        self.t.tag_config("time", font=(m, 9))
        self.t.tag_config("phase", foreground=ui.accent, font=(m, 11, "bold"),
                          spacing1=ui.px(12), spacing3=ui.px(4))

    def add(self, stamp, text, tag):
        self.t.configure(state="normal")
        if tag != "phase":
            self.t.insert("end", stamp + "  ", "time")
        self.t.insert("end", text + "\n", tag)
        self.t.see("end")
        self.t.configure(state="disabled")

    def clear(self):
        self.t.configure(state="normal")
        self.t.delete("1.0", "end")
        self.t.configure(state="disabled")


# ================================================================ ADIM LİSTESİ
class StepList:
    STYLE = {"pending": ("○", FAINT), "active": ("●", AMBER), "done": ("✓", GREEN),
             "error": ("✕", RED)}

    def __init__(self, ui, parent, items):
        self.rows = {}
        for key, title in items:
            row = tk.Frame(parent, bg=SURFACE)
            row.pack(fill="x", pady=ui.px(3))
            icon = ui.label(row, "○", 11, True, FAINT, width=2)
            icon.pack(side="left")
            t = ui.label(row, title, 10, fg=MUTED, anchor="w")
            t.pack(side="left")
            d = ui.label(row, "", 8, fg=FAINT, mono=True)
            d.pack(side="right")
            self.rows[key] = (icon, t, d)

    def set(self, key, state, detail=None):
        icon, t, d = self.rows[key]
        sym, color = self.STYLE[state]
        icon.config(text=sym, fg=color)
        t.config(fg=TEXT if state != "pending" else MUTED)
        if detail is not None:
            d.config(text=detail, fg=GREEN if state == "done" else FAINT)


# ================================================================ HATA / BİLGİ KUTUSU
class Banner:
    KINDS = {"error": (RED, "✕"), "info": (BLUE, "i"), "ok": (GREEN, "✓"), "wait": (AMBER, "…")}

    def __init__(self, ui, parent):
        self.ui = ui
        self.holder = tk.Frame(parent, bg=SURFACE)  # her zaman yerinde, boşken görünmez
        self.holder.pack(fill="x")
        self.box = None

    def show(self, kind, title, hint=""):
        self.hide()
        color, sym = self.KINDS[kind]
        p = self.ui.px
        self.box = tk.Frame(self.holder, bg=tint(color, 0.92), highlightthickness=1,
                            highlightbackground=tint(color, 0.55))
        self.box.pack(fill="x", pady=(p(10), 0))
        inner = tk.Frame(self.box, bg=tint(color, 0.92))
        inner.pack(fill="x", padx=p(12), pady=p(9))
        self.ui.label(inner, sym, 11, True, color, tint(color, 0.92)).pack(side="left",
                                                                           anchor="n")
        col = tk.Frame(inner, bg=tint(color, 0.92))
        col.pack(side="left", fill="x", expand=True, padx=(p(8), 0))
        self.ui.label(col, title, 10, True, mix(color, "#ffffff", 0.2), tint(color, 0.92),
                      anchor="w", justify="left").pack(fill="x")
        if hint:
            self.ui.label(col, hint, 9, False, mix(color, "#ffffff", 0.45), tint(color, 0.92),
                          anchor="w", justify="left", wraplength=p(360)).pack(fill="x")

    def hide(self):
        if self.box:
            self.box.destroy()
            self.box = None


# ================================================================ KAYDIRILABİLİR ALAN
class ScrollFrame(tk.Frame):
    def __init__(self, parent, bg):
        super().__init__(parent, bg=bg)
        self.canvas = tk.Canvas(self, bg=bg, highlightthickness=0)
        sb = ttk.Scrollbar(self, orient="vertical", command=self.canvas.yview,
                           style="Light.Vertical.TScrollbar")
        self.inner = tk.Frame(self.canvas, bg=bg)
        self.win = self.canvas.create_window(0, 0, window=self.inner, anchor="nw")
        self.inner.bind("<Configure>",
                        lambda e: self.canvas.configure(scrollregion=self.canvas.bbox("all")))
        self.canvas.bind("<Configure>", lambda e: self.canvas.itemconfig(self.win, width=e.width))
        self.canvas.configure(yscrollcommand=sb.set)
        sb.pack(side="right", fill="y")
        self.canvas.pack(side="left", fill="both", expand=True)
        self.canvas.bind("<Enter>", lambda e: self.canvas.bind_all("<MouseWheel>", self._wheel))
        self.canvas.bind("<Leave>", lambda e: self.canvas.unbind_all("<MouseWheel>"))

    def _wheel(self, e):
        self.canvas.yview_scroll(int(-e.delta / 120), "units")

    def to_bottom(self):
        self.canvas.update_idletasks()
        self.canvas.yview_moveto(1.0)


# ================================================================ SOHBET ALANI
def round_rect(c, x1, y1, x2, y2, r, **kw):
    """Canvas üzerinde yuvarlak köşeli dikdörtgen."""
    pts = [x1 + r, y1, x2 - r, y1, x2, y1, x2, y1 + r, x2, y2 - r, x2, y2, x2 - r, y2,
           x1 + r, y2, x1, y2, x1, y2 - r, x1, y1 + r, x1, y1]
    return c.create_polygon(pts, smooth=True, **kw)


class ChatView:
    """Telegram tarzı sohbet alanı: desenli mavi zemin, yuvarlak köşeli balonlar,
    tarih ayıracı, ✓ (gönderildi) / ✓✓ (karşı taraf aldı ve çözdü) işaretleri.
    Balona tıklayınca on_click(bilgi) çağrılır."""

    TILE = 130

    def __init__(self, ui, parent, on_click):
        self.ui, self.on_click = ui, on_click
        wrap = tk.Frame(parent, bg=CHAT_BG)
        wrap.pack(fill="both", expand=True)
        self.c = tk.Canvas(wrap, bg=CHAT_BG, highlightthickness=0)
        sb = ttk.Scrollbar(wrap, orient="vertical", command=self.c.yview,
                           style="Light.Vertical.TScrollbar")
        self.c.configure(yscrollcommand=sb.set)
        sb.pack(side="right", fill="y")
        self.c.pack(side="left", fill="both", expand=True)
        self.items = []          # (etiket, hizalama)
        self.ticks = {}          # mesaj no -> (meta metin öğesi, saat)
        self.y = ui.px(14)
        self.width = 0
        self.pat_w = self.pat_h = 0
        self.last_date = None
        self.n = 0
        self.c.bind("<Configure>", self._resize)
        self.c.bind("<Enter>", lambda e: self.c.bind_all("<MouseWheel>", self._wheel))
        self.c.bind("<Leave>", lambda e: self.c.unbind_all("<MouseWheel>"))

    def _wheel(self, e):
        self.c.yview_scroll(int(-e.delta / 120), "units")

    # ---------------------------------------------------------------- zemin deseni
    def _pattern(self, upto):
        """Soluk kilit / anahtar / kalkan desenini gereken yüksekliğe kadar çiz."""
        c, p, T = self.c, self.ui.px, self.ui.px(self.TILE)
        ink = CHAT_INK
        w = max(self.c.winfo_width(), 400)
        if w > self.pat_w:          # pencere genişledi: deseni baştan çiz
            c.delete("pat")
            self.pat_w, self.pat_h = w + T, 0
        y = self.pat_h
        while y < upto:
            row = y // T
            for col in range(int(self.pat_w // T) + 1):
                x = col * T + (T // 2 if row % 2 else 0)
                # kilit
                c.create_rectangle(x + p(10), y + p(18), x + p(26), y + p(31), outline=ink,
                                   width=p(2), tags="pat")
                c.create_arc(x + p(12), y + p(9), x + p(24), y + p(26), start=0, extent=180,
                             style="arc", outline=ink, width=p(2), tags="pat")
                # anahtar
                kx, ky = x + p(70), y + p(56)
                c.create_oval(kx, ky, kx + p(12), ky + p(12), outline=ink, width=p(2), tags="pat")
                c.create_line(kx + p(12), ky + p(6), kx + p(32), ky + p(6), fill=ink,
                              width=p(2), tags="pat")
                c.create_line(kx + p(26), ky + p(6), kx + p(26), ky + p(12), fill=ink,
                              width=p(2), tags="pat")
                # kalkan
                sx, sy = x + p(28), y + p(84)
                c.create_polygon(sx, sy, sx + p(16), sy, sx + p(16), sy + p(10), sx + p(8),
                                 sy + p(19), sx, sy + p(10), outline=ink, fill="",
                                 width=p(2), tags="pat")
                # ikili sayılar
                c.create_text(x + p(92), y + p(70), text="0101", fill=ink, anchor="w",
                              font=(self.ui.mono, 9), tags="pat")
                c.create_text(x + p(6), y + p(58), text="1 0 1", fill=ink, anchor="w",
                              font=(self.ui.mono, 8), tags="pat")
                # devre izi
                c.create_line(x + p(40), y + p(30), x + p(60), y + p(30), x + p(60), y + p(44),
                              fill=ink, width=p(2), tags="pat")
                c.create_oval(x + p(57), y + p(42), x + p(63), y + p(48), outline=ink,
                              width=p(2), tags="pat")
                # noktalar
                c.create_oval(x + p(96), y + p(22), x + p(100), y + p(26), fill=ink, outline="",
                              tags="pat")
                c.create_oval(x + p(58), y + p(108), x + p(62), y + p(112), fill=ink,
                              outline="", tags="pat")
            y += T
        self.pat_h = y
        c.tag_lower("pat")

    def _resize(self, e):
        dw = e.width - self.width if self.width else 0
        self.width = e.width
        for tag, side in self.items:
            if side == "right":
                self.c.move(tag, dw, 0)
            elif side == "center":
                self.c.move(tag, dw / 2, 0)
        self._pattern(max(self.y, e.height) + self.ui.px(self.TILE))
        self._scroll()

    def _scroll(self):
        h = max(self.y + self.ui.px(10), self.c.winfo_height())
        self.c.configure(scrollregion=(0, 0, self.c.winfo_width(), h))
        self._pattern(h + self.ui.px(self.TILE))
        self.c.yview_moveto(1.0)

    # ---------------------------------------------------------------- öğeler
    def pill(self, text, color=MUTED, bg="#11171c", is_date=False):
        if not is_date:
            self._date_check()
        c, p = self.c, self.ui.px
        self.n += 1
        tag = f"i{self.n}"
        w = max(self.c.winfo_width(), self.width, 400)
        t = c.create_text(w / 2, self.y + p(5), text=text, anchor="n", fill=color,
                          font=(FONT, 10), tags=tag)
        x1, y1, x2, y2 = c.bbox(t)
        round_rect(c, x1 - p(12), y1 - p(4), x2 + p(12), y2 + p(4), p(10), fill=bg,
                   outline="", tags=tag)
        c.tag_raise(t)
        self.items.append((tag, "center"))
        self.y = y2 + p(14)
        self._scroll()

    def _date_check(self):
        today = datetime.date.today()
        if self.last_date != today:
            self.last_date = today
            self.pill(f"Bugün · {today.day} {AYLAR[today.month - 1]} {today.year}", MUTED,
                      "#11171c", is_date=True)

    def message(self, text, out, accent, info):
        """Mesaj balonu ekle. info: ayrıntı penceresi için sözlük. Mesaj numarasını döner."""
        self._date_check()
        c, p = self.c, self.ui.px
        self.n += 1
        tag = f"m{self.n}"
        stamp = datetime.datetime.now().strftime("%H:%M")
        meta = f"🔒 {stamp}" + ("   ✓" if out else "")
        bg = tint(accent, 0.78) if out else "#11171c"
        t = c.create_text(0, 0, text=text, width=p(440), anchor="nw", fill=TEXT,
                          font=(FONT, 11), tags=tag)
        m = c.create_text(0, 0, text=meta, anchor="nw", fill=MUTED, font=(FONT, 9), tags=tag)
        tx1, ty1, tx2, ty2 = c.bbox(t)
        mx1, my1, mx2, my2 = c.bbox(m)
        padx, pady = p(12), p(8)
        bw = max(tx2 - tx1, mx2 - mx1 + p(40)) + 2 * padx
        bh = (ty2 - ty1) + (my2 - my1) + 2 * pady + p(3)
        w = max(self.c.winfo_width(), self.width, 400)
        x0 = w - p(20) - bw if out else p(20)
        y0 = self.y
        round_rect(c, x0, y0, x0 + bw, y0 + bh, p(12), fill=bg,
                   outline=tint(accent, 0.45) if out else "#1f2a32", tags=tag)
        c.coords(t, x0 + padx, y0 + pady)
        c.coords(m, x0 + bw - padx - (mx2 - mx1), y0 + pady + (ty2 - ty1) + p(3))
        c.tag_raise(t)
        c.tag_raise(m)
        c.tag_bind(tag, "<Button-1>", lambda e: self.on_click(info))
        c.tag_bind(tag, "<Enter>", lambda e: c.config(cursor="hand2"))
        c.tag_bind(tag, "<Leave>", lambda e: c.config(cursor=""))
        self.items.append((tag, "right" if out else "left"))
        self.ticks[self.n] = (m, stamp, accent)
        self.y = y0 + bh + p(6)
        self._scroll()
        return self.n

    def delivered(self, n):
        """Karşı taraf mesajı aldı ve çözdü: ✓ -> ✓✓"""
        if n in self.ticks:
            m, stamp, accent = self.ticks[n]
            self.c.itemconfig(m, text=f"🔒 {stamp}   ✓✓", fill=accent)


# ================================================================ AYRINTI PENCERESİ
def detail_window(ui, title, subtitle, rows, note=None):
    """Küçük bilgi penceresi. rows: [(etiket, değer, mono_mu), ...]"""
    p = ui.px
    win = tk.Toplevel(ui.root)
    win.title(title)
    win.configure(bg=SURFACE)
    win.transient(ui.root)
    win.resizable(False, False)
    inner = tk.Frame(win, bg=SURFACE)
    inner.pack(padx=p(22), pady=p(18))
    ui.label(inner, title, 13, True).pack(anchor="w")
    if subtitle:
        ui.label(inner, subtitle, 9, fg=MUTED).pack(anchor="w", pady=(0, p(10)))
    grid = tk.Frame(inner, bg=SURFACE)
    grid.pack(fill="x")
    for r, (k, v, mono) in enumerate(rows):
        ui.label(grid, k, 9, fg=MUTED).grid(row=r, column=0, sticky="nw", pady=p(4),
                                            padx=(0, p(14)))
        if mono and len(v) > 48:
            t = tk.Text(grid, height=min(6, len(v) // 48 + 1), width=48, wrap="char",
                        font=(ui.mono, 10), bg=SUBTLE, fg=TEXT, relief="flat",
                        highlightthickness=1, highlightbackground=BORDER, padx=p(6), pady=p(4))
            t.insert("1.0", v)
            t.config(state="disabled")
            t.grid(row=r, column=1, sticky="w", pady=p(4))
        else:
            ui.label(grid, v, 9 if mono else 10, mono=mono, wraplength=p(460),
                     justify="left").grid(row=r, column=1, sticky="w", pady=p(4))
    if note:
        n = tk.Frame(inner, bg=tint(BLUE, 0.88))
        n.pack(fill="x", pady=(p(14), 0))
        ui.label(n, note, 9, fg="#bae6fd", bg=tint(BLUE, 0.88), wraplength=p(560),
                 justify="left").pack(anchor="w", padx=p(12), pady=p(8))
    ui.button(inner, "Kapat", win.destroy, "secondary", small=True).pack(anchor="e",
                                                                         pady=(p(14), 0))
    win.update_idletasks()
    x = ui.root.winfo_rootx() + (ui.root.winfo_width() - win.winfo_width()) // 2
    y = ui.root.winfo_rooty() + (ui.root.winfo_height() - win.winfo_height()) // 3
    win.geometry(f"+{max(0, x)}+{max(0, y)}")
    win.grab_set()
    return win
