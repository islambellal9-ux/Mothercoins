#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Solana "Twin Coin" Alert Bot  (تنبيهات فقط - لا يُنفّذ أي صفقة)
================================================================
المصادر:  DexScreener (بيانات السوق)  +  RugCheck (الأمان)  +  Telegram (التنبيه)
الأقسام:
  1) الإعدادات (متغيرات البيئة)
  2) طبقة HTTP مع Rate Limit وإعادة المحاولة
  3) اكتشاف العملات ومطابقة التوائم
  4) الفلترة والأمان
  5) رصد التبديل / الزخم
  6) التنبيه والمتابعة
  7) أوامر تيليغرام + خادم Health + التشغيل
"""
import asyncio
import json
import logging
import os
import re
import signal
import sys
import time
from dataclasses import dataclass
from html import escape
from typing import Optional

import aiohttp
from aiohttp import web
from telegram import LinkPreviewOptions, Update
from telegram.constants import ParseMode
from telegram.error import NetworkError, RetryAfter, TelegramError, TimedOut
from telegram.ext import Application, CommandHandler, ContextTypes

logging.basicConfig(
    format="%(asctime)s | %(levelname)s | %(message)s",
    level=os.getenv("LOG_LEVEL", "INFO"),
)
log = logging.getLogger("twin-bot")
logging.getLogger("httpx").setLevel(logging.WARNING)

# ════════════════════════════════════════════════════════════════
# 1) الإعدادات
# ════════════════════════════════════════════════════════════════
def _f(name, default):
    try:
        return float(os.getenv(name, default))
    except ValueError:
        return float(default)


TOKEN = os.getenv("TELEGRAM_BOT_TOKEN", "").strip()
CHAT_ID = int(os.getenv("TELEGRAM_CHAT_ID", "0") or 0)
PORT = int(os.getenv("PORT", "10000"))
STATE_FILE = os.getenv("STATE_FILE", "state.json")
AUTO_START = os.getenv("AUTO_START", "1") == "1"

SCAN_INTERVAL = _f("SCAN_INTERVAL_SEC", 60)      # الفاصل بين كل فحص
COOLDOWN_MIN = _f("COOLDOWN_MIN", 120)           # مدة التهدئة لنفس العقد
SEARCH_LIMIT = int(_f("SEARCH_LIMIT", 12))       # عدد عمليات البحث عن توائم في كل دورة
MAX_ALERTS_PER_SCAN = int(_f("MAX_ALERTS_PER_SCAN", 3))

# فلاتر السيولة والحجم
MIN_LIQ = _f("MIN_LIQUIDITY_USD", 15000)
MIN_MCAP = _f("MIN_MCAP_USD", 30000)
MIN_VOL_H1 = _f("MIN_VOLUME_H1_USD", 10000)
MIN_LIQ_MCAP_RATIO = _f("MIN_LIQ_MCAP_RATIO", 0.04)
MIN_AGE_MIN = _f("MIN_AGE_MIN", 10)
MAX_H1_PUMP = _f("MAX_H1_PUMP_PCT", 400)         # رفض ما صعد أكثر من هذا في ساعة (متأخر)

# العملة الأولى (Leader): صعدت ثم تباطأت
LEADER_MIN_PUMP = _f("LEADER_MIN_PUMP_PCT", 50)  # أعلى تغير 6س/24س يعتبر "صعود سابق"
LEADER_M5_DROP = _f("LEADER_M5_DROP_PCT", -1.5)
LEADER_H1_DROP = _f("LEADER_H1_DROP_PCT", -5)

# العملة التوأم: بداية زخم
TWIN_MIN_M5 = _f("TWIN_MIN_M5_PCT", 2)
TWIN_MIN_TXNS_M5 = int(_f("TWIN_MIN_TXNS_M5", 15))
TWIN_MIN_BUY_RATIO = _f("TWIN_MIN_BUY_RATIO", 0.58)
TWIN_MIN_ACCEL = _f("TWIN_MIN_VOLUME_ACCEL", 1.2)  # (فوليوم 5د × 12) / فوليوم الساعة

# RugCheck
REQUIRE_RUGCHECK = os.getenv("REQUIRE_RUGCHECK", "1") == "1"
MAX_RUG_SCORE = _f("MAX_RUG_SCORE", 50)  # score_normalised: الأعلى = أخطر

# المستويات الاسترشادية والمتابعة
TP1_PCT = _f("TP1_PCT", 20)
TP2_PCT = _f("TP2_PCT", 50)
SL_PCT = _f("SL_PCT", 15)
LIQ_DROP_ALERT = _f("LIQ_DROP_ALERT_PCT", 25)
MONITOR_MIN = _f("MONITOR_MINUTES", 90)

NOT_TOKENS = {  # عملات أساسية نتجاهلها
    "So11111111111111111111111111111111111111112",
    "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v",
    "Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB",
}
DEX = "https://api.dexscreener.com"
RUG = "https://api.rugcheck.xyz/v1"


# ════════════════════════════════════════════════════════════════
# 2) طبقة HTTP (Rate Limit + Retry)
# ════════════════════════════════════════════════════════════════
class RateLimiter:
    def __init__(self, per_minute: float):
        self.interval = 60.0 / per_minute
        self._next = 0.0
        self._lock = asyncio.Lock()

    async def wait(self):
        async with self._lock:
            now = time.monotonic()
            if now < self._next:
                await asyncio.sleep(self._next - now)
                now = time.monotonic()
            self._next = now + self.interval


class Http:
    def __init__(self):
        self.session: Optional[aiohttp.ClientSession] = None
        # أقل من الحدود الرسمية بهامش أمان
        self.limits = {
            "dex": RateLimiter(150),
            "dex_slow": RateLimiter(40),
            "rug": RateLimiter(30),
        }

    async def start(self):
        self.session = aiohttp.ClientSession(
            timeout=aiohttp.ClientTimeout(total=15),
            headers={"User-Agent": "twin-alert-bot/1.0"},
        )

    async def close(self):
        if self.session:
            await self.session.close()

    async def get_json(self, url, bucket="dex", params=None, retries=3):
        for attempt in range(retries):
            await self.limits[bucket].wait()
            try:
                async with self.session.get(url, params=params) as r:
                    if r.status == 429:
                        try:
                            wait = float(r.headers.get("Retry-After", 5 * (attempt + 1)))
                        except ValueError:
                            wait = 5 * (attempt + 1)
                        log.warning("429 من %s - انتظار %.0fs", url.split("/")[2], wait)
                        await asyncio.sleep(min(wait, 60))
                        continue
                    if r.status >= 500:
                        await asyncio.sleep(2 ** attempt)
                        continue
                    if r.status != 200:
                        log.debug("HTTP %s من %s", r.status, url)
                        return None
                    return await r.json(content_type=None)
            except (aiohttp.ClientError, asyncio.TimeoutError, ValueError) as e:
                log.debug("خطأ شبكة %s: %s", url, e)
                await asyncio.sleep(2 ** attempt)
        return None


HTTP = Http()


# ════════════════════════════════════════════════════════════════
# 3) اكتشاف العملات ومطابقة التوائم
# ════════════════════════════════════════════════════════════════
def num(x) -> float:
    try:
        return float(x)
    except (TypeError, ValueError):
        return 0.0


def norm(s: str) -> str:
    return re.sub(r"[^a-z0-9]", "", (s or "").lower())


@dataclass
class Coin:
    mint: str
    name: str
    symbol: str
    price: float
    liq: float
    mcap: float
    vol_m5: float
    vol_h1: float
    vol_h24: float
    ch_m5: float
    ch_h1: float
    ch_h6: float
    ch_h24: float
    buys_m5: int
    sells_m5: int
    created_ms: float
    url: str
    image: str

    @property
    def age_min(self) -> float:
        if not self.created_ms:
            return 1e9
        return (time.time() * 1000 - self.created_ms) / 60000

    @property
    def buy_ratio(self) -> float:
        t = self.buys_m5 + self.sells_m5
        return self.buys_m5 / t if t else 0.0

    @property
    def accel(self) -> float:
        """تسارع الفوليوم: معدل 5 دقائق مُسنَّد للساعة مقابل فوليوم الساعة الفعلي."""
        if self.vol_h1 <= 0:
            return 99.0 if self.vol_m5 > 0 else 0.0
        return (self.vol_m5 * 12) / self.vol_h1

    @classmethod
    def from_pair(cls, p: dict) -> Optional["Coin"]:
        try:
            if p.get("chainId") != "solana":
                return None
            b = p.get("baseToken") or {}
            mint = b.get("address")
            if not mint or mint in NOT_TOKENS:
                return None
            pc, vol, tx = p.get("priceChange") or {}, p.get("volume") or {}, p.get("txns") or {}
            m5 = tx.get("m5") or {}
            return cls(
                mint=mint, name=b.get("name") or "", symbol=b.get("symbol") or "",
                price=num(p.get("priceUsd")),
                liq=num((p.get("liquidity") or {}).get("usd")),
                mcap=num(p.get("marketCap") or p.get("fdv")),
                vol_m5=num(vol.get("m5")), vol_h1=num(vol.get("h1")), vol_h24=num(vol.get("h24")),
                ch_m5=num(pc.get("m5")), ch_h1=num(pc.get("h1")),
                ch_h6=num(pc.get("h6")), ch_h24=num(pc.get("h24")),
                buys_m5=int(num(m5.get("buys"))), sells_m5=int(num(m5.get("sells"))),
                created_ms=num(p.get("pairCreatedAt")),
                url=p.get("url") or "",
                image=(p.get("info") or {}).get("imageUrl") or "",
            )
        except Exception:
            return None


def merge_best(dst: dict, coin: Optional[Coin]):
    """نحتفظ بأعلى سيولة لكل عقد (أفضل Pair)."""
    if coin and (coin.mint not in dst or coin.liq > dst[coin.mint].liq):
        dst[coin.mint] = coin


async def fetch_trending_mints() -> list:
    urls = [
        f"{DEX}/token-boosts/top/v1",
        f"{DEX}/token-boosts/latest/v1",
        f"{DEX}/token-profiles/latest/v1",
    ]
    out = []
    for u in urls:
        data = await HTTP.get_json(u, "dex_slow")
        if isinstance(data, list):
            out += [i["tokenAddress"] for i in data
                    if i.get("chainId") == "solana" and i.get("tokenAddress")]
    return list(dict.fromkeys(out))


async def fetch_coins(mints: list) -> dict:
    res: dict = {}
    for i in range(0, len(mints), 30):
        chunk = mints[i:i + 30]
        data = await HTTP.get_json(f"{DEX}/tokens/v1/solana/{','.join(chunk)}", "dex")
        wanted = set(chunk)
        for p in data if isinstance(data, list) else []:
            c = Coin.from_pair(p)
            if c and c.mint in wanted:
                merge_best(res, c)
    return res


async def search_same_name(src: Coin) -> list:
    """يبحث عن عملات سولانا بنفس الرمز أو الاسم."""
    data = await HTTP.get_json(f"{DEX}/latest/dex/search", "dex", params={"q": src.symbol})
    found: dict = {}
    sk, nk = norm(src.symbol), norm(src.name)
    for p in (data or {}).get("pairs") or []:
        c = Coin.from_pair(p)
        if c and (norm(c.symbol) == sk or (nk and norm(c.name) == nk)):
            merge_best(found, c)
    return list(found.values())


def cluster_twins(coins: dict) -> list:
    """تجميع حسب: الرمز / الاسم / رابط الصورة. يُرجع مجموعات فيها عقدان مختلفان أو أكثر."""
    keys: dict = {}
    for c in coins.values():
        for k in (norm(c.symbol), norm(c.name), c.image):
            if k and len(k) >= 2:
                keys.setdefault(k, {})[c.mint] = c
    seen, groups = set(), []
    for members in keys.values():
        if len(members) < 2:
            continue
        sig = frozenset(members)
        if sig in seen:
            continue
        seen.add(sig)
        groups.append(sorted(members.values(), key=lambda x: x.vol_h24, reverse=True))
    return groups


# ════════════════════════════════════════════════════════════════
# 4) الفلترة والأمان
# ════════════════════════════════════════════════════════════════
def basic_filters(c: Coin) -> Optional[str]:
    """يُرجع سبب الرفض أو None إن اجتاز الفلاتر."""
    if c.price <= 0:
        return "لا يوجد سعر"
    if c.liq < MIN_LIQ:
        return f"سيولة ضعيفة ${c.liq:,.0f}"
    if c.mcap < MIN_MCAP:
        return f"ماركت كاب صغير ${c.mcap:,.0f}"
    if c.vol_h1 < MIN_VOL_H1:
        return f"فوليوم ساعة ضعيف ${c.vol_h1:,.0f}"
    if c.mcap > 0 and c.liq / c.mcap < MIN_LIQ_MCAP_RATIO:
        return "سيولة هشة مقارنة بالماركت كاب"
    if c.age_min < MIN_AGE_MIN:
        return "جديدة جدا"
    if c.ch_h1 > MAX_H1_PUMP:
        return f"متأخرة (+{c.ch_h1:.0f}% بساعة)"
    if max(c.ch_h6, c.ch_h24) >= 300 and c.accel < 0.3:
        return "فوليوم منهار بعد قمة كبيرة"
    return None


_rug_cache: dict = {}


async def rugcheck(mint: str) -> Optional[dict]:
    hit = _rug_cache.get(mint)
    if hit and time.time() - hit[0] < 600:
        return hit[1]
    data = await HTTP.get_json(f"{RUG}/tokens/{mint}/report/summary", "rug")
    if not isinstance(data, dict):
        return None
    risks = data.get("risks") or []
    score = data.get("score_normalised")
    if score is None:
        score = data.get("score")
    out = {
        "score": num(score) if score is not None else None,
        "dangers": [r.get("name", "?") for r in risks if str(r.get("level")).lower() == "danger"],
        "warns": [r.get("name", "?") for r in risks if str(r.get("level")).lower() == "warn"],
    }
    _rug_cache[mint] = (time.time(), out)
    return out


def rug_reject(rug: Optional[dict]) -> Optional[str]:
    if rug is None:
        return "تعذر فحص RugCheck" if REQUIRE_RUGCHECK else None
    if rug["dangers"]:
        return "RugCheck خطر: " + ", ".join(rug["dangers"][:3])
    if rug["score"] is not None and rug["score"] > MAX_RUG_SCORE:
        return f"RugCheck score مرتفع ({rug['score']:.0f})"
    return None


def risk_level(c: Coin, rug: Optional[dict]) -> str:
    pts = 0
    if rug:
        s = rug["score"]
        if s is not None:
            pts += 2 if s >= MAX_RUG_SCORE * 0.7 else 1 if s >= MAX_RUG_SCORE * 0.4 else 0
        pts += min(len(rug["warns"]), 3)
    else:
        pts += 2
    if c.mcap and c.liq / c.mcap < 0.08:
        pts += 1
    if c.age_min < 60:
        pts += 1
    if c.mcap < 100_000:
        pts += 1
    return "منخفض 🟢" if pts <= 2 else "متوسط 🟡" if pts <= 4 else "مرتفع 🔴"


# ════════════════════════════════════════════════════════════════
# 5) رصد التبديل / الزخم
# ════════════════════════════════════════════════════════════════
def leader_cooling(c: Coin) -> tuple:
    """العملة الأولى: صعدت سابقا والآن تتباطأ/تُفرَّغ (شرطان على الأقل)."""
    if max(c.ch_h6, c.ch_h24) < LEADER_MIN_PUMP:
        return False, []
    r = []
    if c.ch_m5 <= LEADER_M5_DROP:
        r.append(f"هبوط 5د {c.ch_m5:+.1f}%")
    if c.ch_h1 <= LEADER_H1_DROP:
        r.append(f"هبوط ساعة {c.ch_h1:+.1f}%")
    if c.vol_h1 > 0 and c.accel < 0.6:
        r.append("تراجع الفوليوم")
    if c.sells_m5 > c.buys_m5 * 1.2 and c.sells_m5 >= 8:
        r.append("ضغط بيع")
    return len(r) >= 2, r


def twin_momentum(c: Coin) -> tuple:
    """العملة التوأم: بداية زخم + فوليوم متسارع + ضغط شراء."""
    why = []
    if c.buys_m5 + c.sells_m5 < TWIN_MIN_TXNS_M5:
        why.append("نشاط 5د قليل")
    if c.ch_m5 < TWIN_MIN_M5:
        why.append(f"زخم سعري ضعيف {c.ch_m5:+.1f}%")
    if c.accel < TWIN_MIN_ACCEL:
        why.append(f"فوليوم غير متسارع x{c.accel:.1f}")
    if c.buy_ratio < TWIN_MIN_BUY_RATIO:
        why.append(f"ضغط شراء {c.buy_ratio * 100:.0f}%")
    return (not why), why


# ════════════════════════════════════════════════════════════════
# 6) الحالة + التنبيه + المتابعة
# ════════════════════════════════════════════════════════════════
class State:
    def __init__(self):
        self.enabled = AUTO_START
        self.cooldown: dict = {}   # mint -> ts
        self.logged: dict = {}     # mint -> ts (منع تكرار الـ logs)
        self.monitored: dict = {}  # mint -> dict
        self.alerts_sent = 0
        self.scans = 0
        self.errors = 0
        self.last_scan_ts = 0.0
        self.last_scan_info = "-"
        self.scan_lock = asyncio.Lock()

    def in_cooldown(self, mint) -> bool:
        return time.time() - self.cooldown.get(mint, 0) < COOLDOWN_MIN * 60

    def should_log(self, mint) -> bool:
        if time.time() - self.logged.get(mint, 0) < COOLDOWN_MIN * 60:
            return False
        self.logged[mint] = time.time()
        return True

    def cleanup(self):
        lim = time.time() - COOLDOWN_MIN * 60
        self.cooldown = {k: v for k, v in self.cooldown.items() if v > lim}
        self.logged = {k: v for k, v in self.logged.items() if v > lim}

    def save(self):
        try:
            tmp = STATE_FILE + ".tmp"
            with open(tmp, "w") as fh:
                json.dump({"enabled": self.enabled, "cooldown": self.cooldown,
                           "monitored": self.monitored}, fh)
            os.replace(tmp, STATE_FILE)
        except OSError as e:
            log.warning("تعذر حفظ الحالة: %s", e)

    def load(self):
        try:
            with open(STATE_FILE) as fh:
                d = json.load(fh)
            self.enabled = d.get("enabled", self.enabled)
            self.cooldown = d.get("cooldown", {})
            self.monitored = d.get("monitored", {})
        except (OSError, ValueError):
            pass


STATE = State()


def fmt_usd(x: float) -> str:
    for lim, s in ((1e9, "B"), (1e6, "M"), (1e3, "K")):
        if x >= lim:
            return f"${x / lim:.2f}{s}"
    return f"${x:,.0f}"


def fmt_price(p: float) -> str:
    return f"${p:,.4f}" if p >= 1 else "$" + f"{p:.10f}".rstrip("0")


async def send(app: Application, text: str) -> bool:
    if not CHAT_ID:
        return False
    for _ in range(3):
        try:
            await app.bot.send_message(
                chat_id=CHAT_ID, text=text, parse_mode=ParseMode.HTML,
                link_preview_options=LinkPreviewOptions(is_disabled=True))
            return True
        except RetryAfter as e:
            await asyncio.sleep(e.retry_after + 1)
        except (TimedOut, NetworkError):
            await asyncio.sleep(2)
        except TelegramError as e:
            log.error("فشل إرسال تيليغرام: %s", e)
            return False
    return False


def build_alert(twin: Coin, leader: Coin, cool_why: list, rug: Optional[dict], risk: str) -> str:
    p = twin.price
    tp1, tp2, sl = p * (1 + TP1_PCT / 100), p * (1 + TP2_PCT / 100), p * (1 - SL_PCT / 100)
    rug_line = "غير متاح"
    if rug:
        sc = f"{rug['score']:.0f}" if rug["score"] is not None else "?"
        rug_line = f"score {sc} | تحذيرات: {len(rug['warns'])} | خطر: {len(rug['dangers'])}"
    return (
        f"🚨 <b>تنبيه عملة توأم</b>\n\n"
        f"<b>{escape(twin.name)}</b> (${escape(twin.symbol)})\n"
        f"📋 CA (اضغط للنسخ):\n<code>{twin.mint}</code>\n\n"
        f"💰 السعر: {fmt_price(p)}\n"
        f"💧 السيولة: {fmt_usd(twin.liq)}   📊 MC: {fmt_usd(twin.mcap)}\n"
        f"📈 التغير: 5د {twin.ch_m5:+.1f}% | 1س {twin.ch_h1:+.1f}% | 6س {twin.ch_h6:+.1f}%\n"
        f"🔊 فوليوم 1س: {fmt_usd(twin.vol_h1)} (تسارع x{twin.accel:.1f})\n"
        f"🟢 نسبة الشراء 5د: {twin.buy_ratio * 100:.0f}% ({twin.buys_m5}/{twin.sells_m5})\n"
        f"🛡 RugCheck: {rug_line}\n"
        f"⚠️ المخاطرة: <b>{risk}</b>\n\n"
        f"🔁 <b>العملة الأولى (للمقارنة)</b>\n"
        f"{escape(leader.name)} (${escape(leader.symbol)}) | MC {fmt_usd(leader.mcap)}\n"
        f"6س {leader.ch_h6:+.0f}% | 24س {leader.ch_h24:+.0f}% | 5د {leader.ch_m5:+.1f}% | 1س {leader.ch_h1:+.1f}%\n"
        f"سبب التباطؤ: {escape(' + '.join(cool_why))}\n"
        f"<code>{leader.mint}</code>\n\n"
        f"🎯 <b>مستويات استرشادية</b>\n"
        f"هدف 1 (+{TP1_PCT:.0f}%): {fmt_price(tp1)}\n"
        f"هدف 2 (+{TP2_PCT:.0f}%): {fmt_price(tp2)}\n"
        f"وقف خسارة (-{SL_PCT:.0f}%): {fmt_price(sl)}\n"
        f"🔔 سأنبهك عند هبوط السيولة {LIQ_DROP_ALERT:.0f}%+ أو وصول المستويات.\n\n"
        f"🔗 <a href=\"{twin.url}\">DexScreener</a> | "
        f"<a href=\"https://rugcheck.xyz/tokens/{twin.mint}\">RugCheck</a> | "
        f"<a href=\"https://solscan.io/token/{twin.mint}\">Solscan</a>\n"
        f"<i>تنبيه إرشادي فقط - القرار والمخاطرة عليك.</i>"
    )


async def check_monitored(app: Application, coins: dict):
    now = time.time()
    for mint, m in list(STATE.monitored.items()):
        if now - m["ts"] > MONITOR_MIN * 60:
            STATE.monitored.pop(mint, None)
            continue
        c = coins.get(mint)
        if not c or c.price <= 0:
            continue
        tag = f"<b>{escape(m['symbol'])}</b>"
        msgs, drop = [], False
        if not m.get("liq") and m["liq0"] > 0 and c.liq <= m["liq0"] * (1 - LIQ_DROP_ALERT / 100):
            m["liq"] = True
            msgs.append(f"🚨 {tag}: هبوط سيولة مفاجئ {fmt_usd(m['liq0'])} ← {fmt_usd(c.liq)} - احتمال سحب سيولة!")
        if not m.get("tp1") and c.price >= m["tp1_p"]:
            m["tp1"] = True
            msgs.append(f"🎯 {tag}: وصل الهدف الأول {fmt_price(c.price)}")
        if not m.get("tp2") and c.price >= m["tp2_p"]:
            m["tp2"] = True
            msgs.append(f"🏁 {tag}: وصل الهدف الثاني {fmt_price(c.price)}")
        if c.price <= m["sl_p"]:
            drop = True
            msgs.append(f"🛑 {tag}: لمس وقف الخسارة {fmt_price(c.price)} - انتهت المتابعة")
        for t in msgs:
            await send(app, t + f"\n<code>{mint}</code>")
        if drop:
            STATE.monitored.pop(mint, None)


async def run_scan(app: Application) -> str:
    async with STATE.scan_lock:
        t0 = time.time()
        STATE.cleanup()
        mints = await fetch_trending_mints()
        all_mints = list(dict.fromkeys(mints + list(STATE.monitored)))
        coins = await fetch_coins(all_mints)

        await check_monitored(app, coins)

        # بحث موجّه عن توائم للعملات المرشحة (قائد متباطئ أو توأم متحرك)
        cands = [c for c in coins.values()
                 if max(c.ch_h6, c.ch_h24) >= LEADER_MIN_PUMP or c.ch_m5 >= TWIN_MIN_M5]
        cands.sort(key=lambda c: c.vol_h1, reverse=True)
        for src in cands[:SEARCH_LIMIT]:
            for c in await search_same_name(src):
                merge_best(coins, c)

        groups = cluster_twins(coins)
        opportunities, evaluated = [], set()

        for members in groups:
            leader = members[0]
            cooling, cool_why = leader_cooling(leader)
            if not cooling:
                continue
            for twin in members[1:]:
                if twin.mint in evaluated or STATE.in_cooldown(twin.mint):
                    continue
                evaluated.add(twin.mint)
                reason = None
                ok, why = twin_momentum(twin)
                if not ok:
                    reason = "؛ ".join(why)
                else:
                    reason = basic_filters(twin)
                if reason:
                    if STATE.should_log(twin.mint):
                        log.info("رفض %s: %s", twin.symbol, reason)
                    continue
                rug = await rugcheck(twin.mint)
                reason = rug_reject(rug)
                if reason:
                    if STATE.should_log(twin.mint):
                        log.info("رفض %s: %s", twin.symbol, reason)
                    continue
                score = twin.accel * twin.buy_ratio * (1 + max(twin.ch_m5, 0) / 100)
                opportunities.append((score, twin, leader, cool_why, rug))

        opportunities.sort(key=lambda x: x[0], reverse=True)
        sent = 0
        for _, twin, leader, cool_why, rug in opportunities[:MAX_ALERTS_PER_SCAN]:
            text = build_alert(twin, leader, cool_why, rug, risk_level(twin, rug))
            if await send(app, text):
                sent += 1
                STATE.alerts_sent += 1
                STATE.cooldown[twin.mint] = time.time()
                STATE.monitored[twin.mint] = {
                    "symbol": twin.symbol, "ts": time.time(), "liq0": twin.liq,
                    "tp1_p": twin.price * (1 + TP1_PCT / 100),
                    "tp2_p": twin.price * (1 + TP2_PCT / 100),
                    "sl_p": twin.price * (1 - SL_PCT / 100),
                }
                log.info("تنبيه: %s %s", twin.symbol, twin.mint)

        STATE.scans += 1
        STATE.last_scan_ts = time.time()
        STATE.last_scan_info = (f"عملات {len(coins)} | مجموعات توائم {len(groups)} | "
                                f"فرص {len(opportunities)} | تنبيهات {sent} | {time.time() - t0:.1f}s")
        STATE.save()
        return STATE.last_scan_info


async def scanner_loop(app: Application):
    while True:
        try:
            if STATE.enabled and CHAT_ID:
                await run_scan(app)
        except asyncio.CancelledError:
            raise
        except Exception:
            STATE.errors += 1
            log.exception("خطأ في دورة الفحص (سيستمر البوت)")
        await asyncio.sleep(SCAN_INTERVAL)


# ════════════════════════════════════════════════════════════════
# 7) أوامر تيليغرام + Health + التشغيل
# ════════════════════════════════════════════════════════════════
def authorized(update: Update) -> bool:
    return bool(CHAT_ID) and update.effective_chat and update.effective_chat.id == CHAT_ID


async def cmd_start(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    if not CHAT_ID:
        await update.message.reply_text(
            f"Chat ID الخاص بك: {update.effective_chat.id}\n"
            "ضعه في متغير البيئة TELEGRAM_CHAT_ID ثم أعد تشغيل الخدمة.")
        return
    if not authorized(update):
        return
    STATE.enabled = True
    STATE.save()
    await update.message.reply_text(
        "✅ تم تشغيل المراقبة (تنبيهات فقط، لا تنفيذ صفقات).\n"
        "/status الحالة\n/scan_now فحص فوري\n/stop إيقاف مؤقت")


async def cmd_stop(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    if not authorized(update):
        return
    STATE.enabled = False
    STATE.save()
    await update.message.reply_text("⏸ تم إيقاف المراقبة. /start لإعادة التشغيل.")


async def cmd_status(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    if not authorized(update):
        return
    ago = f"{time.time() - STATE.last_scan_ts:.0f}s" if STATE.last_scan_ts else "-"
    await update.message.reply_text(
        f"الحالة: {'🟢 تعمل' if STATE.enabled else '🔴 متوقفة'}\n"
        f"آخر فحص: قبل {ago}\n{STATE.last_scan_info}\n"
        f"إجمالي الفحوصات: {STATE.scans} | التنبيهات: {STATE.alerts_sent} | الأخطاء: {STATE.errors}\n"
        f"قيد المتابعة: {len(STATE.monitored)} | في التهدئة: {len(STATE.cooldown)}")


async def cmd_scan_now(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    if not authorized(update):
        return
    if STATE.scan_lock.locked():
        await update.message.reply_text("⏳ هناك فحص جارٍ الآن.")
        return
    await update.message.reply_text("🔎 جارٍ الفحص...")
    try:
        info = await run_scan(ctx.application)
        await update.message.reply_text(f"✔️ انتهى: {info}")
    except Exception as e:
        STATE.errors += 1
        log.exception("scan_now")
        await update.message.reply_text(f"⚠️ خطأ: {e}")


async def on_error(update, ctx: ContextTypes.DEFAULT_TYPE):
    STATE.errors += 1
    log.error("خطأ تيليغرام: %s", ctx.error)


_health_runner: Optional[web.AppRunner] = None


async def start_health():
    global _health_runner

    async def health(_):
        return web.json_response({"ok": True, "enabled": STATE.enabled, "scans": STATE.scans,
                                  "alerts": STATE.alerts_sent})

    w = web.Application()
    w.router.add_get("/", health)
    w.router.add_get("/health", health)
    _health_runner = web.AppRunner(w)
    await _health_runner.setup()
    await web.TCPSite(_health_runner, "0.0.0.0", PORT).start()
    log.info("Health server على المنفذ %s", PORT)


async def post_init(app: Application):
    await HTTP.start()
    STATE.load()
    await start_health()
    app.bot_data["task"] = asyncio.create_task(scanner_loop(app))
    if CHAT_ID:
        await send(app, "🤖 البوت يعمل الآن. /status للحالة.")


async def post_shutdown(app: Application):
    task = app.bot_data.get("task")
    if task:
        task.cancel()
    STATE.save()
    await HTTP.close()
    if _health_runner:
        await _health_runner.cleanup()


async def main_async():
    app = Application.builder().token(TOKEN).build()
    app.add_handler(CommandHandler("start", cmd_start))
    app.add_handler(CommandHandler("stop", cmd_stop))
    app.add_handler(CommandHandler("status", cmd_status))
    app.add_handler(CommandHandler("scan_now", cmd_scan_now))
    app.add_error_handler(on_error)

    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, stop.set)
        except NotImplementedError:
            pass

    await app.initialize()
    await post_init(app)
    await app.start()
    await app.updater.start_polling(drop_pending_updates=True)
    log.info("البوت يعمل.")
    await stop.wait()
    await app.updater.stop()
    await app.stop()
    await post_shutdown(app)
    await app.shutdown()


def main():
    if not TOKEN:
        sys.exit("ضع TELEGRAM_BOT_TOKEN في متغيرات البيئة.")
    asyncio.run(main_async())


if __name__ == "__main__":
    main()
