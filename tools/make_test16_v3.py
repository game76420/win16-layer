#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""產生 Win16 轉換層第三輪測試程式 test16v3.exe + guest DLL TESTDLL.DLL。

不用微軟原版檔案：手寫 x86-16 機器碼 + NE 資源段（圖示/游標）。
TESTDLL.DLL 匯出：WEP（ordinal 1）、AddNumbers（2）、ShowDllMessage（3），
LibEntry 為 DLL 入口。主程式行為：
- LoadLibrary("TESTDLL.DLL")、GetProcAddress 以名稱取 AddNumbers 並呼叫
  AddNumbers(20, 22) 驗證 = 42、以 ordinal 3 取 ShowDllMessage
  （點視窗左鍵時呼叫，DLL 內 MessageBox）
- 剪貼簿：GlobalAlloc 寫文字 -> SetClipboardData(CF_TEXT) ->
  GetClipboardData 讀回
- atom：AddAtom/FindAtom/GetAtomName；INI：WriteProfileString/
  GetProfileString（WIN.INI 對映 exe 目錄）
- LoadIcon 資源圖示（類別圖示 + WM_PAINT DrawIcon）、LoadCursor/SetCursor
- CreateFont 大字 TextOut、DrawText

用法：python make_test16_v3.py [輸出目錄]
"""
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from make_test16_v2 import Asm2  # noqa: E402


class Asm3(Asm2):
    def __init__(self):
        super().__init__()
        self.extra_relocs = []  # (pos, type, flags, seg_or_mod, off_or_nameoff)

    def mov_mem_dx(self, addr):
        self.emit(0x89, 0x16); self.imm16(addr)

    def call_far_mem(self, addr):
        self.emit(0xFF, 0x1E); self.imm16(addr)

    def push_dx(self):
        self.emit(0x52)

    def mov_ax_bp_disp(self, disp):
        self.emit(0x8B, 0x46, disp & 0xFF)

    def add_ax_bp_disp(self, disp):
        self.emit(0x03, 0x46, disp & 0xFF)

    def mov_ds_ax(self):
        self.emit(0x8E, 0xD8)

    def push_es(self):
        self.emit(0x06)

    def pop_es(self):
        self.emit(0x07)

    def mov_ax_seg_imm(self, seg_num):
        # mov ax, seg（relocation type=2 selector only, internal）
        self.emit(0xB8)
        self.extra_relocs.append((len(self.code), 2, 0, seg_num, 0))
        self.imm16(0xFFFF)


# ---------------------------------------------------------------------------
# TESTDLL.DLL
# ---------------------------------------------------------------------------
DLL_MSG = '這是 guest DLL 的 ShowDllMessage'.encode('big5')
DLL_TITLE = 'TESTDLL'.encode('big5')
DLL_MSG_OFF = 0x0000
DLL_TITLE_OFF = 0x0080


def build_dll_code():
    a = Asm3()
    a.label('libentry')            # LibEntry(hInst, wDataSeg, wHeap, cmdline)
    a.mov_ax_imm(1)
    a.retf(10)
    a.label('wep')                 # WEP(bSystemExit)
    a.xor_ax_ax()
    a.retf(2)
    a.label('addnumbers')          # AddNumbers(a, b)
    a.push_bp(); a.mov_bp_sp()
    a.mov_ax_bp_disp(8)
    a.add_ax_bp_disp(6)
    a.pop_bp(); a.retf(4)
    a.label('showmsg')             # ShowDllMessage(hwnd)
    a.push_bp(); a.mov_bp_sp()
    a.emit(0x1E)                   # push ds
    a.mov_ax_seg_imm(2)            # mov ax, seg data
    a.mov_ds_ax()
    a.push_bp_disp(6)              # hwnd
    a.push_ds(); a.push_imm(DLL_MSG_OFF)
    a.push_ds(); a.push_imm(DLL_TITLE_OFF)
    a.push_imm(0)
    a.call_import('USER', 'MessageBox')
    a.emit(0x1F)                   # pop ds
    a.pop_bp(); a.retf(2)
    return a.finish(), a


def build_dll_data():
    data = bytearray(0x0200)
    data[DLL_MSG_OFF:DLL_MSG_OFF + len(DLL_MSG)] = DLL_MSG
    data[DLL_TITLE_OFF:DLL_TITLE_OFF + len(DLL_TITLE)] = DLL_TITLE
    return bytes(data)


# ---------------------------------------------------------------------------
# test16v3.exe
# ---------------------------------------------------------------------------
WC_OFF = 0x0000
MSG_OFF = 0x0020
PS_OFF = 0x0040
HWND_OFF = 0x0060
HINST_OFF = 0x0064
HDC_OFF = 0x0066
HDLL_OFF = 0x0068
ADDPTR_OFF = 0x006A        # far ptr (off, sel)
SHOWPTR_OFF = 0x006E
RESULT_OFF = 0x0072
HICON_OFF = 0x0074
HCURSOR_OFF = 0x0076
CLIPH_OFF = 0x0078
CLIPH2_OFF = 0x007A
ATOM_OFF = 0x007C
FONT_OFF = 0x007E
OLDFONT_OFF = 0x0080
LEN_OFF = 0x0082
RECT_OFF = 0x0090          # RECT16
CLIPBUF_OFF = 0x00A0       # 128 bytes
ATOMBUF_OFF = 0x0120       # 64 bytes
PROFBUF_OFF = 0x0160       # 64 bytes
TITLE_OFF = 0x01C0
CLASS_OFF = 0x0200
DLLNAME_OFF = 0x0220
ADDNAME_OFF = 0x0240
CLIPTEXT_OFF = 0x0260
ATOMSTR_OFF = 0x02C0
SECTION_OFF = 0x02E0
KEY_OFF = 0x0300
VALUE_OFF = 0x0320
DEFAULT_OFF = 0x0340
BIGTEXT_OFF = 0x0360
LINE1_OFF = 0x03C0
CLIPLABEL_OFF = 0x0400
PROFLABEL_OFF = 0x0440
DRAWTEXT_OFF = 0x0480
FACE_OFF = 0x04E0
DATA_LEN = 0x0600
DATA_ALLOC = 0x8000

TITLE = 'Win16 轉換層測試 v3'.encode('big5')
CLASSNAME = b'Test16V3Class'
DLLNAME = b'TESTDLL.DLL'
ADDNAME = b'AddNumbers'
CLIPTEXT = '剪貼簿往返測試 ClipOK'.encode('big5')
ATOMSTR = b'Win16LayerAtom'
SECTION = b'Win16Layer'
KEY = b'TestV3'
VALUE = 'INI 讀寫 OK'.encode('big5')
DEFAULT = b'(none)'
BIGTEXT = '第三輪：DLL＋剪貼簿＋圖示＋字型'.encode('big5')
LINE1 = 'AddNumbers(20, 22) = 42（guest DLL）'.encode('big5')
CLIPLABEL = '剪貼簿讀回：'.encode('big5')
PROFLABEL = 'INI 讀回：'.encode('big5')
DRAWTEXT = 'DrawText：點視窗左鍵呼叫 DLL 的 ShowDllMessage'.encode('big5')
FACE = b'Arial'


def build_exe_code():
    a = Asm3()
    a.label('entry')
    a.push_imm(0); a.push_imm(0)
    a.call_import('KERNEL', 'GetModuleHandle')
    a.mov_mem_ax(HINST_OFF)
    a.mov_mem_ax(WC_OFF + 10)
    # hDll = LoadLibrary("TESTDLL.DLL")
    a.push_ds(); a.push_imm(DLLNAME_OFF)
    a.call_import('KERNEL', 'LoadLibrary')
    a.mov_mem_ax(HDLL_OFF)
    a.cmp_ax_imm(32)
    a.emit(0x72, 0x03)             # jb +3（跳過 jmp exit）
    a.jmp('loadok')
    a.jmp('exit')
    a.label('loadok')
    # AddNumbers = GetProcAddress(hDll, "AddNumbers")
    a.push_mem(HDLL_OFF)
    a.push_ds(); a.push_imm(ADDNAME_OFF)
    a.call_import('KERNEL', 'GetProcAddress')
    a.mov_mem_ax(ADDPTR_OFF)
    a.mov_mem_dx(ADDPTR_OFF + 2)
    a.test_ax_ax(); a.je('exit')
    # ShowDllMessage = GetProcAddress(hDll, MAKEINTRESOURCE(3))
    a.push_mem(HDLL_OFF)
    a.push_imm(0); a.push_imm(3)
    a.call_import('KERNEL', 'GetProcAddress')
    a.mov_mem_ax(SHOWPTR_OFF)
    a.mov_mem_dx(SHOWPTR_OFF + 2)
    a.test_ax_ax(); a.je('exit')
    # result = AddNumbers(20, 22)
    a.push_imm(20); a.push_imm(22)
    a.call_far_mem(ADDPTR_OFF)
    a.mov_mem_ax(RESULT_OFF)
    a.cmp_ax_imm(42); a.jne('exit')
    # hIcon = LoadIcon(hInst, MAKEINTRESOURCE(1))
    a.push_mem(HINST_OFF)
    a.push_imm(0); a.push_imm(1)
    a.call_import('USER', 'LoadIcon')
    a.mov_mem_ax(HICON_OFF)
    a.mov_mem_ax(WC_OFF + 12)      # wc.hIcon
    a.test_ax_ax(); a.je('exit')
    # RegisterClass / CreateWindow
    a.push_ds(); a.push_imm(WC_OFF)
    a.call_import('USER', 'RegisterClass')
    a.test_ax_ax(); a.je('exit')
    a.push_ds(); a.push_imm(CLASS_OFF)
    a.push_ds(); a.push_imm(TITLE_OFF)
    a.push_imm32(0x10CF0000)
    a.push_imm(100); a.push_imm(60); a.push_imm(600); a.push_imm(380)
    a.push_imm(0); a.push_imm(0)
    a.push_mem(HINST_OFF)
    a.push_imm(0); a.push_imm(0)
    a.call_import('USER', 'CreateWindow')
    a.mov_mem_ax(HWND_OFF)
    a.test_ax_ax(); a.je('exit')
    # --- 剪貼簿寫入 ---
    a.push_imm(0x0042); a.push_imm32(128)
    a.call_import('KERNEL', 'GlobalAlloc')
    a.mov_mem_ax(CLIPH_OFF)
    a.test_ax_ax(); a.je('exit')
    a.push_mem(CLIPH_OFF)
    a.call_import('KERNEL', 'GlobalLock')     # DX:AX
    a.push_dx(); a.push_ax()                  # dest far
    a.push_ds(); a.push_imm(CLIPTEXT_OFF)     # src far
    a.call_import('KERNEL', 'lstrcpy')
    a.push_mem(CLIPH_OFF)
    a.call_import('KERNEL', 'GlobalUnlock')
    a.push_imm(0)
    a.call_import('USER', 'OpenClipboard')
    a.test_ax_ax(); a.je('exit')
    a.call_import('USER', 'EmptyClipboard')
    a.push_imm(1); a.push_mem(CLIPH_OFF)
    a.call_import('USER', 'SetClipboardData')
    a.call_import('USER', 'CloseClipboard')
    # --- 剪貼簿讀回 ---
    a.push_imm(0)
    a.call_import('USER', 'OpenClipboard')
    a.test_ax_ax(); a.je('exit')
    a.push_imm(1)
    a.call_import('USER', 'IsClipboardFormatAvailable')
    a.test_ax_ax(); a.je('exit')
    a.push_imm(1)
    a.call_import('USER', 'GetClipboardData')
    a.mov_mem_ax(CLIPH2_OFF)
    a.test_ax_ax(); a.je('exit')
    a.push_mem(CLIPH2_OFF)
    a.call_import('KERNEL', 'GlobalLock')
    a.push_ds(); a.push_imm(CLIPBUF_OFF)      # dest
    a.push_dx(); a.push_ax()                  # src
    a.call_import('KERNEL', 'lstrcpy')
    a.push_mem(CLIPH2_OFF)
    a.call_import('KERNEL', 'GlobalUnlock')
    a.call_import('USER', 'CloseClipboard')
    # --- atom ---
    a.push_ds(); a.push_imm(ATOMSTR_OFF)
    a.call_import('KERNEL', 'AddAtom')
    a.mov_mem_ax(ATOM_OFF)
    a.test_ax_ax(); a.je('exit')
    a.push_ds(); a.push_imm(ATOMSTR_OFF)
    a.call_import('KERNEL', 'FindAtom')
    a.emit(0x3B, 0x06); a.imm16(ATOM_OFF)     # cmp ax, [ATOM_OFF]
    a.jne('exit')
    a.push_mem(ATOM_OFF)
    a.push_ds(); a.push_imm(ATOMBUF_OFF)
    a.push_imm(64)
    a.call_import('KERNEL', 'GetAtomName')
    # --- INI ---
    a.push_ds(); a.push_imm(SECTION_OFF)
    a.push_ds(); a.push_imm(KEY_OFF)
    a.push_ds(); a.push_imm(VALUE_OFF)
    a.call_import('KERNEL', 'WriteProfileString')
    a.push_ds(); a.push_imm(SECTION_OFF)
    a.push_ds(); a.push_imm(KEY_OFF)
    a.push_ds(); a.push_imm(DEFAULT_OFF)
    a.push_ds(); a.push_imm(PROFBUF_OFF)
    a.push_imm(64)
    a.call_import('KERNEL', 'GetProfileString')
    # --- 游標 ---
    a.push_mem(HINST_OFF)
    a.push_imm(0); a.push_imm(1)
    a.call_import('USER', 'LoadCursor')
    a.mov_mem_ax(HCURSOR_OFF)
    a.push_mem(HCURSOR_OFF)
    a.call_import('USER', 'SetCursor')
    # Show / Update / 訊息迴圈
    a.push_mem(HWND_OFF); a.push_imm(1)
    a.call_import('USER', 'ShowWindow')
    a.push_mem(HWND_OFF)
    a.call_import('USER', 'UpdateWindow')
    a.label('msgloop')
    a.push_ds(); a.push_imm(MSG_OFF)
    a.push_imm(0); a.push_imm(0); a.push_imm(0)
    a.call_import('USER', 'GetMessage')
    a.cmp_ax_imm(0); a.je('exit')
    a.cmp_ax_imm(0xFFFF); a.je('exit')
    a.push_ds(); a.push_imm(MSG_OFF)
    a.call_import('USER', 'TranslateMessage')
    a.push_ds(); a.push_imm(MSG_OFF)
    a.call_import('USER', 'DispatchMessage')
    a.jmp('msgloop')
    a.label('exit')
    a.push_mem(HDLL_OFF)
    a.call_import('KERNEL', 'FreeLibrary')
    a.xor_ax_ax()
    a.retf(10)

    # ---- WndProc ----
    a.label('wndproc')
    a.push_bp(); a.mov_bp_sp()
    a.cmp_bp_disp_imm(12, 0x000F); a.je('paint')
    a.cmp_bp_disp_imm(12, 0x0002); a.je('destroy')
    a.cmp_bp_disp_imm(12, 0x0201); a.je('lbutton')   # WM_LBUTTONDOWN
    a.push_bp_disp(14); a.push_bp_disp(12); a.push_bp_disp(10)
    a.push_bp_disp(8); a.push_bp_disp(6)
    a.call_import('USER', 'DefWindowProc')
    a.pop_bp(); a.retf(10)
    a.label('destroy')
    a.push_imm(0)
    a.call_import('USER', 'PostQuitMessage')
    a.xor_ax_ax()
    a.pop_bp(); a.retf(10)
    a.label('lbutton')
    a.push_bp_disp(14)
    a.call_far_mem(SHOWPTR_OFF)      # ShowDllMessage(hwnd)
    a.xor_ax_ax()
    a.pop_bp(); a.retf(10)
    a.label('paint')
    a.push_bp_disp(14)
    a.push_ds(); a.push_imm(PS_OFF)
    a.call_import('USER', 'BeginPaint')
    a.mov_mem_ax(HDC_OFF)
    # DrawIcon(hdc, 24, 24, hIcon)
    a.push_mem(HDC_OFF); a.push_imm(24); a.push_imm(24)
    a.push_mem(HICON_OFF)
    a.call_import('USER', 'DrawIcon')
    # font = CreateFont(-30, 0,0,0, 700, 0,0,0, 0,0,0,0,0, "Arial")
    a.push_imm(0xFFE2)
    for _ in range(3):
        a.push_imm(0)
    a.push_imm(700)
    for _ in range(8):
        a.push_imm(0)
    a.push_ds(); a.push_imm(FACE_OFF)
    a.call_import('GDI', 'CreateFont')
    a.mov_mem_ax(FONT_OFF)
    a.push_mem(HDC_OFF); a.push_mem(FONT_OFF)
    a.call_import('GDI', 'SelectObject')
    a.mov_mem_ax(OLDFONT_OFF)
    # SetTextColor(hdc, RGB(0,0,255))
    a.push_mem(HDC_OFF); a.push_imm32(0x00FF0000)
    a.call_import('GDI', 'SetTextColor')
    # TextOut 大字
    a.push_mem(HDC_OFF); a.push_imm(70); a.push_imm(28)
    a.push_ds(); a.push_imm(BIGTEXT_OFF)
    a.push_imm(len(BIGTEXT))
    a.call_import('GDI', 'TextOut')
    # 還原字型
    a.push_mem(HDC_OFF); a.push_mem(OLDFONT_OFF)
    a.call_import('GDI', 'SelectObject')
    a.push_mem(FONT_OFF)
    a.call_import('GDI', 'DeleteObject')
    a.push_mem(HDC_OFF); a.push_imm32(0)
    a.call_import('GDI', 'SetTextColor')
    # Line1
    a.push_mem(HDC_OFF); a.push_imm(24); a.push_imm(90)
    a.push_ds(); a.push_imm(LINE1_OFF)
    a.push_imm(len(LINE1))
    a.call_import('GDI', 'TextOut')
    # 剪貼簿標籤 + 內容
    a.push_mem(HDC_OFF); a.push_imm(24); a.push_imm(120)
    a.push_ds(); a.push_imm(CLIPLABEL_OFF)
    a.push_imm(len(CLIPLABEL))
    a.call_import('GDI', 'TextOut')
    a.push_ds(); a.push_imm(CLIPBUF_OFF)
    a.call_import('KERNEL', 'lstrlen')
    a.mov_mem_ax(LEN_OFF)
    a.push_mem(HDC_OFF); a.push_imm(150); a.push_imm(120)
    a.push_ds(); a.push_imm(CLIPBUF_OFF)
    a.push_mem(LEN_OFF)
    a.call_import('GDI', 'TextOut')
    # INI 標籤 + 內容
    a.push_mem(HDC_OFF); a.push_imm(24); a.push_imm(150)
    a.push_ds(); a.push_imm(PROFLABEL_OFF)
    a.push_imm(len(PROFLABEL))
    a.call_import('GDI', 'TextOut')
    a.push_ds(); a.push_imm(PROFBUF_OFF)
    a.call_import('KERNEL', 'lstrlen')
    a.mov_mem_ax(LEN_OFF)
    a.push_mem(HDC_OFF); a.push_imm(150); a.push_imm(150)
    a.push_ds(); a.push_imm(PROFBUF_OFF)
    a.push_mem(LEN_OFF)
    a.call_import('GDI', 'TextOut')
    # DrawText(hdc, text, -1, &rect, DT_LEFT|DT_WORDBREAK)
    a.push_mem(HDC_OFF)
    a.push_ds(); a.push_imm(DRAWTEXT_OFF)
    a.push_imm(0xFFFF)
    a.push_ds(); a.push_imm(RECT_OFF)
    a.push_imm(0)  # DT_LEFT
    a.call_import('USER', 'DrawText')
    a.push_bp_disp(14)
    a.push_ds(); a.push_imm(PS_OFF)
    a.call_import('USER', 'EndPaint')
    a.xor_ax_ax()
    a.pop_bp(); a.retf(10)
    return a.finish(), a


def build_exe_data():
    data = bytearray(DATA_LEN)
    struct.pack_into('<H', data, WC_OFF + 0, 0x0003)
    struct.pack_into('<H', data, WC_OFF + 2, 0xFFFF)
    struct.pack_into('<H', data, WC_OFF + 16, 6)   # hbrBackground COLOR_WINDOW+1
    struct.pack_into('<H', data, WC_OFF + 22, 0xFFFF)
    struct.pack_into('<hhhh', data, RECT_OFF, 24, 185, 540, 230)
    for off, blob in [
        (TITLE_OFF, TITLE), (CLASS_OFF, CLASSNAME), (DLLNAME_OFF, DLLNAME),
        (ADDNAME_OFF, ADDNAME), (CLIPTEXT_OFF, CLIPTEXT),
        (ATOMSTR_OFF, ATOMSTR), (SECTION_OFF, SECTION), (KEY_OFF, KEY),
        (VALUE_OFF, VALUE), (DEFAULT_OFF, DEFAULT), (BIGTEXT_OFF, BIGTEXT),
        (LINE1_OFF, LINE1), (CLIPLABEL_OFF, CLIPLABEL),
        (PROFLABEL_OFF, PROFLABEL), (DRAWTEXT_OFF, DRAWTEXT),
        (FACE_OFF, FACE),
    ]:
        data[off:off + len(blob)] = blob
    return bytes(data)


# ---------------------------------------------------------------------------
# 圖示/游標資源
# ---------------------------------------------------------------------------
def icon_dib():
    """32x32 4bpp DIB（XOR+AND）：藍框黃心。"""
    w = h = 32
    palette = [
        (0, 0, 0), (0, 0, 128), (0, 128, 0), (0, 128, 128),
        (128, 0, 0), (128, 0, 128), (128, 128, 0), (192, 192, 192),
        (128, 128, 128), (0, 0, 255), (0, 255, 0), (0, 255, 255),
        (255, 0, 0), (255, 0, 255), (255, 255, 0), (255, 255, 255),
    ]
    xor = bytearray()
    for y in range(h - 1, -1, -1):          # bottom-up
        row = bytearray()
        for x in range(0, w, 2):
            def px(xx):
                if xx < 3 or xx >= w - 3 or y < 3 or y >= h - 3:
                    return 1                # 深藍框
                if 10 <= xx < 22 and 10 <= y < 22:
                    return 14               # 黃心
                return 15                   # 白底
            row.append((px(x) << 4) | px(x + 1))
        xor += row                          # 16 bytes/列（已 4 對齊）
    mask = bytes(4 * h)                     # 全不透明
    hdr = struct.pack('<IiiHHIIiiII', 40, w, h * 2, 1, 4, 0,
                      len(xor) + len(mask), 0, 0, 16, 0)
    pal = b''.join(struct.pack('<BBBB', b, g, r, 0) for r, g, b in palette)
    return hdr + pal + bytes(xor) + mask


def group_icon(icon_len):
    return (struct.pack('<HHH', 0, 1, 1) +
            struct.pack('<BBBBHHIH', 32, 32, 16, 0, 1, 4, icon_len, 1))


def cursor_resource():
    """hotspot + DIB：黑色箭頭三角，mask 透明背景。"""
    w = h = 32
    palette = [(0, 0, 0), (255, 255, 255)] + [(0, 0, 0)] * 14
    xor = bytearray()
    mask = bytearray()
    for y in range(h - 1, -1, -1):
        row = bytearray()
        mrow = bytearray(4)
        for x in range(w):
            inside = x <= y and x < 20 and y < 24
            if x % 2 == 0:
                row.append(0)
            if not inside:
                # XOR 白、mask 1 = 透明
                if x % 2 == 0:
                    row[-1] |= 0x10
                else:
                    row[-1] |= 0x01
                mrow[x // 8] |= 0x80 >> (x % 8)
        xor += row
        mask += mrow
    hdr = struct.pack('<IiiHHIIiiII', 40, w, h * 2, 1, 4, 0,
                      len(xor) + len(mask), 0, 0, 16, 0)
    pal = b''.join(struct.pack('<BBBB', b, g, r, 0) for r, g, b in palette)
    return struct.pack('<HH', 0, 0) + hdr + pal + bytes(xor) + bytes(mask)


# ---------------------------------------------------------------------------
# 通用 NE 組裝
# ---------------------------------------------------------------------------
def build_ne(out_path, code, asm, data, data_relocs, modules, resources,
             module_name, description, entry_off, is_dll, exports,
             resident_exports, data_alloc):
    imp_names = bytearray()
    imp_offsets = {}

    def add_imp_name(s_):
        if s_ in imp_offsets:
            return imp_offsets[s_]
        off = len(imp_names)
        imp_offsets[s_] = off
        imp_names.append(len(s_))
        imp_names.extend(s_.encode('ascii'))
        return off

    for m in modules:
        add_imp_name(m)
    for _, mod, name in asm.imports:
        # 第八輪：名稱以 '#' 開頭表示 by ordinal import（reloc flags=1）
        if not name.startswith('#'):
            add_imp_name(name)

    def reloc_entry(rtype, flags, off, a16, b16):
        return struct.pack('<BBHHH', rtype, flags, off, a16, b16)

    code_relocs = [
        reloc_entry(3, 1, pos, modules.index(mod) + 1, int(name[1:]))
        if name.startswith('#') else
        reloc_entry(3, 2, pos, modules.index(mod) + 1, imp_offsets[name])
        for pos, mod, name in asm.imports
    ] + [reloc_entry(t, f, pos, seg, off)
         for pos, t, f, seg, off in asm.extra_relocs]

    def reloc_block(entries):
        return struct.pack('<H', len(entries)) + b''.join(entries)

    code_block = code + reloc_block(code_relocs)
    data_block = data + reloc_block(data_relocs)

    ALIGN = 4
    dos_stub = bytearray(0x80)
    dos_stub[0:2] = b'MZ'
    struct.pack_into('<H', dos_stub, 0x02, 0x80)
    struct.pack_into('<H', dos_stub, 0x04, 1)
    struct.pack_into('<H', dos_stub, 0x08, 4)
    struct.pack_into('<I', dos_stub, 0x3C, 0x80)
    ne_off = 0x80

    res_tbl_size = 2 + sum(8 + 12 for _ in resources) + 2
    seg_tbl_rel = 0x40
    res_tbl_rel = seg_tbl_rel + 2 * 8
    res_names = bytes([len(module_name)]) + module_name.encode('ascii') + \
        struct.pack('<H', 0)
    for nm, ord_ in resident_exports:
        res_names += bytes([len(nm)]) + nm.encode('ascii') + \
            struct.pack('<H', ord_)
    res_names += b'\x00'
    res_name_rel = res_tbl_rel + res_tbl_size
    mod_ref_rel = res_name_rel + len(res_names)
    imp_name_rel = mod_ref_rel + len(modules) * 2
    entry_tbl_rel = imp_name_rel + len(imp_names)
    if exports:
        entry_tbl = bytes([len(exports), 1])
        for _, _, off in exports:
            entry_tbl += bytes([3]) + struct.pack('<H', off)
        entry_tbl += b'\x00'
    else:
        entry_tbl = bytes([1, 1, 3]) + struct.pack('<H', 0) + b'\x00'
    header_end = ne_off + entry_tbl_rel + len(entry_tbl)

    def align16(n):
        return (n + 15) & ~15

    code_file_off = align16(header_end)
    data_file_off = align16(code_file_off + len(code_block))
    res_file_off = align16(data_file_off + len(data_block))
    res_offsets = []
    cur = res_file_off
    for _, _, blob in resources:
        res_offsets.append(cur)
        cur = align16(cur + len(blob))
    nonres_off = cur
    nonres = bytes([len(description)]) + description.encode('ascii') + \
        struct.pack('<H', 0)
    if is_dll:
        nonres += bytes([3]) + b'WEP' + struct.pack('<H', 1)
    nonres += b'\x00'

    res_tbl = bytearray(struct.pack('<H', 0))
    for (rtype, rid, blob), foff in zip(resources, res_offsets):
        res_tbl += struct.pack('<HHI', 0x8000 | rtype, 1, 0)
        res_tbl += struct.pack('<HHHHI', foff, len(blob), 0x1030,
                               0x8000 | rid, 0)
    res_tbl += struct.pack('<H', 0)
    assert len(res_tbl) == res_tbl_size

    ne = bytearray(0x40)
    ne[0:2] = b'NE'
    ne[2] = 5; ne[3] = 10
    struct.pack_into('<H', ne, 0x04, entry_tbl_rel)
    struct.pack_into('<H', ne, 0x06, len(entry_tbl))
    struct.pack_into('<H', ne, 0x0C, 0x8001 if is_dll else 0)
    struct.pack_into('<H', ne, 0x0E, 2)          # auto data segment
    struct.pack_into('<H', ne, 0x10, 0x0400 if is_dll else 0)  # heap
    struct.pack_into('<H', ne, 0x12, 0 if is_dll else 0x2000)  # stack
    struct.pack_into('<H', ne, 0x14, entry_off)
    struct.pack_into('<H', ne, 0x16, 1)
    struct.pack_into('<H', ne, 0x18, 0 if is_dll else data_alloc - 2)
    struct.pack_into('<H', ne, 0x1A, 0 if is_dll else 2)
    struct.pack_into('<H', ne, 0x1C, 2)
    struct.pack_into('<H', ne, 0x1E, len(modules))
    struct.pack_into('<H', ne, 0x20, len(nonres))
    struct.pack_into('<H', ne, 0x22, seg_tbl_rel)
    struct.pack_into('<H', ne, 0x24, res_tbl_rel)
    struct.pack_into('<H', ne, 0x26, res_name_rel)
    struct.pack_into('<H', ne, 0x28, mod_ref_rel)
    struct.pack_into('<H', ne, 0x2A, imp_name_rel)
    struct.pack_into('<I', ne, 0x2C, nonres_off)
    struct.pack_into('<H', ne, 0x32, ALIGN)
    ne[0x36] = 2

    seg_tbl = b''.join([
        struct.pack('<HHHH', code_file_off >> ALIGN, len(code), 0x0140,
                    len(code)),
        struct.pack('<HHHH', data_file_off >> ALIGN, len(data), 0x0141,
                    data_alloc),
    ])
    mod_ref = b''.join(struct.pack('<H', imp_offsets[m]) for m in modules)

    out = bytearray()
    out += dos_stub
    out += ne
    out += seg_tbl
    out += res_tbl
    out += res_names
    out += mod_ref
    out += imp_names
    out += entry_tbl
    out += b'\x00' * (code_file_off - len(out))
    out += code_block
    out += b'\x00' * (data_file_off - len(out))
    out += data_block
    for (_, _, blob), foff in zip(resources, res_offsets):
        out += b'\x00' * (foff - len(out))
        out += blob
    out += b'\x00' * (nonres_off - len(out))
    out += nonres

    with open(out_path, 'wb') as f:
        f.write(out)
    print(f'已產生 {out_path}：{len(out)} bytes，code={len(code)} bytes，'
          f'imports={len(asm.imports)}，resources={len(resources)}')


def main():
    out_dir = sys.argv[1] if len(sys.argv) > 1 else '.'
    os.makedirs(out_dir, exist_ok=True)

    # TESTDLL.DLL
    dll_code, dll_asm = build_dll_code()
    exports = [
        ('WEP', 1, dll_asm.labels['wep']),
        ('AddNumbers', 2, dll_asm.labels['addnumbers']),
        ('ShowDllMessage', 3, dll_asm.labels['showmsg']),
    ]
    build_ne(os.path.join(out_dir, 'TESTDLL.DLL'), dll_code, dll_asm,
             build_dll_data(), [], ['USER'], [], 'TESTDLL',
             'Win16 Layer Test DLL', dll_asm.labels['libentry'], True,
             exports, [('AddNumbers', 2), ('ShowDllMessage', 3)], 0x2000)

    # test16v3.exe
    exe_code, exe_asm = build_exe_code()
    data_relocs = [
        struct.pack('<BBHHH', 3, 0, WC_OFF + 2, 1, exe_asm.labels['wndproc']),
        struct.pack('<BBHHH', 3, 0, WC_OFF + 22, 2, CLASS_OFF),
    ]
    icon = icon_dib()
    resources = [
        (3, 1, icon),                    # RT_ICON
        (14, 1, group_icon(len(icon))),  # RT_GROUP_ICON
        (1, 1, cursor_resource()),       # RT_CURSOR
    ]
    build_ne(os.path.join(out_dir, 'test16v3.exe'), exe_code, exe_asm,
             build_exe_data(), data_relocs, ['KERNEL', 'USER', 'GDI'],
             resources, 'TEST16V3', 'Win16 Layer Test App v3',
             exe_asm.labels['entry'], False, [], [], DATA_ALLOC)


if __name__ == '__main__':
    main()
