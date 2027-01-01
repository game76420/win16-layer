#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""產生 Win16 轉換層第二輪測試程式 test16v2.exe。

不用微軟原版 exe：手寫 x86-16 機器碼 + NE 資源段（選單/對話框/字串表）。
行為：
- LoadString 讀字串資源，GlobalAlloc/GlobalLock 寫入讀回驗證，
  LocalAlloc 寫入驗證，_lcreat/_lwrite/_lclose 寫檔
- 主視窗含選單列（檔案/說明，LoadMenu 資源）、按鈕/編輯框/靜態文字/
  清單方塊控制項（SendDlgItemMessage LB_ADDSTRING）
- 點按鈕或選單「開啟對話框」跳資源對話框（DialogBox + DlgProc，
  WM_INITDIALOG 設定編輯框文字，確定/取消 EndDialog）
- WM_PAINT 用 CreatePen/CreateSolidBrush/Rectangle/Ellipse/TextOut 繪圖

用法：python make_test16_v2.py [輸出路徑]
"""
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from make_test16 import Asm  # noqa: E402


class Asm2(Asm):
    # 長跳轉版 je/jne（rel8 跳距不足 127 時避免溢位）
    def je(self, label):
        self.emit(0x75, 0x03)  # jne +3（跳過 jmp）
        self.emit(0xE9)
        self.fixups.append((len(self.code), label, 'rel16'))
        self.imm16(0)

    def jne(self, label):
        self.emit(0x74, 0x03)  # je +3
        self.emit(0xE9)
        self.fixups.append((len(self.code), label, 'rel16'))
        self.imm16(0)

    def push_cs(self):
        self.emit(0x0E)

    def mov_ax_imm(self, v):
        self.emit(0xB8); self.imm16(v)

    def mov_ax_mem(self, addr):
        self.emit(0xA1); self.imm16(addr)

    def push_imm32(self, v):
        # Pascal dword：先 push 高字，再 push 低字
        self.push_imm((v >> 16) & 0xFFFF)
        self.push_imm(v & 0xFFFF)


# 資料段佈局
WC_OFF = 0x0000
MSG_OFF = 0x0020
PS_OFF = 0x0040
HWND_OFF = 0x0060
HMENU_OFF = 0x0062
HINST_OFF = 0x0064
HDC_OFF = 0x0066
PEN_OFF = 0x0068
BRUSH_OFF = 0x006A
GHANDLE_OFF = 0x006C
STRBUF_OFF = 0x0080     # 64 bytes
TITLE_OFF = 0x00C0
CLASS_OFF = 0x0100
BTNCLASS_OFF = 0x0120
BTNTEXT_OFF = 0x0140
EDITCLASS_OFF = 0x0160
EDITTEXT_OFF = 0x0180
STATICCLASS_OFF = 0x01A0
STATICTEXT_OFF = 0x01C0
LISTCLASS_OFF = 0x01E0
ITEM1_OFF = 0x0200
ITEM2_OFF = 0x0220
FILEBUF_OFF = 0x0240
FILENAME_OFF = 0x0280
DATA_LEN = 0x0400
DATA_ALLOC = 0x8000

TITLE = 'Win16 轉換層測試 v2'.encode('big5')
CLASSNAME = b'Test16V2Class'
STRING16 = '第二輪：選單＋控制項＋對話框'.encode('big5')
BTNTEXT = '開啟對話框'.encode('big5')
EDITTEXT = '編輯框文字'.encode('big5')
STATICTEXT = '靜態文字控制項（STATIC）'.encode('big5')
ITEM1 = '清單項目一'.encode('big5')
ITEM2 = '清單項目二'.encode('big5')
FILENAME = b'test16v2.txt'


def create_control(a, cls_off, text_off, style, x, y, w, h, ctl_id):
    a.push_ds(); a.push_imm(cls_off)
    a.push_ds(); a.push_imm(text_off)
    a.push_imm32(style)
    a.push_imm(x); a.push_imm(y); a.push_imm(w); a.push_imm(h)
    a.push_mem(HWND_OFF)
    a.push_imm(ctl_id)
    a.push_mem(HINST_OFF)
    a.push_imm(0); a.push_imm(0)
    a.call_import('USER', 'CreateWindow')


def build_code():
    a = Asm2()
    a.label('entry')
    # hInstance
    a.push_imm(0); a.push_imm(0)
    a.call_import('KERNEL', 'GetModuleHandle')
    a.mov_mem_ax(WC_OFF + 10)
    a.mov_mem_ax(HINST_OFF)
    # LoadString(hInst, 16, strbuf, 64)
    a.push_mem(HINST_OFF); a.push_imm(16)
    a.push_ds(); a.push_imm(STRBUF_OFF)
    a.push_imm(64)
    a.call_import('USER', 'LoadString')
    a.test_ax_ax(); a.je('exit')
    # GlobalAlloc(0, 64) -> lock -> 寫 'W1' -> 讀回驗證 -> unlock
    a.push_imm(0); a.push_imm32(64)
    a.call_import('KERNEL', 'GlobalAlloc')
    a.mov_mem_ax(GHANDLE_OFF)
    a.test_ax_ax(); a.je('exit')
    a.push_mem(GHANDLE_OFF)
    a.call_import('KERNEL', 'GlobalLock')   # DX:AX = sel:0
    a.emit(0x8E, 0xC2)                      # mov es, dx
    a.emit(0x89, 0xC3)                      # mov bx, ax
    a.emit(0x26, 0xC6, 0x07, ord('W'))      # mov byte es:[bx], 'W'
    a.emit(0x26, 0xC6, 0x47, 0x01, ord('1'))
    a.emit(0x26, 0x80, 0x3F, ord('W'))      # cmp byte es:[bx], 'W'
    a.jne('exit')
    a.push_mem(GHANDLE_OFF)
    a.call_import('KERNEL', 'GlobalUnlock')
    # LocalAlloc(0, 32) -> 寫 'L' 驗證
    a.push_imm(0); a.push_imm(32)
    a.call_import('KERNEL', 'LocalAlloc')
    a.test_ax_ax(); a.je('exit')
    a.emit(0x89, 0xC3)                      # mov bx, ax
    a.emit(0xC6, 0x07, ord('L'))            # mov byte [bx], 'L'
    a.emit(0x80, 0x3F, ord('L'))            # cmp byte [bx], 'L'
    a.jne('exit')
    # _lcreat + _lwrite + _lclose（寫入 LoadString 字串）
    a.push_ds(); a.push_imm(FILENAME_OFF)
    a.push_imm(0)
    a.call_import('KERNEL', '_lcreat')
    a.cmp_ax_imm(0xFFFF); a.je('skipfile')
    a.mov_mem_ax(0x006E)                    # FHANDLE
    a.push_ax()                             # handle（_lwrite 第一個參數）
    a.push_ds(); a.push_imm(STRBUF_OFF)
    a.push_imm(len(STRING16))
    # 注意：handle 已 push，但 _lwrite 參數順序 handle, buffer, count
    a.call_import('KERNEL', '_lwrite')
    a.push_mem(0x006E)
    a.call_import('KERNEL', '_lclose')
    a.label('skipfile')
    # RegisterClass
    a.push_ds(); a.push_imm(WC_OFF)
    a.call_import('USER', 'RegisterClass')
    a.test_ax_ax(); a.je('exit')
    # LoadMenu(hInst, MAKEINTRESOURCE(1))
    a.push_mem(HINST_OFF)
    a.push_imm(0); a.push_imm(1)
    a.call_import('USER', 'LoadMenu')
    a.mov_mem_ax(HMENU_OFF)
    # CreateWindow
    a.push_ds(); a.push_imm(CLASS_OFF)
    a.push_ds(); a.push_imm(TITLE_OFF)
    a.push_imm32(0x10CF0000)
    a.push_imm(100); a.push_imm(60); a.push_imm(560); a.push_imm(430)
    a.push_imm(0)
    a.push_mem(HMENU_OFF)
    a.push_mem(HINST_OFF)
    a.push_imm(0); a.push_imm(0)
    a.call_import('USER', 'CreateWindow')
    a.mov_mem_ax(HWND_OFF)
    a.test_ax_ax(); a.je('exit')
    # 控制項
    create_control(a, BTNCLASS_OFF, BTNTEXT_OFF, 0x50000000,
                   20, 150, 160, 36, 101)
    create_control(a, EDITCLASS_OFF, EDITTEXT_OFF, 0x50800080,
                   200, 150, 220, 36, 102)
    create_control(a, STATICCLASS_OFF, STATICTEXT_OFF, 0x50000000,
                   20, 200, 400, 24, 103)
    create_control(a, LISTCLASS_OFF, EDITTEXT_OFF, 0x50800001,
                   20, 235, 220, 90, 104)
    # SendDlgItemMessage(hwnd, 104, LB_ADDSTRING, 0, item)
    for item_off in (ITEM1_OFF, ITEM2_OFF):
        a.push_mem(HWND_OFF); a.push_imm(104)
        a.push_imm(0x0401); a.push_imm(0)
        a.push_ds(); a.push_imm(item_off)
        a.call_import('USER', 'SendDlgItemMessage')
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
    a.xor_ax_ax()
    a.retf(10)

    # ---- WndProc ----
    a.label('wndproc')
    a.push_bp(); a.mov_bp_sp()
    a.cmp_bp_disp_imm(12, 0x000F); a.je('paint')       # WM_PAINT
    a.cmp_bp_disp_imm(12, 0x0002); a.je('destroy')     # WM_DESTROY
    a.cmp_bp_disp_imm(12, 0x0111); a.je('command')     # WM_COMMAND
    a.push_bp_disp(14); a.push_bp_disp(12); a.push_bp_disp(10)
    a.push_bp_disp(8); a.push_bp_disp(6)
    a.call_import('USER', 'DefWindowProc')
    a.pop_bp(); a.retf(10)
    a.label('destroy')
    a.push_imm(0)
    a.call_import('USER', 'PostQuitMessage')
    a.xor_ax_ax()
    a.pop_bp(); a.retf(10)
    a.label('command')
    a.cmp_bp_disp_imm(10, 101); a.je('opendialog')     # 按鈕
    a.cmp_bp_disp_imm(10, 201); a.je('opendialog')     # 選單：開啟對話框
    a.cmp_bp_disp_imm(10, 202); a.je('about')          # 選單：關於
    a.cmp_bp_disp_imm(10, 203); a.je('quit')           # 選單：結束
    a.xor_ax_ax()
    a.pop_bp(); a.retf(10)
    a.label('quit')
    a.push_bp_disp(14)
    a.call_import('USER', 'DestroyWindow')
    a.xor_ax_ax()
    a.pop_bp(); a.retf(10)
    a.label('about')
    a.push_bp_disp(14)
    a.push_ds(); a.push_imm(STRBUF_OFF)
    a.push_ds(); a.push_imm(TITLE_OFF)
    a.push_imm(0)
    a.call_import('USER', 'MessageBox')
    a.xor_ax_ax()
    a.pop_bp(); a.retf(10)
    a.label('opendialog')
    # DialogBox(hInst, MAKEINTRESOURCE(1), hwnd, dlgproc)
    a.push_mem(HINST_OFF)
    a.push_imm(0); a.push_imm(1)
    a.push_bp_disp(14)
    a.push_cs(); a.push_imm(0)   # dlgproc offset 由 fixup 填（見下方 patch）
    a.call_import('USER', 'DialogBox')
    a.xor_ax_ax()
    a.pop_bp(); a.retf(10)
    a.label('paint')
    a.push_bp_disp(14)
    a.push_ds(); a.push_imm(PS_OFF)
    a.call_import('USER', 'BeginPaint')
    a.mov_mem_ax(HDC_OFF)
    # pen = CreatePen(PS_SOLID, 2, RGB(255,0,0))
    a.push_imm(0); a.push_imm(2); a.push_imm32(0x000000FF)
    a.call_import('GDI', 'CreatePen')
    a.mov_mem_ax(PEN_OFF)
    a.push_mem(HDC_OFF); a.push_mem(PEN_OFF)
    a.call_import('GDI', 'SelectObject')
    # brush = CreateSolidBrush(RGB(255,255,0))
    a.push_imm32(0x0000FFFF)
    a.call_import('GDI', 'CreateSolidBrush')
    a.mov_mem_ax(BRUSH_OFF)
    a.push_mem(HDC_OFF); a.push_mem(BRUSH_OFF)
    a.call_import('GDI', 'SelectObject')
    # Rectangle(hdc, 20, 20, 180, 110)
    a.push_mem(HDC_OFF)
    a.push_imm(20); a.push_imm(20); a.push_imm(180); a.push_imm(110)
    a.call_import('GDI', 'Rectangle')
    # Ellipse(hdc, 220, 20, 380, 110)
    a.push_mem(HDC_OFF)
    a.push_imm(220); a.push_imm(20); a.push_imm(380); a.push_imm(110)
    a.call_import('GDI', 'Ellipse')
    # TextOut(hdc, 20, 120, strbuf, len)
    a.push_mem(HDC_OFF)
    a.push_imm(20); a.push_imm(120)
    a.push_ds(); a.push_imm(STRBUF_OFF)
    a.push_imm(len(STRING16))
    a.call_import('GDI', 'TextOut')
    a.push_mem(PEN_OFF)
    a.call_import('GDI', 'DeleteObject')
    a.push_mem(BRUSH_OFF)
    a.call_import('GDI', 'DeleteObject')
    a.push_bp_disp(14)
    a.push_ds(); a.push_imm(PS_OFF)
    a.call_import('USER', 'EndPaint')
    a.xor_ax_ax()
    a.pop_bp(); a.retf(10)

    # ---- DlgProc ----
    a.label('dlgproc')
    a.push_bp(); a.mov_bp_sp()
    a.cmp_bp_disp_imm(12, 0x0110); a.je('dlginit')     # WM_INITDIALOG
    a.cmp_bp_disp_imm(12, 0x0111); a.je('dlgcmd')      # WM_COMMAND
    a.xor_ax_ax()
    a.pop_bp(); a.retf(10)
    a.label('dlginit')
    # SetDlgItemText(hwnd, 301, edittext)
    a.push_bp_disp(14); a.push_imm(301)
    a.push_ds(); a.push_imm(EDITTEXT_OFF)
    a.call_import('USER', 'SetDlgItemText')
    a.mov_ax_imm(1)
    a.pop_bp(); a.retf(10)
    a.label('dlgcmd')
    a.cmp_bp_disp_imm(10, 1); a.je('dlgok')            # IDOK
    a.cmp_bp_disp_imm(10, 2); a.je('dlgcancel')        # IDCANCEL
    a.xor_ax_ax()
    a.pop_bp(); a.retf(10)
    a.label('dlgok')
    # GetDlgItemText(hwnd, 301, filebuf, 64)
    a.push_bp_disp(14); a.push_imm(301)
    a.push_ds(); a.push_imm(FILEBUF_OFF)
    a.push_imm(64)
    a.call_import('USER', 'GetDlgItemText')
    a.push_bp_disp(14); a.push_imm(1)
    a.call_import('USER', 'EndDialog')
    a.mov_ax_imm(1)
    a.pop_bp(); a.retf(10)
    a.label('dlgcancel')
    a.push_bp_disp(14); a.push_imm(2)
    a.call_import('USER', 'EndDialog')
    a.mov_ax_imm(1)
    a.pop_bp(); a.retf(10)

    code = bytearray(a.finish())
    # patch dlgproc offset：找 push imm 0 在 opendialog 區（以 label 位置推算）
    # 作法：重新組譯時記錄位置較繁瑣，這裡搜尋 DialogBox import 前的
    # 68 00 00（push 0）最後一處並填入 dlgproc 位址
    dlg_off = a.labels['dlgproc']
    # opendialog 標籤之後第一個 68 00 00 68 00 00 68 00 00 0E 68 00 00 序列
    start = a.labels['opendialog']
    seq = bytes([0x0E, 0x68, 0x00, 0x00])
    pos = bytes(code).find(seq, start)
    assert pos > 0, 'dlgproc push 位置找不到'
    struct.pack_into('<H', code, pos + 2, dlg_off)
    return bytes(code), a


def build_data():
    data = bytearray(DATA_LEN)
    struct.pack_into('<H', data, WC_OFF + 0, 0x0003)
    struct.pack_into('<H', data, WC_OFF + 2, 0xFFFF)
    struct.pack_into('<H', data, WC_OFF + 14, 6)  # COLOR_WINDOW+1
    struct.pack_into('<H', data, WC_OFF + 22, 0xFFFF)
    for off, blob in [
        (TITLE_OFF, TITLE), (CLASS_OFF, CLASSNAME),
        (BTNCLASS_OFF, b'BUTTON'), (BTNTEXT_OFF, BTNTEXT),
        (EDITCLASS_OFF, b'EDIT'), (EDITTEXT_OFF, EDITTEXT),
        (STATICCLASS_OFF, b'STATIC'), (STATICTEXT_OFF, STATICTEXT),
        (LISTCLASS_OFF, b'LISTBOX'), (ITEM1_OFF, ITEM1),
        (ITEM2_OFF, ITEM2), (FILENAME_OFF, FILENAME),
    ]:
        data[off:off + len(blob)] = blob
    return bytes(data)


def menu_template():
    def item(flags, id_, text):
        out = struct.pack('<H', flags)
        if not (flags & 0x10):  # 非 MF_POPUP 才有 id
            out += struct.pack('<H', id_)
        out += text.encode('big5') + b'\x00'
        return out
    out = struct.pack('<HH', 0, 0)
    out += item(0x10, 0, '檔案(&F)')
    out += item(0x0000, 201, '開啟對話框(&O)')
    out += item(0x0800, 0, '')
    out += item(0x0080, 203, '結束(&X)')          # MF_END
    out += item(0x0090, 0, '說明(&H)')            # MF_POPUP|MF_END
    out += item(0x0080, 202, '關於(&A)')          # MF_END
    return out


def dialog_template():
    style = 0x80C80040  # WS_POPUP|WS_CAPTION|WS_SYSMENU|DS_SETFONT
    out = struct.pack('<I B hhhh', style, 4, 0, 0, 220, 110)
    out += b'\x00'          # menu: none
    out += b'\x00'          # class: default
    out += '測試對話框'.encode('big5') + b'\x00'
    out += struct.pack('<H', 9) + b'MS Sans Serif\x00'

    def ctl(x, y, cx, cy, id_, style_, atom, title):
        return (struct.pack('<hhhhhI', x, y, cx, cy, id_, style_) +
                struct.pack('<HH', 0xFFFF, atom) +
                title.encode('big5') + b'\x00' + b'\x00')
    out += ctl(10, 10, 200, 12, -1, 0x50000000, 0x82,
               '這是資源對話框範本（RT_DIALOG）')
    out += ctl(10, 28, 200, 14, 301, 0x50800080, 0x81, '')
    out += ctl(40, 70, 50, 16, 1, 0x50000001, 0x80, '確定')
    out += ctl(120, 70, 50, 16, 2, 0x50000000, 0x80, '取消')
    return out


def string_table():
    # block id=2，index 0 = 字串 id 16
    out = bytearray()
    for i in range(16):
        if i == 0:
            out.append(len(STRING16))
            out += STRING16
        else:
            out.append(0)
    return bytes(out)


def build_ne(out_path):
    code, asm = build_code()
    wndproc_off = asm.labels['wndproc']
    data = build_data()
    modules = ['KERNEL', 'USER', 'GDI']

    imp_names = bytearray()
    imp_offsets = {}

    def add_imp_name(s):
        if s in imp_offsets:
            return imp_offsets[s]
        off = len(imp_names)
        imp_offsets[s] = off
        imp_names.append(len(s))
        imp_names.extend(s.encode('ascii'))
        return off

    for m in modules:
        add_imp_name(m)
    for _, mod, name in asm.imports:
        add_imp_name(name)

    def reloc_entry(rtype, flags, off, a16, b16):
        return struct.pack('<BBHHH', rtype, flags, off, a16, b16)

    code_relocs = [
        reloc_entry(3, 2, pos, modules.index(mod) + 1, imp_offsets[name])
        for pos, mod, name in asm.imports
    ]
    data_relocs = [
        reloc_entry(3, 0, WC_OFF + 2, 1, wndproc_off),
        reloc_entry(3, 0, WC_OFF + 22, 2, CLASS_OFF),
    ]

    def reloc_block(entries):
        return struct.pack('<H', len(entries)) + b''.join(entries)

    code_block = code + reloc_block(code_relocs)
    data_block = data + reloc_block(data_relocs)

    resources = [  # (type, id, data)
        (4, 1, menu_template()),      # RT_MENU
        (5, 1, dialog_template()),    # RT_DIALOG
        (6, 2, string_table()),       # RT_STRING block 2
    ]

    ALIGN = 4
    dos_stub = bytearray(0x80)
    dos_stub[0:2] = b'MZ'
    struct.pack_into('<H', dos_stub, 0x02, 0x80)
    struct.pack_into('<H', dos_stub, 0x04, 1)
    struct.pack_into('<H', dos_stub, 0x08, 4)
    struct.pack_into('<I', dos_stub, 0x3C, 0x80)
    ne_off = 0x80

    # resource table 大小：shift(2) + 每 type: 8 + count*12 + 終止 2
    res_tbl_size = 2 + sum(8 + 12 for _ in resources) + 2
    seg_tbl_rel = 0x40
    res_tbl_rel = seg_tbl_rel + 2 * 8
    res_names = bytes([8]) + b'TEST16V2' + struct.pack('<H', 0) + b'\x00'
    res_name_rel = res_tbl_rel + res_tbl_size
    mod_ref_rel = res_name_rel + len(res_names)
    imp_name_rel = mod_ref_rel + len(modules) * 2
    entry_tbl_rel = imp_name_rel + len(imp_names)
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
    nonres = bytes([24]) + b'Win16 Layer Test App v2' + \
        struct.pack('<H', 0) + b'\x00'

    # resource table（shift=0，offset/length 為實際值）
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
    struct.pack_into('<H', ne, 0x0E, 2)
    struct.pack_into('<H', ne, 0x10, 0)
    struct.pack_into('<H', ne, 0x12, 0x2000)
    struct.pack_into('<H', ne, 0x14, 0)
    struct.pack_into('<H', ne, 0x16, 1)
    struct.pack_into('<H', ne, 0x18, DATA_ALLOC - 2)
    struct.pack_into('<H', ne, 0x1A, 2)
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
                    DATA_ALLOC),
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
          f'imports={len(asm.imports)}，resources={len(resources)}，'
          f'wndproc@{wndproc_off:#x} dlgproc@{asm.labels["dlgproc"]:#x}')


if __name__ == '__main__':
    build_ne(sys.argv[1] if len(sys.argv) > 1 else 'test16v2.exe')
