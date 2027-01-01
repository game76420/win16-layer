#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""產生 Win16 轉換層第七輪測試程式 test16v7.exe + test16v7.lz_。

不用微軟原版檔案：手寫 x86-16 機器碼 + NE 組裝（沿用 v3 build_ne）。
行為（第七輪新 API 代表組）：
- DeferWindowPos：Begin/Defer/End 移動縮放主視窗
- ScrollWindow：捲動呼叫驗證
- EnumFontFamilies：guest 回呼逐筆計數
- GetFileVersionInfoSize：查 kernel32.dll 版本資訊大小
- LZOpenFile/LZRead：解壓自產 SZDD 檔 test16v7.lz_ 並顯示內容
- joyGetPos：查詢搖桿（無裝置時顯示錯誤碼標記）
- mmioOpen/Write/Seek/Read/Close：寫入讀回驗證
- Catch/Throw：例外跳回驗證（Throw 值 7）
- FillRgn/FrameRgn 繪圖

用法：python make_test16_v7.py [輸出目錄]
"""
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from make_test16_v5 import Asm5  # noqa: E402
from make_test16_v3 import build_ne  # noqa: E402


class Asm7(Asm5):
    def mov_mem_imm8(self, addr, v):
        self.emit(0xC6, 0x06); self.imm16(addr); self.emit(v & 0xFF)


# 資料段佈局
WC_OFF = 0x0000
MSG_OFF = 0x0020
PS_OFF = 0x0040
HWND_OFF = 0x0060
HINST_OFF = 0x0062
HDC_OFF = 0x0064
HMENU_OFF = 0x0066
HDWP_OFF = 0x0068
FONTCOUNT_OFF = 0x006A
FONTPROC_OFF = 0x006C      # far ptr（reloc）
DEFEROK_OFF = 0x0070
SCROLLOK_OFF = 0x0072
VEROK_OFF = 0x0074
VERHANDLE_OFF = 0x0076     # dword
LZOK_OFF = 0x007A
MMIOOK_OFF = 0x007C
CATCHVAL_OFF = 0x007E
JOYRET_OFF = 0x0080
LZBUF_OFF = 0x0090         # 32 bytes 解壓內容
JOYINFO_OFF = 0x00B0
CATCHBUF_OFF = 0x00C0      # 18 bytes
BRUSH_OFF = 0x00E0
RGN_OFF = 0x00E2
TITLE_OFF = 0x0100
CLASS_OFF = 0x0140
BIGTEXT_OFF = 0x0180
STATUSTEXT_OFF = 0x0220
FONTTEXT_OFF = 0x02C0
LZTEXT_OFF = 0x0320
HINTTEXT_OFF = 0x03A0
VERPATH_OFF = 0x0440
LZPATH_OFF = 0x0480
MMIOPATH_OFF = 0x04C0
MMIODATA_OFF = 0x0500
DATA_LEN = 0x0600
DATA_ALLOC = 0x8000

TITLE = 'Win16 轉換層測試 v7'.encode('big5')
CLASSNAME = b'Test16V7Class'
BIGTEXT = '第七輪：Defer＋Scroll＋EnumFonts＋VER＋LZ＋joy＋mmio'.encode('big5')
STATUSLABEL = 'Defer:0 Scroll:0 VER:0 LZ:0 mmio:0 Catch:0 joy:E'.encode('big5')
FONTLABEL = 'EnumFontFamilies 回呼次數：'.encode('big5')
LZLABEL = 'LZ 解壓內容：'.encode('big5')
HINTTEXT = 'FillRgn 藍橢圓 / FrameRgn 紅框；狀態 1=成功'.encode('big5')
VERPATH = b'C:\\windows\\system32\\kernel32.dll'
LZPATH = b'test16v7.lz_'
MMIOPATH = b'test16v7_mmio.wav'
MMIODATA = b'MMIO7'
LZPAYLOAD = b'LZ77-OK-LZ77-OK!'

# 狀態字串中各旗標字元位置
POS_DEFER = len('Defer:')
POS_SCROLL = STATUSLABEL.index(b'Scroll:') + len('Scroll:')
POS_VER = STATUSLABEL.index(b'VER:') + len('VER:')
POS_LZ = STATUSLABEL.index(b'LZ:') + len('LZ:')
POS_MMIO = STATUSLABEL.index(b'mmio:') + len('mmio:')
POS_CATCH = STATUSLABEL.index(b'Catch:') + len('Catch:')
POS_JOY = STATUSLABEL.index(b'joy:') + len('joy:')


def menu_template():
    def item(flags, id_, text):
        out = struct.pack('<H', flags)
        if not (flags & 0x10):
            out += struct.pack('<H', id_)
        out += text.encode('big5') + b'\x00'
        return out
    out = struct.pack('<HH', 0, 0)
    out += item(0x10, 0, '檔案(&F)')
    out += item(0x0080, 203, '結束(&X)')
    out += item(0x0090, 0, '說明(&H)')
    out += item(0x0080, 202, '關於(&A)')
    return out


def set_flag(a, mem_off, pos):
    """mem_off 非 0 時把狀態字串 pos 處改 '1'。"""
    a.cmp_mem_imm(mem_off, 0)
    a.je(f'skip{pos}')
    a.mov_mem_imm8(STATUSTEXT_OFF + pos, ord('1'))
    a.label(f'skip{pos}')


def build_code():
    a = Asm7()
    a.label('entry')
    # --- Catch/Throw 驗證（先做，stack 乾淨）---
    a.push_ds(); a.push_imm(CATCHBUF_OFF)
    a.call_import('KERNEL', 'Catch')
    a.test_ax_ax()
    a.jne('caught')
    a.push_ds(); a.push_imm(CATCHBUF_OFF)
    a.push_imm(7)
    a.call_import('KERNEL', 'Throw')
    a.label('caught')
    a.mov_mem_ax(CATCHVAL_OFF)
    # --- 視窗 ---
    a.push_imm(0); a.push_imm(0)
    a.call_import('KERNEL', 'GetModuleHandle')
    a.mov_mem_ax(WC_OFF + 10)
    a.mov_mem_ax(HINST_OFF)
    a.push_ds(); a.push_imm(WC_OFF)
    a.call_import('USER', 'RegisterClass')
    a.test_ax_ax(); a.je('exit')
    a.push_mem(HINST_OFF); a.push_imm(0); a.push_imm(1)
    a.call_import('USER', 'LoadMenu')
    a.mov_mem_ax(HMENU_OFF)
    a.push_ds(); a.push_imm(CLASS_OFF)
    a.push_ds(); a.push_imm(TITLE_OFF)
    a.push_imm32(0x10CF0000)   # WS_OVERLAPPEDWINDOW
    a.push_imm(60); a.push_imm(40); a.push_imm(760); a.push_imm(520)
    a.push_imm(0)
    a.push_mem(HMENU_OFF)
    a.push_mem(HINST_OFF)
    a.push_imm(0); a.push_imm(0)
    a.call_import('USER', 'CreateWindow')
    a.mov_mem_ax(HWND_OFF)
    a.test_ax_ax(); a.je('exit')
    # --- DeferWindowPos ---
    a.push_imm(1)
    a.call_import('USER', 'BeginDeferWindowPos')
    a.mov_mem_ax(HDWP_OFF)
    a.push_mem(HDWP_OFF)
    a.push_mem(HWND_OFF)
    a.push_imm(0)              # HWND_TOP
    a.push_imm(80); a.push_imm(50); a.push_imm(780); a.push_imm(540)
    a.push_imm(0x0004)         # SWP_NOZORDER
    a.call_import('USER', 'DeferWindowPos')
    a.mov_mem_ax(HDWP_OFF)
    a.push_mem(HDWP_OFF)
    a.call_import('USER', 'EndDeferWindowPos')
    a.mov_mem_ax(DEFEROK_OFF)
    # --- ScrollWindow ---
    a.push_mem(HWND_OFF)
    a.push_imm(0); a.push_imm(0)
    a.push_imm(0); a.push_imm(0)   # lpRect NULL
    a.push_imm(0); a.push_imm(0)   # lpClipRect NULL
    a.call_import('USER', 'ScrollWindow')
    a.mov_mem_ax(SCROLLOK_OFF)
    # --- EnumFontFamilies（guest 回呼計數）---
    a.push_mem(HWND_OFF)
    a.call_import('USER', 'GetDC')
    a.mov_mem_ax(HDC_OFF)
    a.push_mem(HDC_OFF)
    a.push_imm(0); a.push_imm(0)       # lpszFamily NULL
    a.push_mem(FONTPROC_OFF + 2)       # callback sel
    a.push_mem(FONTPROC_OFF)           # callback off
    a.push_imm(0); a.push_imm(0)       # lParam
    a.call_import('GDI', 'EnumFontFamilies')
    a.push_mem(HWND_OFF)
    a.push_mem(HDC_OFF)
    a.call_import('USER', 'ReleaseDC')
    # --- GetFileVersionInfoSize ---
    a.push_ds(); a.push_imm(VERPATH_OFF)
    a.push_ds(); a.push_imm(VERHANDLE_OFF)
    a.call_import('VER', 'GetFileVersionInfoSize')
    a.mov_mem_ax(VEROK_OFF)
    # --- LZ 解壓 ---
    a.push_ds(); a.push_imm(LZPATH_OFF)
    a.push_imm(0); a.push_imm(0)       # lpOf NULL
    a.push_imm(0)                      # OF_READ
    a.call_import('LZEXPAND', 'LZOpenFile')
    a.cmp_ax_imm(0xFFFF)
    a.je('lzdone')
    a.push_ax()                        # 保存 LZ handle
    a.push_ax()
    a.push_ds(); a.push_imm(LZTEXT_OFF + len(LZLABEL))
    a.push_imm(16)
    a.call_import('LZEXPAND', 'LZRead')
    a.mov_mem_ax(LZOK_OFF)
    a.emit(0x58)                       # pop ax（LZ handle）
    a.push_ax()
    a.call_import('LZEXPAND', 'LZClose')
    a.label('lzdone')
    # --- joyGetPos ---
    a.push_imm(0)
    a.push_ds(); a.push_imm(JOYINFO_OFF)
    a.call_import('MMSYSTEM', 'joyGetPos')
    a.mov_mem_ax(JOYRET_OFF)
    # --- mmio 寫入讀回 ---
    a.push_ds(); a.push_imm(MMIOPATH_OFF)
    a.push_imm(0); a.push_imm(0)       # lpmmioinfo NULL
    a.push_imm32(0x00001000)           # MMIO_CREATE
    a.call_import('MMSYSTEM', 'mmioOpen')
    a.test_ax_ax()
    a.je('mmiodone')
    a.push_ax()
    a.push_ax()
    a.push_ds(); a.push_imm(MMIODATA_OFF)
    a.push_imm32(5)
    a.call_import('MMSYSTEM', 'mmioWrite')
    a.emit(0x58)                       # pop ax（mmio handle）
    a.push_ax()
    a.push_ax()
    a.push_imm32(0)
    a.push_imm(0)                      # SEEK_SET
    a.call_import('MMSYSTEM', 'mmioSeek')
    a.emit(0x58)
    a.push_ax()
    a.push_ax()
    a.push_ds(); a.push_imm(LZBUF_OFF + 0x10)
    a.push_imm32(5)
    a.call_import('MMSYSTEM', 'mmioRead')
    a.mov_mem_ax(MMIOOK_OFF)
    a.emit(0x58)
    a.push_ax()
    a.push_imm(0)
    a.call_import('MMSYSTEM', 'mmioClose')
    a.label('mmiodone')
    # --- 顯示 + 訊息迴圈 ---
    a.push_mem(HWND_OFF); a.push_imm(1)
    a.call_import('USER', 'ShowWindow')
    a.push_mem(HWND_OFF)
    a.call_import('USER', 'UpdateWindow')
    a.label('msgloop')
    a.push_ds(); a.push_imm(MSG_OFF)
    a.push_imm(0); a.push_imm(0); a.push_imm(0)
    a.call_import('USER', 'GetMessage')
    a.test_ax_ax(); a.je('exit')
    a.cmp_ax_imm(0xFFFF); a.je('exit')
    a.push_ds(); a.push_imm(MSG_OFF)
    a.call_import('USER', 'TranslateMessage')
    a.push_ds(); a.push_imm(MSG_OFF)
    a.call_import('USER', 'DispatchMessage')
    a.jmp('msgloop')
    a.label('exit')
    a.xor_ax_ax()
    a.retf(10)

    # --- EnumFontFamilies 回呼：計數 + 回傳 1（retf 14）---
    a.label('fontproc')
    a.inc_mem(FONTCOUNT_OFF)
    a.mov_ax_imm(1)
    a.retf(14)

    # --- WndProc ---
    a.label('wndproc')
    a.push_bp(); a.mov_bp_sp()
    a.cmp_bp_disp_imm(12, 0x000F)   # WM_PAINT
    a.je('paint')
    a.cmp_bp_disp_imm(12, 0x0002)   # WM_DESTROY
    a.je('destroy')
    a.cmp_bp_disp_imm(12, 0x0111)   # WM_COMMAND
    a.je('command')
    a.push_bp_disp(14); a.push_bp_disp(12); a.push_bp_disp(10)
    a.push_bp_disp(8); a.push_bp_disp(6)
    a.call_import('USER', 'DefWindowProc')
    a.pop_bp(); a.retf(10)

    a.label('command')
    a.cmp_bp_disp_imm(10, 203)
    a.je('cmdexit')
    a.xor_ax_ax(); a.pop_bp(); a.retf(10)
    a.label('cmdexit')
    a.push_bp_disp(14)
    a.call_import('USER', 'DestroyWindow')
    a.xor_ax_ax(); a.pop_bp(); a.retf(10)

    a.label('destroy')
    a.push_imm(0)
    a.call_import('USER', 'PostQuitMessage')
    a.xor_ax_ax(); a.pop_bp(); a.retf(10)

    a.label('paint')
    a.push_bp_disp(14)
    a.push_ds(); a.push_imm(PS_OFF)
    a.call_import('USER', 'BeginPaint')
    a.mov_mem_ax(HDC_OFF)
    # 標題
    a.push_mem(HDC_OFF); a.push_imm(16); a.push_imm(10)
    a.push_ds(); a.push_imm(BIGTEXT_OFF); a.push_imm(len(BIGTEXT))
    a.call_import('GDI', 'TextOut')
    # 狀態旗標字元
    set_flag(a, DEFEROK_OFF, POS_DEFER)
    set_flag(a, SCROLLOK_OFF, POS_SCROLL)
    set_flag(a, VEROK_OFF, POS_VER)
    a.cmp_mem_imm(LZOK_OFF, 16)
    a.jne('skiplzflag')
    a.mov_mem_imm8(STATUSTEXT_OFF + POS_LZ, ord('1'))
    a.label('skiplzflag')
    a.cmp_mem_imm(MMIOOK_OFF, 5)
    a.jne('skipmmioflag')
    a.mov_mem_imm8(STATUSTEXT_OFF + POS_MMIO, ord('1'))
    a.label('skipmmioflag')
    a.mov_ax_mem(CATCHVAL_OFF)
    a.add_ax_imm(ord('0'))
    a.mov_mem_al(STATUSTEXT_OFF + POS_CATCH)
    a.cmp_mem_imm(JOYRET_OFF, 0)
    a.jne('skipjoyflag')
    a.mov_mem_imm8(STATUSTEXT_OFF + POS_JOY, ord('0'))
    a.label('skipjoyflag')
    a.push_mem(HDC_OFF); a.push_imm(16); a.push_imm(40)
    a.push_ds(); a.push_imm(STATUSTEXT_OFF); a.push_imm(len(STATUSLABEL))
    a.call_import('GDI', 'TextOut')
    # 字型回呼次數（兩位數）
    a.mov_ax_mem(FONTCOUNT_OFF)
    a.emit(0x31, 0xC9)              # xor cx,cx
    a.label('fonttens')
    a.cmp_ax_imm(10)
    a.jb('fonttensdone')
    a.sub_ax_imm(10)
    a.emit(0x41)                    # inc cx
    a.jmp('fonttens')
    a.label('fonttensdone')
    a.add_ax_imm(ord('0'))
    a.mov_mem_al(FONTTEXT_OFF + len(FONTLABEL) + 1)
    a.emit(0x89, 0xC8)              # mov ax,cx
    a.add_ax_imm(ord('0'))
    a.mov_mem_al(FONTTEXT_OFF + len(FONTLABEL))
    a.push_mem(HDC_OFF); a.push_imm(16); a.push_imm(66)
    a.push_ds(); a.push_imm(FONTTEXT_OFF)
    a.push_imm(len(FONTLABEL) + 2)
    a.call_import('GDI', 'TextOut')
    # LZ 解壓內容
    a.push_mem(HDC_OFF); a.push_imm(16); a.push_imm(92)
    a.push_ds(); a.push_imm(LZTEXT_OFF); a.push_imm(len(LZLABEL) + 16)
    a.call_import('GDI', 'TextOut')
    # FillRgn 藍橢圓
    a.push_imm(16); a.push_imm(130); a.push_imm(220); a.push_imm(240)
    a.call_import('GDI', 'CreateEllipticRgn')
    a.mov_mem_ax(RGN_OFF)
    a.push_imm32(0x00FF0000)        # 藍
    a.call_import('GDI', 'CreateSolidBrush')
    a.mov_mem_ax(BRUSH_OFF)
    a.push_mem(HDC_OFF)
    a.push_mem(RGN_OFF)
    a.push_mem(BRUSH_OFF)
    a.call_import('GDI', 'FillRgn')
    a.push_mem(BRUSH_OFF)
    a.call_import('GDI', 'DeleteObject')
    # FrameRgn 紅框
    a.push_imm(260); a.push_imm(130); a.push_imm(464); a.push_imm(240)
    a.call_import('GDI', 'CreateRectRgn')
    a.mov_mem_ax(RGN_OFF)
    a.push_imm32(0x000000FF)        # 紅
    a.call_import('GDI', 'CreateSolidBrush')
    a.mov_mem_ax(BRUSH_OFF)
    a.push_mem(HDC_OFF)
    a.push_mem(RGN_OFF)
    a.push_mem(BRUSH_OFF)
    a.push_imm(3); a.push_imm(3)
    a.call_import('GDI', 'FrameRgn')
    a.push_mem(BRUSH_OFF)
    a.call_import('GDI', 'DeleteObject')
    a.push_mem(RGN_OFF)
    a.call_import('GDI', 'DeleteObject')
    # 提示
    a.push_mem(HDC_OFF); a.push_imm(16); a.push_imm(270)
    a.push_ds(); a.push_imm(HINTTEXT_OFF); a.push_imm(len(HINTTEXT))
    a.call_import('GDI', 'TextOut')
    a.push_bp_disp(14)
    a.push_ds(); a.push_imm(PS_OFF)
    a.call_import('USER', 'EndPaint')
    a.xor_ax_ax(); a.pop_bp(); a.retf(10)
    return a.finish(), a


def build_data():
    data = bytearray(DATA_LEN)
    struct.pack_into('<H', data, WC_OFF + 0, 0x0003)
    struct.pack_into('<H', data, WC_OFF + 2, 0xFFFF)   # wndproc reloc
    struct.pack_into('<H', data, WC_OFF + 14, 6)       # COLOR_WINDOW+1
    struct.pack_into('<H', data, WC_OFF + 22, 0xFFFF)  # class reloc
    struct.pack_into('<H', data, FONTPROC_OFF, 0xFFFF)  # fontproc reloc
    fonttext = FONTLABEL + b'00'
    lztext = LZLABEL + b'?' * 16
    for off, blob in [(TITLE_OFF, TITLE), (CLASS_OFF, CLASSNAME),
                      (BIGTEXT_OFF, BIGTEXT),
                      (STATUSTEXT_OFF, STATUSLABEL),
                      (FONTTEXT_OFF, fonttext), (LZTEXT_OFF, lztext),
                      (HINTTEXT_OFF, HINTTEXT), (VERPATH_OFF, VERPATH),
                      (LZPATH_OFF, LZPATH), (MMIOPATH_OFF, MMIOPATH),
                      (MMIODATA_OFF, MMIODATA)]:
        data[off:off + len(blob)] = blob
    return bytes(data)


def build_lz(path):
    """自產 SZDD 壓縮檔（literal 形式，解壓後為 LZPAYLOAD）。"""
    header = b'SZDD\x88\xf0\x27\x33' + b't' + b'\x00' + \
        struct.pack('<I', len(LZPAYLOAD))
    body = b'\xff' + LZPAYLOAD[:8] + b'\xff' + LZPAYLOAD[8:]
    with open(path, 'wb') as f:
        f.write(header + body)


def main():
    out_dir = sys.argv[1] if len(sys.argv) > 1 else '.'
    os.makedirs(out_dir, exist_ok=True)
    code, asm = build_code()
    data_relocs = [
        struct.pack('<BBHHH', 3, 0, WC_OFF + 2, 1, asm.labels['wndproc']),
        struct.pack('<BBHHH', 3, 0, WC_OFF + 22, 2, CLASS_OFF),
        struct.pack('<BBHHH', 3, 0, FONTPROC_OFF, 1, asm.labels['fontproc']),
    ]
    resources = [(4, 1, menu_template())]  # RT_MENU
    build_ne(os.path.join(out_dir, 'test16v7.exe'), code, asm,
             build_data(), data_relocs,
             ['KERNEL', 'USER', 'GDI', 'VER', 'LZEXPAND', 'MMSYSTEM'],
             resources, 'TEST16V7', 'Win16 Layer Test App v7',
             asm.labels['entry'], False, [], [], DATA_ALLOC)
    build_lz(os.path.join(out_dir, 'test16v7.lz_'))


if __name__ == '__main__':
    main()
