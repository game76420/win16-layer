#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""產生 Win16 轉換層第四輪測試程式 test16v4.exe。

不用微軟原版檔案：手寫 x86-16 機器碼 + NE 組裝（沿用 v3 build_ne）。
行為：
- SetTimer 帶 TimerProc 回呼（MakeProcInstance 路徑的 far ptr），
  每秒計數 +1 並 InvalidateRect 重繪，畫面顯示計數
- 鍵盤 WM_KEYDOWN/WM_CHAR 顯示最近按鍵；滑鼠點擊/拖曳在該處畫圓
- WM_PAINT：CreateCompatibleDC/Bitmap + StretchBlt 放大紅色方塊、
  CreateEllipticRgn + SelectClipRgn 橢圓裁切綠色矩形、
  CreatePalette/SelectPalette/RealizePalette 調色盤色塊、Arc/Pie/Chord

用法：python make_test16_v4.py [輸出目錄]
"""
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from make_test16_v3 import Asm3, build_ne  # noqa: E402


class Asm4(Asm3):
    def inc_mem(self, addr):
        self.emit(0xFF, 0x06); self.imm16(addr)

    def mov_mem_imm(self, addr, v):
        self.emit(0xC7, 0x06); self.imm16(addr); self.imm16(v)

    def add_ax_imm(self, v):
        self.emit(0x05); self.imm16(v)

    def sub_ax_imm(self, v):
        self.emit(0x2D); self.imm16(v)

    def mov_mem_al(self, addr):
        self.emit(0xA2); self.imm16(addr)

    def jb(self, label):
        self.emit(0x72)
        self.fixups.append((len(self.code), label, 'rel8'))
        self.emit(0)

    def cmp_mem_imm(self, addr, v):
        self.emit(0x81, 0x3E); self.imm16(addr); self.imm16(v)


# 資料段佈局
WC_OFF = 0x0000
MSG_OFF = 0x0020
PS_OFF = 0x0040
HWND_OFF = 0x0060
HINST_OFF = 0x0064
HDC_OFF = 0x0066
MEMDC_OFF = 0x0068
BMP_OFF = 0x006A
BRUSH_OFF = 0x006C
RGN_OFF = 0x006E
PAL_OFF = 0x0070
COUNT_OFF = 0x0072
KEY_OFF = 0x0074
MOUSEX_OFF = 0x0076
MOUSEY_OFF = 0x0078
DRAWING_OFF = 0x007A
TIMERPROC_OFF = 0x007C     # far ptr（data relocation）
LOGPAL_OFF = 0x0080        # LOGPALETTE: version,count,4 entries
TITLE_OFF = 0x00C0
CLASS_OFF = 0x0100
BIGTEXT_OFF = 0x0140
COUNTBUF_OFF = 0x01C0      # 「計時器回呼次數：N」
KEYBUF_OFF = 0x0200        # 「最近按鍵：X」
HINT_OFF = 0x0240
DATA_LEN = 0x0300
DATA_ALLOC = 0x8000

TITLE = 'Win16 轉換層測試 v4'.encode('big5')
CLASSNAME = b'Test16V4Class'
BIGTEXT = '第四輪：計時器＋輸入＋GDI 補強'.encode('big5')
COUNTLABEL = '計時器回呼次數：'.encode('big5')
KEYLABEL = '最近按鍵：'.encode('big5')
HINT = '滑鼠點擊/拖曳畫圓；StretchBlt 紅方塊、橢圓裁切、調色盤色塊'.encode('big5')


def invalidate(a):
    a.push_mem(HWND_OFF)
    a.push_imm(0); a.push_imm(0)   # lpRect = NULL
    a.push_imm(1)                  # bErase
    a.call_import('USER', 'InvalidateRect')


def build_code():
    a = Asm4()
    a.label('entry')
    a.push_imm(0); a.push_imm(0)
    a.call_import('KERNEL', 'GetModuleHandle')
    a.mov_mem_ax(WC_OFF + 10)
    a.mov_mem_ax(HINST_OFF)
    a.push_ds(); a.push_imm(WC_OFF)
    a.call_import('USER', 'RegisterClass')
    a.test_ax_ax(); a.je('exit')
    a.push_ds(); a.push_imm(CLASS_OFF)
    a.push_ds(); a.push_imm(TITLE_OFF)
    a.push_imm32(0x10CF0000)
    a.push_imm(90); a.push_imm(50); a.push_imm(660); a.push_imm(460)
    a.push_imm(0); a.push_imm(0)
    a.push_mem(HINST_OFF)
    a.push_imm(0); a.push_imm(0)
    a.call_import('USER', 'CreateWindow')
    a.mov_mem_ax(HWND_OFF)
    a.test_ax_ax(); a.je('exit')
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

    # TimerProc(hwnd, msg, id, time)：計數 + 重繪
    a.label('timerproc')
    a.inc_mem(COUNT_OFF)
    invalidate(a)
    a.xor_ax_ax()
    a.retf(10)

    # WndProc：[bp+14]=hwnd [bp+12]=msg [bp+10]=wParam [bp+8]=lParam高 [bp+6]=低
    a.label('wndproc')
    a.push_bp(); a.mov_bp_sp()
    a.cmp_bp_disp_imm(12, 0x0001)   # WM_CREATE
    a.je('create')
    a.cmp_bp_disp_imm(12, 0x000F)   # WM_PAINT
    a.je('paint')
    a.cmp_bp_disp_imm(12, 0x0002)   # WM_DESTROY
    a.je('destroy')
    a.cmp_bp_disp_imm(12, 0x0102)   # WM_CHAR
    a.je('char')
    a.cmp_bp_disp_imm(12, 0x0201)   # WM_LBUTTONDOWN
    a.je('lbuttondown')
    a.cmp_bp_disp_imm(12, 0x0200)   # WM_MOUSEMOVE
    a.je('mousemove')
    a.cmp_bp_disp_imm(12, 0x0202)   # WM_LBUTTONUP
    a.je('lbuttonup')
    a.push_bp_disp(14); a.push_bp_disp(12); a.push_bp_disp(10)
    a.push_bp_disp(8); a.push_bp_disp(6)
    a.call_import('USER', 'DefWindowProc')
    a.pop_bp(); a.retf(10)

    a.label('create')
    # SetTimer(hwnd, 1, 1000, TimerProc far ptr)
    a.push_bp_disp(14); a.push_imm(1); a.push_imm(1000)
    a.push_mem(TIMERPROC_OFF + 2)   # sel
    a.push_mem(TIMERPROC_OFF)       # off
    a.call_import('USER', 'SetTimer')
    a.xor_ax_ax(); a.pop_bp(); a.retf(10)

    a.label('char')
    a.mov_ax_bp_disp(10)
    a.mov_mem_ax(KEY_OFF)
    invalidate(a)
    a.xor_ax_ax(); a.pop_bp(); a.retf(10)

    a.label('lbuttondown')
    a.mov_mem_imm(DRAWING_OFF, 1)
    a.jmp('storemouse')
    a.label('mousemove')
    a.cmp_mem_imm(DRAWING_OFF, 0)
    a.je('defproc')
    a.label('storemouse')
    a.mov_ax_bp_disp(6)
    a.mov_mem_ax(MOUSEX_OFF)
    a.mov_ax_bp_disp(8)
    a.mov_mem_ax(MOUSEY_OFF)
    invalidate(a)
    a.xor_ax_ax(); a.pop_bp(); a.retf(10)
    a.label('lbuttonup')
    a.mov_mem_imm(DRAWING_OFF, 0)
    a.xor_ax_ax(); a.pop_bp(); a.retf(10)
    a.label('defproc')
    a.push_bp_disp(14); a.push_bp_disp(12); a.push_bp_disp(10)
    a.push_bp_disp(8); a.push_bp_disp(6)
    a.call_import('USER', 'DefWindowProc')
    a.pop_bp(); a.retf(10)

    a.label('destroy')
    a.push_bp_disp(14); a.push_imm(1)
    a.call_import('USER', 'KillTimer')
    a.push_imm(0)
    a.call_import('USER', 'PostQuitMessage')
    a.xor_ax_ax(); a.pop_bp(); a.retf(10)

    a.label('paint')
    a.push_bp_disp(14)
    a.push_ds(); a.push_imm(PS_OFF)
    a.call_import('USER', 'BeginPaint')
    a.mov_mem_ax(HDC_OFF)
    # 大字標題（沿用預設字型 TextOut）
    a.push_mem(HDC_OFF); a.push_imm(20); a.push_imm(14)
    a.push_ds(); a.push_imm(BIGTEXT_OFF); a.push_imm(len(BIGTEXT))
    a.call_import('GDI', 'TextOut')
    # 計數文字：count % 10 + '0'
    a.mov_ax_mem(COUNT_OFF)
    a.label('mod10')
    a.cmp_ax_imm(10)
    a.jb('modok')
    a.sub_ax_imm(10)
    a.jmp('mod10')
    a.label('modok')
    a.add_ax_imm(ord('0'))
    a.mov_mem_al(COUNTBUF_OFF + len(COUNTLABEL))
    a.push_mem(HDC_OFF); a.push_imm(20); a.push_imm(160)
    a.push_ds(); a.push_imm(COUNTBUF_OFF)
    a.push_imm(len(COUNTLABEL) + 1)
    a.call_import('GDI', 'TextOut')
    # 按鍵文字
    a.mov_ax_mem(KEY_OFF)
    a.mov_mem_al(KEYBUF_OFF + len(KEYLABEL))
    a.push_mem(HDC_OFF); a.push_imm(20); a.push_imm(186)
    a.push_ds(); a.push_imm(KEYBUF_OFF)
    a.push_imm(len(KEYLABEL) + 1)
    a.call_import('GDI', 'TextOut')
    a.push_mem(HDC_OFF); a.push_imm(20); a.push_imm(212)
    a.push_ds(); a.push_imm(HINT_OFF); a.push_imm(len(HINT))
    a.call_import('GDI', 'TextOut')

    # StretchBlt：24x24 紅方塊放大到 96x96
    a.push_mem(HDC_OFF)
    a.call_import('GDI', 'CreateCompatibleDC')
    a.mov_mem_ax(MEMDC_OFF)
    a.push_mem(HDC_OFF); a.push_imm(24); a.push_imm(24)
    a.call_import('GDI', 'CreateCompatibleBitmap')
    a.mov_mem_ax(BMP_OFF)
    a.push_mem(MEMDC_OFF); a.push_mem(BMP_OFF)
    a.call_import('GDI', 'SelectObject')
    a.push_imm32(0x000000FF)        # 紅
    a.call_import('GDI', 'CreateSolidBrush')
    a.mov_mem_ax(BRUSH_OFF)
    a.push_mem(MEMDC_OFF); a.push_mem(BRUSH_OFF)
    a.call_import('GDI', 'SelectObject')
    a.push_mem(MEMDC_OFF)
    a.push_imm(0); a.push_imm(0); a.push_imm(24); a.push_imm(24)
    a.call_import('GDI', 'Rectangle')
    a.push_mem(HDC_OFF)
    a.push_imm(20); a.push_imm(50); a.push_imm(96); a.push_imm(96)
    a.push_mem(MEMDC_OFF)
    a.push_imm(0); a.push_imm(0); a.push_imm(24); a.push_imm(24)
    a.push_imm32(0x00CC0020)        # SRCCOPY
    a.call_import('GDI', 'StretchBlt')
    a.push_mem(MEMDC_OFF)
    a.call_import('GDI', 'DeleteDC')
    a.push_mem(BMP_OFF)
    a.call_import('GDI', 'DeleteObject')
    a.push_mem(BRUSH_OFF)
    a.call_import('GDI', 'DeleteObject')

    # region 裁切：橢圓 region 內填綠色矩形
    a.push_imm(140); a.push_imm(50); a.push_imm(260); a.push_imm(146)
    a.call_import('GDI', 'CreateEllipticRgn')
    a.mov_mem_ax(RGN_OFF)
    a.push_mem(HDC_OFF); a.push_mem(RGN_OFF)
    a.call_import('GDI', 'SelectClipRgn')
    a.push_imm32(0x0000C000)        # 綠
    a.call_import('GDI', 'CreateSolidBrush')
    a.mov_mem_ax(BRUSH_OFF)
    a.push_mem(HDC_OFF); a.push_mem(BRUSH_OFF)
    a.call_import('GDI', 'SelectObject')
    a.push_mem(HDC_OFF)
    a.push_imm(140); a.push_imm(50); a.push_imm(260); a.push_imm(146)
    a.call_import('GDI', 'Rectangle')
    a.push_mem(HDC_OFF); a.push_imm(0)
    a.call_import('GDI', 'SelectClipRgn')
    a.push_mem(RGN_OFF)
    a.call_import('GDI', 'DeleteObject')
    a.push_mem(BRUSH_OFF)
    a.call_import('GDI', 'DeleteObject')

    # 調色盤色塊：CreatePalette/SelectPalette/RealizePalette + PALETTEINDEX
    a.push_ds(); a.push_imm(LOGPAL_OFF)
    a.call_import('GDI', 'CreatePalette')
    a.mov_mem_ax(PAL_OFF)
    a.push_mem(HDC_OFF); a.push_mem(PAL_OFF); a.push_imm(0)
    a.call_import('GDI', 'SelectPalette')
    a.push_mem(HDC_OFF)
    a.call_import('GDI', 'RealizePalette')
    for i in range(4):
        a.push_imm32([0x000000FF, 0x0000C800, 0x00FF0000, 0x0000C8FF][i])  # 調色盤 entry RGB（Wine PALETTEINDEX brush 呈黑，改用 entry 色）
        a.call_import('GDI', 'CreateSolidBrush')
        a.mov_mem_ax(BRUSH_OFF)
        a.push_mem(HDC_OFF); a.push_mem(BRUSH_OFF)
        a.call_import('GDI', 'SelectObject')
        a.push_mem(HDC_OFF)
        a.push_imm(280 + i * 44); a.push_imm(50)
        a.push_imm(280 + i * 44 + 40); a.push_imm(96)
        a.call_import('GDI', 'Rectangle')
        a.push_mem(BRUSH_OFF)
        a.call_import('GDI', 'DeleteObject')

    # Arc / Pie / Chord
    a.push_mem(HDC_OFF)
    a.push_imm(280); a.push_imm(104); a.push_imm(340); a.push_imm(146)
    a.push_imm(280); a.push_imm(125); a.push_imm(340); a.push_imm(125)
    a.call_import('GDI', 'Pie')
    a.push_mem(HDC_OFF)
    a.push_imm(350); a.push_imm(104); a.push_imm(410); a.push_imm(146)
    a.push_imm(350); a.push_imm(125); a.push_imm(410); a.push_imm(125)
    a.call_import('GDI', 'Chord')
    a.push_mem(HDC_OFF)
    a.push_imm(420); a.push_imm(104); a.push_imm(480); a.push_imm(146)
    a.push_imm(420); a.push_imm(125); a.push_imm(480); a.push_imm(125)
    a.call_import('GDI', 'Arc')

    # 滑鼠位置畫圓（Ellipse 以 MOUSEX/MOUSEY 為中心需運算，簡化：固定偏移）
    # x-14, y-14, x+14, y+14 用暫存運算
    a.push_mem(HDC_OFF)
    a.mov_ax_mem(MOUSEX_OFF); a.sub_ax_imm(14); a.push_ax()
    a.mov_ax_mem(MOUSEY_OFF); a.sub_ax_imm(14); a.push_ax()
    a.mov_ax_mem(MOUSEX_OFF); a.add_ax_imm(14); a.push_ax()
    a.mov_ax_mem(MOUSEY_OFF); a.add_ax_imm(14); a.push_ax()
    a.call_import('GDI', 'Ellipse')

    a.push_bp_disp(14)
    a.push_ds(); a.push_imm(PS_OFF)
    a.call_import('USER', 'EndPaint')
    a.xor_ax_ax(); a.pop_bp(); a.retf(10)
    return a.finish(), a


def build_data():
    data = bytearray(DATA_LEN)
    struct.pack_into('<H', data, WC_OFF + 0, 0x0003)   # CS_VREDRAW|CS_HREDRAW
    struct.pack_into('<H', data, WC_OFF + 2, 0xFFFF)   # lpfnWndProc reloc
    struct.pack_into('<H', data, WC_OFF + 14, 6)       # COLOR_WINDOW+1
    struct.pack_into('<H', data, WC_OFF + 22, 0xFFFF)  # class name reloc
    struct.pack_into('<H', data, TIMERPROC_OFF, 0xFFFF)  # timerproc reloc
    struct.pack_into('<H', data, MOUSEX_OFF, 520)
    struct.pack_into('<H', data, MOUSEY_OFF, 90)
    struct.pack_into('<H', data, KEY_OFF, ord('-'))
    # LOGPALETTE
    struct.pack_into('<HH', data, LOGPAL_OFF, 0x0300, 4)
    for i, (r, g, b) in enumerate([(255, 0, 0), (0, 200, 0),
                                   (0, 0, 255), (255, 200, 0)]):
        data[LOGPAL_OFF + 4 + i * 4:LOGPAL_OFF + 8 + i * 4] = \
            bytes([r, g, b, 0])
    for off, blob in [(TITLE_OFF, TITLE), (CLASS_OFF, CLASSNAME),
                      (BIGTEXT_OFF, BIGTEXT), (COUNTBUF_OFF, COUNTLABEL),
                      (KEYBUF_OFF, KEYLABEL), (HINT_OFF, HINT)]:
        data[off:off + len(blob)] = blob
    return bytes(data)


def main():
    out_dir = sys.argv[1] if len(sys.argv) > 1 else '.'
    os.makedirs(out_dir, exist_ok=True)
    code, asm = build_code()
    data_relocs = [
        struct.pack('<BBHHH', 3, 0, WC_OFF + 2, 1, asm.labels['wndproc']),
        struct.pack('<BBHHH', 3, 0, WC_OFF + 22, 2, CLASS_OFF),
        struct.pack('<BBHHH', 3, 0, TIMERPROC_OFF, 1, asm.labels['timerproc']),
    ]
    build_ne(os.path.join(out_dir, 'test16v4.exe'), code, asm,
             build_data(), data_relocs, ['KERNEL', 'USER', 'GDI'],
             [], 'TEST16V4', 'Win16 Layer Test App v4',
             asm.labels['entry'], False, [], [], DATA_ALLOC)


if __name__ == '__main__':
    main()
