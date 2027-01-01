#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""產生 Win16 轉換層第六輪測試程式 test16v6.exe。

不用微軟原版檔案：手寫 x86-16 機器碼 + NE 組裝（沿用 v3 build_ne），
資源含選單（RT_MENU）與快捷鍵表（RT_ACCELERATOR）。
行為：
- FPU：finit/fldpi/fild/fmul/fmulp/fistp 計算圓面積（r=10 → 314），
  fsqrt(144)=12，結果顯示於畫面
- 快捷鍵：LoadAccelerators 載入資源，訊息迴圈以 PeekMessage 取訊息，
  TranslateAccelerator 轉 Ctrl+O → WM_COMMAND 201（計數顯示），
  F1 → WM_COMMAND 202
- 繪圖：FillRect（藍）、FrameRect（紅框）、DrawFocusRect（虛線框）、
  ExtTextOut、GetTextExtentPoint
- caret：CreateCaret/SetCaretPos/ShowCaret，SetCaretBlinkTime 拉長
- 選單列：檔案（開啟 Ctrl+O / 結束）、說明（關於）

用法：python make_test16_v6.py [輸出目錄]
"""
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from make_test16_v5 import Asm5  # noqa: E402
from make_test16_v3 import build_ne  # noqa: E402


class Asm6(Asm5):
    pass


# 資料段佈局
WC_OFF = 0x0000
MSG_OFF = 0x0020
PS_OFF = 0x0040
HWND_OFF = 0x0060
HINST_OFF = 0x0062
HDC_OFF = 0x0064
HMENU_OFF = 0x0066
HACCEL_OFF = 0x0068
BRUSH_OFF = 0x006A
AREA_OFF = 0x006C        # dword: FPU 圓面積整數結果
SQRT_OFF = 0x0070        # word: fsqrt 結果
OPENCOUNT_OFF = 0x0072   # Ctrl+O / 選單開啟計數
F1COUNT_OFF = 0x0074
RADIUS_OFF = 0x0076      # word: 10
SQRTIN_OFF = 0x0078      # word: 144
RECT1_OFF = 0x0080       # RECT16 FillRect
RECT2_OFF = 0x0088       # RECT16 FrameRect
RECT3_OFF = 0x0090       # RECT16 DrawFocusRect
SIZE_OFF = 0x0098        # SIZE16 GetTextExtentPoint 結果
TITLE_OFF = 0x00C0
CLASS_OFF = 0x0100
BIGTEXT_OFF = 0x0140
AREATEXT_OFF = 0x01C0    # 「FPU 圓面積 r=10：NNN（應為 314）」
SQRTTEXT_OFF = 0x0240    # 「fsqrt(144)=NN」
STATUSTEXT_OFF = 0x02A0  # 「Ctrl+O 開啟次數：N F1 次數：N」
HINTTEXT_OFF = 0x0340
DATA_LEN = 0x0400
DATA_ALLOC = 0x8000

TITLE = 'Win16 轉換層測試 v6'.encode('big5')
CLASSNAME = b'Test16V6Class'
BIGTEXT = '第六輪：FPU＋快捷鍵＋矩形繪圖'.encode('big5')
AREALABEL = 'FPU 圓面積 r=10：'.encode('big5')
AREATAIL = '（應為 314）'.encode('big5')
SQRTLABEL = 'fsqrt(144)=' .encode('big5')
OPENLABEL = 'Ctrl+O 開啟次數：'.encode('big5')
F1LABEL = ' F1 次數：'.encode('big5')
HINTTEXT = '按 Ctrl+O 或 F1 測試快捷鍵；FillRect/FrameRect/DrawFocusRect'.encode('big5')

AREA_DIGITS = len(AREALABEL)
AREA_LEN = AREA_DIGITS + 3 + len(AREATAIL)
SQRT_DIGITS = len(SQRTLABEL)
SQRT_LEN = SQRT_DIGITS + 2
OPEN_DIGIT = len(OPENLABEL)
F1_DIGIT = OPEN_DIGIT + 1 + len(F1LABEL)
STATUS_LEN = F1_DIGIT + 1


def menu_template():
    def item(flags, id_, text):
        out = struct.pack('<H', flags)
        if not (flags & 0x10):
            out += struct.pack('<H', id_)
        out += text.encode('big5') + b'\x00'
        return out
    out = struct.pack('<HH', 0, 0)
    out += item(0x10, 0, '檔案(&F)')
    out += item(0x0000, 201, '開啟(&O)\tCtrl+O')
    out += item(0x0800, 0, '')
    out += item(0x0080, 203, '結束(&X)')
    out += item(0x0090, 0, '說明(&H)')
    out += item(0x0080, 202, '關於(&A)')
    return out


def accelerator_table():
    # 每筆 5 bytes：fVirt, key, cmd；最後一筆 fVirt |= 0x80
    return b''.join([
        struct.pack('<BHH', 0x09, ord('O'), 201),   # FVIRTKEY|FCONTROL
        struct.pack('<BHH', 0x81, 0x70, 202),       # FVIRTKEY|FLAST, F1
    ])


def invalidate(a):
    a.push_mem(HWND_OFF)
    a.push_imm(0); a.push_imm(0)
    a.push_imm(1)
    a.call_import('USER', 'InvalidateRect')


def build_code():
    a = Asm6()
    a.label('entry')
    # --- FPU 計算 ---
    a.raw(0xDB, 0xE3)                    # finit
    a.raw(0xD9, 0xEB)                    # fldpi
    a.raw(0xDF, 0x06); a.imm16(RADIUS_OFF)   # fild word [r]
    a.raw(0xD8, 0xC8)                    # fmul st, st(0)
    a.raw(0xDE, 0xC9)                    # fmulp st(1), st
    a.raw(0xDB, 0x1E); a.imm16(AREA_OFF)     # fistp dword [area]
    a.raw(0xDF, 0x06); a.imm16(SQRTIN_OFF)   # fild word [144]
    a.raw(0xD9, 0xFA)                    # fsqrt
    a.raw(0xDF, 0x1E); a.imm16(SQRT_OFF)     # fistp word [sqrt]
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
    a.push_mem(HINST_OFF); a.push_imm(0); a.push_imm(1)
    a.call_import('USER', 'LoadAccelerators')
    a.mov_mem_ax(HACCEL_OFF)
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
    a.push_mem(HWND_OFF); a.push_imm(1)
    a.call_import('USER', 'ShowWindow')
    a.push_mem(HWND_OFF)
    a.call_import('USER', 'UpdateWindow')
    a.push_mem(HWND_OFF)
    a.call_import('USER', 'SetFocus')
    # --- PeekMessage 迴圈 + TranslateAccelerator ---
    a.label('msgloop')
    a.push_ds(); a.push_imm(MSG_OFF)
    a.push_imm(0); a.push_imm(0); a.push_imm(0)
    a.push_imm(1)                        # PM_REMOVE
    a.call_import('USER', 'PeekMessage')
    a.test_ax_ax(); a.je('waitmsg')
    # WM_QUIT（0x0012）檢查：cmp word [MSG+2], 0x12
    a.emit(0x81, 0x3E); a.imm16(MSG_OFF + 2); a.imm16(0x0012)
    a.je('exit')
    a.push_mem(HWND_OFF)
    a.push_mem(HACCEL_OFF)
    a.push_ds(); a.push_imm(MSG_OFF)
    a.call_import('USER', 'TranslateAccelerator')
    a.test_ax_ax(); a.jne('msgloop')
    a.push_ds(); a.push_imm(MSG_OFF)
    a.call_import('USER', 'TranslateMessage')
    a.push_ds(); a.push_imm(MSG_OFF)
    a.call_import('USER', 'DispatchMessage')
    a.jmp('msgloop')
    a.label('waitmsg')
    a.call_import('USER', 'WaitMessage')
    a.jmp('msgloop')
    a.label('exit')
    a.xor_ax_ax()
    a.retf(10)

    # --- WndProc ---
    a.label('wndproc')
    a.push_bp(); a.mov_bp_sp()
    a.cmp_bp_disp_imm(12, 0x0001)   # WM_CREATE
    a.je('create')
    a.cmp_bp_disp_imm(12, 0x000F)   # WM_PAINT
    a.je('paint')
    a.cmp_bp_disp_imm(12, 0x0002)   # WM_DESTROY
    a.je('destroy')
    a.cmp_bp_disp_imm(12, 0x0111)   # WM_COMMAND
    a.je('command')
    a.cmp_bp_disp_imm(12, 0x0007)   # WM_SETFOCUS
    a.je('setfocus')
    a.push_bp_disp(14); a.push_bp_disp(12); a.push_bp_disp(10)
    a.push_bp_disp(8); a.push_bp_disp(6)
    a.call_import('USER', 'DefWindowProc')
    a.pop_bp(); a.retf(10)

    a.label('create')
    a.push_imm(10000)
    a.call_import('USER', 'SetCaretBlinkTime')
    a.xor_ax_ax(); a.pop_bp(); a.retf(10)

    a.label('setfocus')
    a.push_bp_disp(14); a.push_imm(0); a.push_imm(3); a.push_imm(18)
    a.call_import('USER', 'CreateCaret')
    a.push_imm(16); a.push_imm(140)
    a.call_import('USER', 'SetCaretPos')
    a.push_bp_disp(14)
    a.call_import('USER', 'ShowCaret')
    a.xor_ax_ax(); a.pop_bp(); a.retf(10)

    a.label('command')
    a.cmp_bp_disp_imm(10, 201)
    a.je('cmdopen')
    a.cmp_bp_disp_imm(10, 202)
    a.je('cmdf1')
    a.cmp_bp_disp_imm(10, 203)
    a.je('cmdexit')
    a.xor_ax_ax(); a.pop_bp(); a.retf(10)
    a.label('cmdopen')
    a.inc_mem(OPENCOUNT_OFF)
    invalidate(a)
    a.xor_ax_ax(); a.pop_bp(); a.retf(10)
    a.label('cmdf1')
    a.inc_mem(F1COUNT_OFF)
    invalidate(a)
    a.xor_ax_ax(); a.pop_bp(); a.retf(10)
    a.label('cmdexit')
    a.push_bp_disp(14)
    a.call_import('USER', 'DestroyWindow')
    a.xor_ax_ax(); a.pop_bp(); a.retf(10)

    a.label('destroy')
    a.call_import('USER', 'DestroyCaret')
    a.push_imm(0)
    a.call_import('USER', 'PostQuitMessage')
    a.xor_ax_ax(); a.pop_bp(); a.retf(10)

    a.label('paint')
    a.push_bp_disp(14)
    a.push_ds(); a.push_imm(PS_OFF)
    a.call_import('USER', 'BeginPaint')
    a.mov_mem_ax(HDC_OFF)
    # 標題（ExtTextOut）
    a.push_mem(HDC_OFF); a.push_imm(16); a.push_imm(10)
    a.push_imm(0); a.push_imm(0); a.push_imm(0)
    a.push_ds(); a.push_imm(BIGTEXT_OFF); a.push_imm(len(BIGTEXT))
    a.push_imm(0); a.push_imm(0)
    a.call_import('GDI', 'ExtTextOut')
    # 面積三位數
    a.mov_ax_mem(AREA_OFF)
    a.emit(0x31, 0xC9)              # xor cx,cx（百位數）
    a.label('hundreds')
    a.cmp_ax_imm(100)
    a.jb('hundredsdone')
    a.sub_ax_imm(100)
    a.emit(0x41)                    # inc cx
    a.jmp('hundreds')
    a.label('hundredsdone')
    a.emit(0x50)                    # push ax（餘數）
    a.emit(0x89, 0xC8)              # mov ax,cx
    a.add_ax_imm(ord('0'))
    a.mov_mem_al(AREATEXT_OFF + AREA_DIGITS)
    a.emit(0x58)                    # pop ax
    a.emit(0x31, 0xC9)
    a.label('tens')
    a.cmp_ax_imm(10)
    a.jb('tensdone')
    a.sub_ax_imm(10)
    a.emit(0x41)
    a.jmp('tens')
    a.label('tensdone')
    a.add_ax_imm(ord('0'))
    a.mov_mem_al(AREATEXT_OFF + AREA_DIGITS + 2)
    a.emit(0x89, 0xC8)
    a.add_ax_imm(ord('0'))
    a.mov_mem_al(AREATEXT_OFF + AREA_DIGITS + 1)
    a.push_mem(HDC_OFF); a.push_imm(16); a.push_imm(36)
    a.push_ds(); a.push_imm(AREATEXT_OFF); a.push_imm(AREA_LEN)
    a.call_import('GDI', 'TextOut')
    # sqrt 兩位數
    a.mov_ax_mem(SQRT_OFF)
    a.emit(0x31, 0xC9)
    a.label('sqrttens')
    a.cmp_ax_imm(10)
    a.jb('sqrttensdone')
    a.sub_ax_imm(10)
    a.emit(0x41)
    a.jmp('sqrttens')
    a.label('sqrttensdone')
    a.add_ax_imm(ord('0'))
    a.mov_mem_al(SQRTTEXT_OFF + SQRT_DIGITS + 1)
    a.emit(0x89, 0xC8)
    a.add_ax_imm(ord('0'))
    a.mov_mem_al(SQRTTEXT_OFF + SQRT_DIGITS)
    a.push_mem(HDC_OFF); a.push_imm(16); a.push_imm(62)
    a.push_ds(); a.push_imm(SQRTTEXT_OFF); a.push_imm(SQRT_LEN)
    a.call_import('GDI', 'TextOut')
    # 狀態列計數
    a.mov_ax_mem(OPENCOUNT_OFF)
    a.add_ax_imm(ord('0'))
    a.mov_mem_al(STATUSTEXT_OFF + OPEN_DIGIT)
    a.mov_ax_mem(F1COUNT_OFF)
    a.add_ax_imm(ord('0'))
    a.mov_mem_al(STATUSTEXT_OFF + F1_DIGIT)
    a.push_mem(HDC_OFF); a.push_imm(16); a.push_imm(88)
    a.push_ds(); a.push_imm(STATUSTEXT_OFF); a.push_imm(STATUS_LEN)
    a.call_import('GDI', 'TextOut')
    # GetTextExtentPoint（驗證呼叫，結果不顯示）
    a.push_mem(HDC_OFF)
    a.push_ds(); a.push_imm(BIGTEXT_OFF); a.push_imm(len(BIGTEXT))
    a.push_ds(); a.push_imm(SIZE_OFF)
    a.call_import('GDI', 'GetTextExtentPoint')
    # FillRect 藍
    a.push_imm32(0x00FF0000)
    a.call_import('GDI', 'CreateSolidBrush')
    a.mov_mem_ax(BRUSH_OFF)
    a.push_mem(HDC_OFF)
    a.push_ds(); a.push_imm(RECT1_OFF)
    a.push_mem(BRUSH_OFF)
    a.call_import('USER', 'FillRect')
    a.push_mem(BRUSH_OFF)
    a.call_import('GDI', 'DeleteObject')
    # FrameRect 紅框
    a.push_imm32(0x000000FF)
    a.call_import('GDI', 'CreateSolidBrush')
    a.mov_mem_ax(BRUSH_OFF)
    a.push_mem(HDC_OFF)
    a.push_ds(); a.push_imm(RECT2_OFF)
    a.push_mem(BRUSH_OFF)
    a.call_import('USER', 'FrameRect')
    a.push_mem(BRUSH_OFF)
    a.call_import('GDI', 'DeleteObject')
    # DrawFocusRect
    a.push_mem(HDC_OFF)
    a.push_ds(); a.push_imm(RECT3_OFF)
    a.call_import('USER', 'DrawFocusRect')
    # 提示文字
    a.push_mem(HDC_OFF); a.push_imm(16); a.push_imm(300)
    a.push_ds(); a.push_imm(HINTTEXT_OFF); a.push_imm(len(HINTTEXT))
    a.call_import('GDI', 'TextOut')
    a.push_bp_disp(14)
    a.push_ds(); a.push_imm(PS_OFF)
    a.call_import('USER', 'EndPaint')
    # 確保 caret 可見（截圖驗證）
    a.push_bp_disp(14)
    a.call_import('USER', 'ShowCaret')
    a.xor_ax_ax(); a.pop_bp(); a.retf(10)
    return a.finish(), a


def build_data():
    data = bytearray(DATA_LEN)
    struct.pack_into('<H', data, WC_OFF + 0, 0x0003)   # CS_HREDRAW|VREDRAW
    struct.pack_into('<H', data, WC_OFF + 2, 0xFFFF)   # wndproc reloc
    struct.pack_into('<H', data, WC_OFF + 14, 6)       # COLOR_WINDOW+1
    struct.pack_into('<H', data, WC_OFF + 22, 0xFFFF)  # class reloc
    struct.pack_into('<H', data, RADIUS_OFF, 10)
    struct.pack_into('<H', data, SQRTIN_OFF, 144)
    struct.pack_into('<hhhh', data, RECT1_OFF, 16, 170, 180, 260)
    struct.pack_into('<hhhh', data, RECT2_OFF, 210, 170, 374, 260)
    struct.pack_into('<hhhh', data, RECT3_OFF, 404, 170, 568, 260)
    areatext = AREALABEL + b'000' + AREATAIL
    assert len(areatext) == AREA_LEN
    sqrttext = SQRTLABEL + b'00'
    status = OPENLABEL + b'0' + F1LABEL + b'0'
    assert len(status) == STATUS_LEN
    for off, blob in [(TITLE_OFF, TITLE), (CLASS_OFF, CLASSNAME),
                      (BIGTEXT_OFF, BIGTEXT), (AREATEXT_OFF, areatext),
                      (SQRTTEXT_OFF, sqrttext),
                      (STATUSTEXT_OFF, status), (HINTTEXT_OFF, HINTTEXT)]:
        data[off:off + len(blob)] = blob
    return bytes(data)


def main():
    out_dir = sys.argv[1] if len(sys.argv) > 1 else '.'
    os.makedirs(out_dir, exist_ok=True)
    code, asm = build_code()
    data_relocs = [
        struct.pack('<BBHHH', 3, 0, WC_OFF + 2, 1, asm.labels['wndproc']),
        struct.pack('<BBHHH', 3, 0, WC_OFF + 22, 2, CLASS_OFF),
    ]
    resources = [
        (4, 1, menu_template()),        # RT_MENU
        (9, 1, accelerator_table()),    # RT_ACCELERATOR
    ]
    build_ne(os.path.join(out_dir, 'test16v6.exe'), code, asm,
             build_data(), data_relocs,
             ['KERNEL', 'USER', 'GDI'],
             resources, 'TEST16V6', 'Win16 Layer Test App v6',
             asm.labels['entry'], False, [], [], DATA_ALLOC)


if __name__ == '__main__':
    main()
