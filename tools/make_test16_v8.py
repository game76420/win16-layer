#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""產生 Win16 轉換層第八輪綜合測試程式 test16v8.exe（迷你記事本）。

不用微軟原版檔案：手寫 x86-16 機器碼 + NE 組裝（沿用 v3 build_ne）。
接近真實應用的完整流程：
- by ordinal import 實測：USER.#13 GetTickCount、KERNEL.#47 GetModuleHandle
  （reloc flags=1，名稱以 '#ordinal' 表示，見 make_test16_v3.build_ne）
- OLE2 OleInitialize/OleUninitialize、WINSOCK WSAStartup/socket/
  closesocket/WSACleanup、TOOLHELP TimerCount（第八輪新模組）
- 選單（檔案：開啟 Ctrl+O／儲存 Ctrl+S／結束；說明：關於 F1）
- EDIT 多行控制項 + STATIC 狀態列，WM_SIZE 自動排版
- 開啟/儲存走 COMMDLG GetOpenFileName/GetSaveFileName + KERNEL _lopen/
  _lread/_lcreat/_lwrite/_lclose
- 關於對話框（RT_DIALOG 資源 + DlgProc + EndDialog）
- 快捷鍵表 RT_ACCELERATOR + TranslateAccelerator 訊息迴圈

用法：python make_test16_v8.py [輸出目錄]
"""
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from make_test16_v7 import Asm7  # noqa: E402
from make_test16_v3 import build_ne  # noqa: E402

# 資料段佈局
WC_OFF = 0x0000
MSG_OFF = 0x0020
PS_OFF = 0x0040
HWND_OFF = 0x0060
HINST_OFF = 0x0062
HMENU_OFF = 0x0064
HACCEL_OFF = 0x0066
EDIT_OFF = 0x0068
STATUS_OFF = 0x006A
TICK_OFF = 0x006C        # dword
OLEOK_OFF = 0x0070
SOCKOK_OFF = 0x0072
TIMEROK_OFF = 0x0074
FHANDLE_OFF = 0x0076
FLEN_OFF = 0x0078
DLGPROC_OFF = 0x007A     # far ptr（reloc）
WSADATA_OFF = 0x0F00     # WSADATA16 共 398 bytes，獨立區避免覆寫字串
TIMERINFO_OFF = 0x00C0   # 16 bytes
TITLE_OFF = 0x0100
CLASS_OFF = 0x0140
EDITCLASS_OFF = 0x0160
STATICCLASS_OFF = 0x0180
STATUSTEXT_OFF = 0x01A0
OPENED_OFF = 0x0240
SAVED_OFF = 0x02A0
INITIAL_OFF = 0x0300
FILTER_OFF = 0x0400
OFNTITLE_OFF = 0x0460
DEFEXT_OFF = 0x04A0
OFN_OFF = 0x0500         # OPENFILENAME16，0x50 bytes
FILENAME_OFF = 0x0580    # 260 bytes
FILEBUF_OFF = 0x0700     # 2048 bytes
DATA_LEN = 0x1100
DATA_ALLOC = 0x8000

TITLE = '迷你記事本 - Win16 轉換層測試 v8'.encode('big5')
CLASSNAME = b'Test16V8Class'
STATUSLABEL = '就緒。ordinal/OLE/WinSock/TOOLHELP 旗標見內文首行。'.encode('big5')
OPENED = '已開啟檔案。'.encode('big5')
SAVED = '已儲存檔案。'.encode('big5')
INITIAL = ('第八輪綜合測試：迷你記事本\r\n'
           '旗標 Ordinal:0 OLE:0 Sock:0 Timer:0\r\n'
           '選單「檔案>開啟/儲存」走 COMMDLG，Ctrl+O / Ctrl+S 快捷鍵，'
           'F1 開啟關於對話框。\r\n'
           '這是 EDIT 多行控制項，可直接打字編輯。').encode('big5')
FILTER = ('文字檔 (*.txt)\x00*.txt\x00所有檔案 (*.*)\x00*.*\x00\x00'
          ).encode('big5')
OFNTITLE = '開啟文字檔'.encode('big5')
DEFEXT = b'txt'

POS_ORDINAL = INITIAL.index(b'Ordinal:') + len(b'Ordinal:')
POS_OLE = INITIAL.index(b'OLE:') + len(b'OLE:')
POS_SOCK = INITIAL.index(b'Sock:') + len(b'Sock:')
POS_TIMER = INITIAL.index(b'Timer:') + len(b'Timer:')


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
    out += item(0x0000, 202, '儲存(&S)\tCtrl+S')
    out += item(0x0800, 0, '')
    out += item(0x0080, 203, '結束(&X)')
    out += item(0x0090, 0, '說明(&H)')
    out += item(0x0080, 204, '關於(&A)\tF1')
    return out


def accelerator_table():
    # 每筆 5 bytes：fVirt, key, cmd；最後一筆 fVirt |= 0x80
    return b''.join([
        struct.pack('<BHH', 0x09, ord('O'), 201),   # FVIRTKEY|FCONTROL
        struct.pack('<BHH', 0x09, ord('S'), 202),
        struct.pack('<BHH', 0x81, 0x70, 204),       # FVIRTKEY|FLAST, F1
    ])


def dialog_template():
    style = 0x80C80040  # WS_POPUP|WS_CAPTION|WS_SYSMENU|DS_SETFONT
    out = struct.pack('<I B hhhh', style, 4, 0, 0, 240, 110)
    out += b'\x00'          # menu: none
    out += b'\x00'          # class: default
    out += '關於迷你記事本'.encode('big5') + b'\x00'
    out += struct.pack('<H', 9) + b'MS Sans Serif\x00'

    def ctl(x, y, cx, cy, id_, style_, atom, title):
        return (struct.pack('<hhhhhI', x, y, cx, cy, id_, style_) +
                struct.pack('<HH', 0xFFFF, atom) +
                title.encode('big5') + b'\x00' + b'\x00')
    out += ctl(10, 10, 220, 12, -1, 0x50000000, 0x82,
               'Win16 轉換層第八輪綜合測試')
    out += ctl(10, 26, 220, 12, -1, 0x50000000, 0x82,
               'ordinal 校正 + OLE + WinSock + TOOLHELP')
    out += ctl(10, 42, 220, 12, -1, 0x50000000, 0x82,
               '迷你記事本：選單/EDIT/COMMDLG/快捷鍵')
    out += ctl(95, 78, 50, 16, 1, 0x50000001, 0x80, '確定')
    return out


def set_flag(a, mem_off, pos):
    a.cmp_mem_imm(mem_off, 0)
    a.je(f'skipflag{pos}')
    a.mov_mem_imm8(INITIAL_OFF + pos, ord('1'))
    a.label(f'skipflag{pos}')


def create_control(a, cls_off, text_off, style, x, y, w, h, ctl_id, store):
    a.push_ds(); a.push_imm(cls_off)
    a.push_ds(); a.push_imm(text_off)
    a.push_imm32(style)
    a.push_imm(x); a.push_imm(y); a.push_imm(w); a.push_imm(h)
    a.push_mem(HWND_OFF)
    a.push_imm(ctl_id)
    a.push_mem(HINST_OFF)
    a.push_imm(0); a.push_imm(0)
    a.call_import('USER', 'CreateWindow')
    a.mov_mem_ax(store)


def fill_ofn(a):
    """把 OPENFILENAME16 的 far ptr segment 與 hwndOwner 填好。"""
    a.mov_ax_mem(HWND_OFF)
    a.mov_mem_ax(OFN_OFF + 4)
    for field in (8, 24, 44, 56):
        a.emit(0x8C, 0xD8)              # mov ax, ds
        a.mov_mem_ax(OFN_OFF + field + 2)


def build_code():
    a = Asm7()
    a.label('entry')
    # --- by ordinal：USER.#13 GetTickCount ---
    a.call_import('USER', '#13')
    a.mov_mem_ax(TICK_OFF)
    a.mov_mem_dx(TICK_OFF + 2)
    a.test_ax_ax()
    a.je('tickzero')
    a.mov_mem_imm8(INITIAL_OFF + POS_ORDINAL, ord('1'))
    a.label('tickzero')
    # --- by ordinal：KERNEL.#47 GetModuleHandle(NULL) ---
    a.push_imm(0); a.push_imm(0)
    a.call_import('KERNEL', '#47')
    a.mov_mem_ax(WC_OFF + 10)
    a.mov_mem_ax(HINST_OFF)
    # --- OLE2 OleInitialize(NULL) ---
    a.push_imm(0); a.push_imm(0)
    a.call_import('OLE2', 'OleInitialize')
    a.test_ax_ax()
    a.jne('oledone')
    a.mov_mem_imm(OLEOK_OFF, 1)
    a.label('oledone')
    # --- WINSOCK WSAStartup/socket/closesocket/WSACleanup ---
    a.push_imm(0x0101)
    a.push_ds(); a.push_imm(WSADATA_OFF)
    a.call_import('WINSOCK', 'WSAStartup')
    a.test_ax_ax()
    a.jne('sockdone')
    a.push_imm(2); a.push_imm(1); a.push_imm(6)
    a.call_import('WINSOCK', 'socket')
    a.cmp_ax_imm(0xFFFF)
    a.je('sockcleanup')
    a.mov_mem_imm(SOCKOK_OFF, 1)
    a.push_ax()
    a.call_import('WINSOCK', 'closesocket')
    a.label('sockcleanup')
    a.call_import('WINSOCK', 'WSACleanup')
    a.label('sockdone')
    # --- TOOLHELP TimerCount ---
    a.push_ds(); a.push_imm(TIMERINFO_OFF)
    a.call_import('TOOLHELP', 'TimerCount')
    a.mov_mem_ax(TIMEROK_OFF)
    # --- 旗標寫入內文 ---
    set_flag(a, OLEOK_OFF, POS_OLE)
    set_flag(a, SOCKOK_OFF, POS_SOCK)
    set_flag(a, TIMEROK_OFF, POS_TIMER)
    # --- 視窗 ---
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
    a.push_imm(60); a.push_imm(40); a.push_imm(780); a.push_imm(540)
    a.push_imm(0)
    a.push_mem(HMENU_OFF)
    a.push_mem(HINST_OFF)
    a.push_imm(0); a.push_imm(0)
    a.call_import('USER', 'CreateWindow')
    a.mov_mem_ax(HWND_OFF)
    a.test_ax_ax(); a.je('exit')
    # EDIT 多行 + STATIC 狀態列
    create_control(a, EDITCLASS_OFF, INITIAL_OFF, 0x50A00044,
                   8, 8, 740, 415, 101, EDIT_OFF)
    create_control(a, STATICCLASS_OFF, STATUSTEXT_OFF, 0x50000000,
                   8, 431, 740, 22, 102, STATUS_OFF)
    a.push_mem(HWND_OFF); a.push_imm(1)
    a.call_import('USER', 'ShowWindow')
    a.push_mem(HWND_OFF)
    a.call_import('USER', 'UpdateWindow')
    a.push_mem(EDIT_OFF)
    a.call_import('USER', 'SetFocus')
    # --- 訊息迴圈 + 快捷鍵 ---
    a.label('msgloop')
    a.push_ds(); a.push_imm(MSG_OFF)
    a.push_imm(0); a.push_imm(0); a.push_imm(0)
    a.call_import('USER', 'GetMessage')
    a.test_ax_ax(); a.je('exit')
    a.cmp_ax_imm(0xFFFF); a.je('exit')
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
    a.label('exit')
    a.call_import('OLE2', 'OleUninitialize')
    a.xor_ax_ax()
    a.retf(10)

    # --- DlgProc（關於）---
    a.label('dlgproc')
    a.push_bp(); a.mov_bp_sp()
    a.cmp_bp_disp_imm(12, 0x0111)   # WM_COMMAND
    a.je('dlgcmd')
    a.cmp_bp_disp_imm(12, 0x0010)   # WM_CLOSE
    a.je('dlgclose')
    a.xor_ax_ax(); a.pop_bp(); a.retf(10)
    a.label('dlgcmd')
    a.cmp_bp_disp_imm(10, 1)        # IDOK
    a.je('dlgclose')
    a.cmp_bp_disp_imm(10, 2)        # IDCANCEL
    a.je('dlgclose')
    a.xor_ax_ax(); a.pop_bp(); a.retf(10)
    a.label('dlgclose')
    a.push_bp_disp(14)
    a.push_imm(1)
    a.call_import('USER', 'EndDialog')
    a.mov_ax_imm(1); a.pop_bp(); a.retf(10)

    # --- WndProc ---
    a.label('wndproc')
    a.push_bp(); a.mov_bp_sp()
    a.cmp_bp_disp_imm(12, 0x0005)   # WM_SIZE
    a.je('size')
    a.cmp_bp_disp_imm(12, 0x0002)   # WM_DESTROY
    a.je('destroy')
    a.cmp_bp_disp_imm(12, 0x0111)   # WM_COMMAND
    a.je('command')
    a.push_bp_disp(14); a.push_bp_disp(12); a.push_bp_disp(10)
    a.push_bp_disp(8); a.push_bp_disp(6)
    a.call_import('USER', 'DefWindowProc')
    a.pop_bp(); a.retf(10)

    a.label('size')
    # MoveWindow(edit, 8, 8, width-16, height-48, TRUE)
    a.push_mem(EDIT_OFF)
    a.push_imm(8); a.push_imm(8)
    a.mov_ax_bp_disp(6)             # width
    a.sub_ax_imm(16)
    a.push_ax()
    a.mov_ax_bp_disp(8)             # height
    a.sub_ax_imm(56)
    a.push_ax()
    a.push_imm(1)
    a.call_import('USER', 'MoveWindow')
    # MoveWindow(status, 8, height-32, width-16, 22, TRUE)
    a.push_mem(STATUS_OFF)
    a.push_imm(8)
    a.mov_ax_bp_disp(8)
    a.sub_ax_imm(40)
    a.push_ax()
    a.mov_ax_bp_disp(6)
    a.sub_ax_imm(16)
    a.push_ax()
    a.push_imm(22)
    a.push_imm(1)
    a.call_import('USER', 'MoveWindow')
    a.xor_ax_ax(); a.pop_bp(); a.retf(10)

    a.label('command')
    a.cmp_bp_disp_imm(10, 201)
    a.je('cmdopen')
    a.cmp_bp_disp_imm(10, 202)
    a.je('cmdsave')
    a.cmp_bp_disp_imm(10, 203)
    a.je('cmdexit')
    a.cmp_bp_disp_imm(10, 204)
    a.je('cmdabout')
    a.xor_ax_ax(); a.pop_bp(); a.retf(10)

    a.label('cmdexit')
    a.push_bp_disp(14)
    a.call_import('USER', 'DestroyWindow')
    a.xor_ax_ax(); a.pop_bp(); a.retf(10)

    a.label('cmdabout')
    a.push_mem(HINST_OFF)
    a.push_imm(0); a.push_imm(1)
    a.push_bp_disp(14)
    a.push_mem(DLGPROC_OFF + 2)
    a.push_mem(DLGPROC_OFF)
    a.call_import('USER', 'DialogBox')
    a.xor_ax_ax(); a.pop_bp(); a.retf(10)

    a.label('cmdopen')
    fill_ofn(a)
    a.push_ds(); a.push_imm(OFN_OFF)
    a.call_import('COMMDLG', 'GetOpenFileName')
    a.test_ax_ax(); a.je('cmddone')
    a.push_ds(); a.push_imm(FILENAME_OFF)
    a.push_imm(0)                   # OF_READ
    a.call_import('KERNEL', '_lopen')
    a.cmp_ax_imm(0xFFFF); a.je('cmddone')
    a.mov_mem_ax(FHANDLE_OFF)
    a.push_ax()
    a.push_ds(); a.push_imm(FILEBUF_OFF)
    a.push_imm(2000)
    a.call_import('KERNEL', '_lread')
    a.emit(0x89, 0xC3)              # mov bx, ax
    a.emit(0xC6, 0x87)              # mov byte [bx+FILEBUF], 0
    a.imm16(FILEBUF_OFF); a.emit(0)
    a.push_mem(FHANDLE_OFF)
    a.call_import('KERNEL', '_lclose')
    a.push_mem(EDIT_OFF)
    a.push_ds(); a.push_imm(FILEBUF_OFF)
    a.call_import('USER', 'SetWindowText')
    a.push_mem(STATUS_OFF)
    a.push_ds(); a.push_imm(OPENED_OFF)
    a.call_import('USER', 'SetWindowText')
    a.label('cmddone')
    a.xor_ax_ax(); a.pop_bp(); a.retf(10)

    a.label('cmdsave')
    fill_ofn(a)
    a.push_ds(); a.push_imm(OFN_OFF)
    a.call_import('COMMDLG', 'GetSaveFileName')
    a.test_ax_ax(); a.je('cmddone2')
    a.push_mem(EDIT_OFF)
    a.push_ds(); a.push_imm(FILEBUF_OFF)
    a.push_imm(2000)
    a.call_import('USER', 'GetWindowText')
    a.mov_mem_ax(FLEN_OFF)
    a.push_ds(); a.push_imm(FILENAME_OFF)
    a.push_imm(0)
    a.call_import('KERNEL', '_lcreat')
    a.cmp_ax_imm(0xFFFF); a.je('cmddone2')
    a.mov_mem_ax(FHANDLE_OFF)
    a.push_ax()
    a.push_ds(); a.push_imm(FILEBUF_OFF)
    a.push_mem(FLEN_OFF)
    a.call_import('KERNEL', '_lwrite')
    a.push_mem(FHANDLE_OFF)
    a.call_import('KERNEL', '_lclose')
    a.push_mem(STATUS_OFF)
    a.push_ds(); a.push_imm(SAVED_OFF)
    a.call_import('USER', 'SetWindowText')
    a.label('cmddone2')
    a.xor_ax_ax(); a.pop_bp(); a.retf(10)

    a.label('destroy')
    a.push_imm(0)
    a.call_import('USER', 'PostQuitMessage')
    a.xor_ax_ax(); a.pop_bp(); a.retf(10)
    return a.finish(), a


def build_data():
    data = bytearray(DATA_LEN)
    struct.pack_into('<H', data, WC_OFF + 0, 0x0003)   # CS_VREDRAW|HREDRAW
    struct.pack_into('<H', data, WC_OFF + 2, 0xFFFF)   # wndproc reloc
    struct.pack_into('<H', data, WC_OFF + 14, 6)       # COLOR_WINDOW+1
    struct.pack_into('<H', data, WC_OFF + 22, 0xFFFF)  # class reloc
    struct.pack_into('<H', data, DLGPROC_OFF, 0xFFFF)  # dlgproc reloc
    # OPENFILENAME16 靜態欄位（segment 執行期填）
    struct.pack_into('<I', data, OFN_OFF + 0, 0x4C)    # lStructSize
    struct.pack_into('<H', data, OFN_OFF + 8, FILTER_OFF)
    struct.pack_into('<I', data, OFN_OFF + 20, 1)      # nFilterIndex
    struct.pack_into('<H', data, OFN_OFF + 24, FILENAME_OFF)
    struct.pack_into('<I', data, OFN_OFF + 28, 260)    # nMaxFile
    struct.pack_into('<H', data, OFN_OFF + 44, OFNTITLE_OFF)
    struct.pack_into('<I', data, OFN_OFF + 48, 0x0006)  # Flags
    struct.pack_into('<H', data, OFN_OFF + 56, DEFEXT_OFF)
    for off, blob in [(TITLE_OFF, TITLE), (CLASS_OFF, CLASSNAME),
                      (EDITCLASS_OFF, b'EDIT'),
                      (STATICCLASS_OFF, b'STATIC'),
                      (STATUSTEXT_OFF, STATUSLABEL),
                      (OPENED_OFF, OPENED), (SAVED_OFF, SAVED),
                      (INITIAL_OFF, INITIAL), (FILTER_OFF, FILTER),
                      (OFNTITLE_OFF, OFNTITLE), (DEFEXT_OFF, DEFEXT)]:
        data[off:off + len(blob)] = blob
    return bytes(data)


def main():
    out_dir = sys.argv[1] if len(sys.argv) > 1 else '.'
    os.makedirs(out_dir, exist_ok=True)
    code, asm = build_code()
    data_relocs = [
        struct.pack('<BBHHH', 3, 0, WC_OFF + 2, 1, asm.labels['wndproc']),
        struct.pack('<BBHHH', 3, 0, WC_OFF + 22, 2, CLASS_OFF),
        struct.pack('<BBHHH', 3, 0, DLGPROC_OFF, 1, asm.labels['dlgproc']),
    ]
    resources = [
        (4, 1, menu_template()),          # RT_MENU
        (5, 1, dialog_template()),        # RT_DIALOG
        (9, 1, accelerator_table()),      # RT_ACCELERATOR
    ]
    build_ne(os.path.join(out_dir, 'test16v8.exe'), code, asm,
             build_data(), data_relocs,
             ['KERNEL', 'USER', 'GDI', 'COMMDLG', 'OLE2', 'WINSOCK',
              'TOOLHELP'],
             resources, 'TEST16V8', 'Win16 Layer Test App v8',
             asm.labels['entry'], False, [], [], DATA_ALLOC)


if __name__ == '__main__':
    main()
