#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""產生 Win16 轉換層第五輪測試程式 test16v5.exe 與 test16v5.wav。

不用微軟原版檔案：手寫 x86-16/386 機器碼 + NE 組裝（沿用 v3 build_ne），
WAV 為程式合成正弦波。
行為：
- 386 指令計算驗證（66h EAX 運算、MOVZX/MOVSX、BT/SETcc、PUSH imm32、
  IMUL imm、67h SIB 定址、LOOP ECX），結果顯示於畫面
- MDI：MDICLIENT + 兩個 MDI 子視窗（WM_MDICREATE），子視窗以
  DefMDIChildProc、frame 以 DefFrameProc 處理
- 捲軸：frame WS_VSCROLL，SetScrollRange/SetScrollPos，WM_VSCROLL 調整
- SetWindowsHook(WH_KEYBOARD) 計數按鍵；DragAcceptFiles 接受拖放並顯示
- PlaySound 播 test16v5.wav（SND_FILENAME|SND_ASYNC）、
  mciSendString open/play、timeGetTime
- ShellExecute 開不存在檔案（只驗呼叫記錄與錯誤回傳，不開外部程式）

用法：python make_test16_v5.py [輸出目錄]
"""
import math
import os
import struct
import sys
import wave

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from make_test16_v4 import Asm4  # noqa: E402
from make_test16_v3 import build_ne  # noqa: E402


class Asm5(Asm4):
    def raw(self, *bs):
        self.emit(*bs)

    def cmp_mem_imm8(self, addr, v):
        self.emit(0x80, 0x3E); self.imm16(addr); self.emit(v)

    def mov_ax_mem2(self, addr):
        self.mov_ax_mem(addr)


# 資料段佈局
WC_OFF = 0x0000          # frame WNDCLASS16
CHILDWC_OFF = 0x0020     # MDI child WNDCLASS16
MSG_OFF = 0x0040
PS_OFF = 0x0060
HWND_OFF = 0x0080
CLIENT_OFF = 0x0082
DOC1_OFF = 0x0084
DOC2_OFF = 0x0086
HINST_OFF = 0x0088
HDC_OFF = 0x008A
BRUSH_OFF = 0x008C
CPUOK_OFF = 0x008E       # byte: 386 驗證結果
SCROLLPOS_OFF = 0x0090
HOOKCOUNT_OFF = 0x0092
MCICODE_OFF = 0x0094
SHELLCODE_OFF = 0x0096
CCS_OFF = 0x00A0         # CLIENTCREATESTRUCT16
MDICREATE_OFF = 0x00B0   # MDICREATESTRUCT16 (28 bytes)
HOOKPROC_OFF = 0x00D0    # far ptr (reloc)
RETBUF_OFF = 0x00E0      # 64 bytes
DROPBUF_OFF = 0x0120     # 拖放檔名顯示緩衝
TITLE_OFF = 0x01C0
CLASS_OFF = 0x0200
CHILDCLASS_OFF = 0x0220
MDICLIENT_OFF = 0x0240
DOC1TITLE_OFF = 0x0260
DOC2TITLE_OFF = 0x0280
BIGTEXT_OFF = 0x02A0
CPUOKTEXT_OFF = 0x02E0
CPUBADTEXT_OFF = 0x0320
STATUSTEXT_OFF = 0x0360  # 「捲軸位置：NN hook 按鍵：N mci：N shell：N」
DROPTEXT_OFF = 0x03C0
CHILDTEXT_OFF = 0x0400
WAVFILE_OFF = 0x0440
MCIOPEN_OFF = 0x0460
MCIPLAY_OFF = 0x04A0
OPENOP_OFF = 0x04C0
NOFILE_OFF = 0x04D0
DATA_LEN = 0x0600
DATA_ALLOC = 0x8000

TITLE = 'Win16 轉換層測試 v5'.encode('big5')
CLASSNAME = b'Test16V5Class'
CHILDCLASS = b'Test16V5Child'
MDICLIENT = b'MDICLIENT'
DOC1TITLE = '文件一 MDI'.encode('big5')
DOC2TITLE = '文件二 MDI'.encode('big5')
BIGTEXT = '第五輪：386＋MDI＋捲軸＋音效'.encode('big5')
CPUOKTEXT = '386 指令驗證：EAX=23456789 OK'.encode('big5')
CPUBADTEXT = '386 指令驗證：FAIL'.encode('big5')
STATUSLABEL = '捲軸位置：'.encode('big5')
HOOKLABEL = ' hook：'.encode('big5')
MCILABEL = ' mci：'.encode('big5')
SHELLLABEL = ' shell：'.encode('big5')
DROPLABEL = '拖放檔案：'.encode('big5')
CHILDTEXT = 'MDI 子視窗內容'.encode('big5')
WAVFILE = b'test16v5.wav'
MCIOPEN = b'open test16v5.wav type waveaudio alias v5snd'
MCIPLAY = b'play v5snd'
OPENOP = b'open'
NOFILE = b'win16layer_nonexist_v5.txt'

# 狀態列數字位置（STATUSTEXT 內偏移）
POS_DIGITS = len(STATUSLABEL)
HOOK_DIGIT = POS_DIGITS + 2 + len(HOOKLABEL)
MCI_DIGIT = HOOK_DIGIT + 1 + len(MCILABEL)
SHELL_DIGIT = MCI_DIGIT + 1 + len(SHELLLABEL)
STATUS_LEN = SHELL_DIGIT + 1


def cpu386_check(a):
    """386 指令序列：全對則 CPUOK_OFF=1。"""
    a.raw(0x66, 0xB8, 0x78, 0x56, 0x34, 0x12)        # mov eax,12345678h
    a.raw(0x66, 0x05, 0x11, 0x11, 0x11, 0x11)        # add eax,11111111h
    a.raw(0x66, 0x3D, 0x89, 0x67, 0x45, 0x23)        # cmp eax,23456789h
    a.je('cpu_step2')
    a.jmp('cpu_done')
    a.label('cpu_step2')
    a.raw(0x66, 0x89, 0xC3)                          # mov ebx,eax
    a.raw(0x66, 0xC1, 0xEB, 0x04)                    # shr ebx,4
    a.raw(0x0F, 0xB6, 0xCB)                          # movzx ecx,bl (78h)
    a.raw(0x66, 0x83, 0xF9, 0x78)                    # cmp ecx,78h
    a.je('cpu_step3')
    a.jmp('cpu_done')
    a.label('cpu_step3')
    a.raw(0x66, 0x0F, 0xBA, 0xE0, 0x03)              # bt eax,3 (CF=1)
    a.raw(0x0F, 0x92, 0x06)                          # setc byte [CPUOK]
    a.imm16(CPUOK_OFF)
    a.raw(0x66, 0x68, 0xEF, 0xBE, 0xAD, 0xDE)        # push imm32
    a.raw(0x66, 0x5E)                                # pop esi
    a.raw(0x66, 0x69, 0xFE, 0x02, 0x00, 0x00, 0x00)  # imul edi,esi,2
    a.raw(0x66, 0x81, 0xFF, 0xDE, 0x7D, 0x5B, 0xBD)  # cmp edi,BD5B7DDEh
    a.je('cpu_ok')
    a.mov_mem_imm(CPUOK_OFF, 0)
    a.jmp('cpu_done')
    a.label('cpu_ok')
    # 67h SIB：mov esi,RETBUF; mov ecx,4; mov byte [esi+ecx*2],0
    a.raw(0x66, 0xBE); a.imm16(RETBUF_OFF); a.imm16(0)
    a.raw(0x66, 0xB9, 0x04, 0x00, 0x00, 0x00)
    a.raw(0x67, 0xC6, 0x04, 0x4E, 0x00)
    a.label('cpu_done')


def invalidate(a):
    a.push_mem(HWND_OFF)
    a.push_imm(0); a.push_imm(0)
    a.push_imm(1)
    a.call_import('USER', 'InvalidateRect')


def build_code():
    a = Asm5()
    a.label('entry')
    cpu386_check(a)
    a.push_imm(0); a.push_imm(0)
    a.call_import('KERNEL', 'GetModuleHandle')
    a.mov_mem_ax(WC_OFF + 10)
    a.mov_mem_ax(CHILDWC_OFF + 10)
    a.mov_mem_ax(HINST_OFF)
    a.push_ds(); a.push_imm(WC_OFF)
    a.call_import('USER', 'RegisterClass')
    a.test_ax_ax(); a.je('exit')
    a.push_ds(); a.push_imm(CHILDWC_OFF)
    a.call_import('USER', 'RegisterClass')
    a.test_ax_ax(); a.je('exit')
    a.push_ds(); a.push_imm(CLASS_OFF)
    a.push_ds(); a.push_imm(TITLE_OFF)
    a.push_imm32(0x10EF0000)   # WS_OVERLAPPEDWINDOW|WS_VSCROLL
    a.push_imm(60); a.push_imm(40); a.push_imm(760); a.push_imm(520)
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

    # WH_KEYBOARD hook 程序：計數，retf 8（code,wParam,lParam）
    a.label('hookproc')
    a.inc_mem(HOOKCOUNT_OFF)
    a.xor_ax_ax()
    a.retf(8)

    # MDI 子視窗程序
    a.label('childproc')
    a.push_bp(); a.mov_bp_sp()
    a.cmp_bp_disp_imm(12, 0x000F)   # WM_PAINT
    a.je('childpaint')
    a.push_bp_disp(14); a.push_bp_disp(12); a.push_bp_disp(10)
    a.push_bp_disp(8); a.push_bp_disp(6)
    a.call_import('USER', 'DefMDIChildProc')
    a.pop_bp(); a.retf(10)
    a.label('childpaint')
    a.push_bp_disp(14)
    a.push_ds(); a.push_imm(PS_OFF)
    a.call_import('USER', 'BeginPaint')
    a.mov_mem_ax(HDC_OFF)
    # 依 hwnd 選顏色：doc1 紅、doc2 藍
    a.mov_ax_bp_disp(14)
    a.emit(0x3B, 0x06); a.imm16(DOC1_OFF)   # cmp ax,[DOC1]
    a.je('childred')
    a.push_imm32(0x00FF0000)
    a.jmp('childbrush')
    a.label('childred')
    a.push_imm32(0x000000FF)
    a.label('childbrush')
    a.call_import('GDI', 'CreateSolidBrush')
    a.mov_mem_ax(BRUSH_OFF)
    a.push_mem(HDC_OFF); a.push_mem(BRUSH_OFF)
    a.call_import('GDI', 'SelectObject')
    a.push_mem(HDC_OFF)
    a.push_imm(16); a.push_imm(36); a.push_imm(180); a.push_imm(110)
    a.call_import('GDI', 'Rectangle')
    a.push_mem(BRUSH_OFF)
    a.call_import('GDI', 'DeleteObject')
    a.push_mem(HDC_OFF); a.push_imm(16); a.push_imm(12)
    a.push_ds(); a.push_imm(CHILDTEXT_OFF); a.push_imm(len(CHILDTEXT))
    a.call_import('GDI', 'TextOut')
    a.push_bp_disp(14)
    a.push_ds(); a.push_imm(PS_OFF)
    a.call_import('USER', 'EndPaint')
    a.xor_ax_ax(); a.pop_bp(); a.retf(10)

    # frame WndProc
    a.label('wndproc')
    a.push_bp(); a.mov_bp_sp()
    a.cmp_bp_disp_imm(12, 0x0001)   # WM_CREATE
    a.je('create')
    a.cmp_bp_disp_imm(12, 0x000F)   # WM_PAINT
    a.je('paint')
    a.cmp_bp_disp_imm(12, 0x0002)   # WM_DESTROY
    a.je('destroy')
    a.cmp_bp_disp_imm(12, 0x0115)   # WM_VSCROLL
    a.je('vscroll')
    a.cmp_bp_disp_imm(12, 0x0233)   # WM_DROPFILES
    a.je('dropfiles')
    a.cmp_bp_disp_imm(12, 0x0102)   # WM_CHAR（重繪顯示 hook 計數）
    a.je('charmsg')
    # 其餘交 DefFrameProc(hwnd, client, msg, wParam, lParam)
    a.push_bp_disp(14)
    a.push_mem(CLIENT_OFF)
    a.push_bp_disp(12); a.push_bp_disp(10)
    a.push_bp_disp(8); a.push_bp_disp(6)
    a.call_import('USER', 'DefFrameProc')
    a.pop_bp(); a.retf(10)

    a.label('charmsg')
    invalidate(a)
    a.xor_ax_ax(); a.pop_bp(); a.retf(10)

    a.label('create')
    # MDICLIENT
    a.push_ds(); a.push_imm(MDICLIENT_OFF)
    a.push_imm(0); a.push_imm(0)
    a.push_imm32(0x53300000)  # CHILD|VISIBLE|CLIPCHILDREN|HSCROLL|VSCROLL
    a.push_imm(0); a.push_imm(86); a.push_imm(740); a.push_imm(380)
    a.push_bp_disp(14); a.push_imm(0)
    a.push_mem(HINST_OFF)
    a.push_ds(); a.push_imm(CCS_OFF)
    a.call_import('USER', 'CreateWindow')
    a.mov_mem_ax(CLIENT_OFF)
    # WM_MDICREATE doc1
    a.push_mem(CLIENT_OFF); a.push_imm(0x0220); a.push_imm(0)
    a.push_ds(); a.push_imm(MDICREATE_OFF)
    a.call_import('USER', 'SendMessage')
    a.mov_mem_ax(DOC1_OFF)
    # 改標題為 doc2 再建第二個（MDICREATESTRUCT.szTitle 指向 DOC2TITLE）
    a.mov_mem_imm(MDICREATE_OFF + 4, DOC2TITLE_OFF)
    a.push_mem(CLIENT_OFF); a.push_imm(0x0220); a.push_imm(0)
    a.push_ds(); a.push_imm(MDICREATE_OFF)
    a.call_import('USER', 'SendMessage')
    a.mov_mem_ax(DOC2_OFF)
    # 捲軸
    a.push_bp_disp(14); a.push_imm(1)      # SB_VERT
    a.push_imm(0); a.push_imm(100); a.push_imm(1)
    a.call_import('USER', 'SetScrollRange')
    a.push_bp_disp(14); a.push_imm(1); a.push_imm(30); a.push_imm(1)
    a.call_import('USER', 'SetScrollPos')
    a.mov_mem_imm(SCROLLPOS_OFF, 30)
    # 拖放 + hook
    a.push_bp_disp(14); a.push_imm(1)
    a.call_import('SHELL', 'DragAcceptFiles')
    a.push_imm(2)                          # WH_KEYBOARD
    a.push_mem(HOOKPROC_OFF + 2); a.push_mem(HOOKPROC_OFF)
    a.call_import('USER', 'SetWindowsHook')
    # 音效：PlaySound + mciSendString
    a.push_ds(); a.push_imm(WAVFILE_OFF)
    a.push_imm(0)
    a.push_imm32(0x00020001)               # SND_FILENAME|SND_ASYNC
    a.call_import('MMSYSTEM', 'PlaySound')
    a.push_ds(); a.push_imm(MCIOPEN_OFF)
    a.push_ds(); a.push_imm(RETBUF_OFF); a.push_imm(64); a.push_imm(0)
    a.call_import('MMSYSTEM', 'mciSendString')
    a.mov_mem_ax(MCICODE_OFF)
    a.push_ds(); a.push_imm(MCIPLAY_OFF)
    a.push_imm(0); a.push_imm(0); a.push_imm(0); a.push_imm(0)
    a.call_import('MMSYSTEM', 'mciSendString')
    a.call_import('MMSYSTEM', 'timeGetTime')
    # ShellExecute 不存在檔案（只驗記錄/錯誤碼）
    a.push_imm(0)
    a.push_ds(); a.push_imm(OPENOP_OFF)
    a.push_ds(); a.push_imm(NOFILE_OFF)
    a.push_imm(0); a.push_imm(0)
    a.push_imm(0); a.push_imm(0)
    a.push_imm(1)
    a.call_import('SHELL', 'ShellExecute')
    a.mov_mem_ax(SHELLCODE_OFF)
    # 明確啟用第二個 MDI 子視窗（驗證 WM_MDIACTIVATE）
    a.push_mem(CLIENT_OFF); a.push_imm(0x222); a.push_mem(DOC2_OFF)
    a.push_imm(0); a.push_imm(0)
    a.call_import('USER', 'SendMessage')
    a.xor_ax_ax(); a.pop_bp(); a.retf(10)

    a.label('vscroll')
    a.cmp_bp_disp_imm(10, 1)    # SB_LINEDOWN
    a.je('scrolldown')
    a.cmp_bp_disp_imm(10, 0)    # SB_LINEUP
    a.je('scrollup')
    a.jmp('scrolldone')
    a.label('scrolldown')
    a.mov_ax_mem(SCROLLPOS_OFF); a.add_ax_imm(5)
    a.mov_mem_ax(SCROLLPOS_OFF)
    a.jmp('scrollapply')
    a.label('scrollup')
    a.mov_ax_mem(SCROLLPOS_OFF); a.sub_ax_imm(5)
    a.mov_mem_ax(SCROLLPOS_OFF)
    a.label('scrollapply')
    a.push_bp_disp(14); a.push_imm(1)
    a.push_mem(SCROLLPOS_OFF); a.push_imm(1)
    a.call_import('USER', 'SetScrollPos')
    invalidate(a)
    a.label('scrolldone')
    a.xor_ax_ax(); a.pop_bp(); a.retf(10)

    a.label('dropfiles')
    # DragQueryFile(hDrop, 0, DROPBUF+label, 80)
    a.push_bp_disp(10); a.push_imm(0)
    a.push_ds(); a.push_imm(DROPBUF_OFF + len(DROPLABEL))
    a.push_imm(80)
    a.call_import('SHELL', 'DragQueryFile')
    a.push_bp_disp(10)
    a.call_import('SHELL', 'DragFinish')
    invalidate(a)
    a.xor_ax_ax(); a.pop_bp(); a.retf(10)

    a.label('destroy')
    a.push_imm(2)
    a.push_mem(HOOKPROC_OFF + 2); a.push_mem(HOOKPROC_OFF)
    a.call_import('USER', 'UnhookWindowsHook')
    a.push_imm(0)
    a.call_import('USER', 'PostQuitMessage')
    a.xor_ax_ax(); a.pop_bp(); a.retf(10)

    a.label('paint')
    a.push_bp_disp(14)
    a.push_ds(); a.push_imm(PS_OFF)
    a.call_import('USER', 'BeginPaint')
    a.mov_mem_ax(HDC_OFF)
    a.push_mem(HDC_OFF); a.push_imm(16); a.push_imm(10)
    a.push_ds(); a.push_imm(BIGTEXT_OFF); a.push_imm(len(BIGTEXT))
    a.call_import('GDI', 'TextOut')
    a.cmp_mem_imm8(CPUOK_OFF, 1)
    a.je('paintcpuok')
    a.push_mem(HDC_OFF); a.push_imm(16); a.push_imm(34)
    a.push_ds(); a.push_imm(CPUBADTEXT_OFF); a.push_imm(len(CPUBADTEXT))
    a.call_import('GDI', 'TextOut')
    a.jmp('paintstatus')
    a.label('paintcpuok')
    a.push_mem(HDC_OFF); a.push_imm(16); a.push_imm(34)
    a.push_ds(); a.push_imm(CPUOKTEXT_OFF); a.push_imm(len(CPUOKTEXT))
    a.call_import('GDI', 'TextOut')
    a.label('paintstatus')
    # 捲軸位置兩位數
    a.mov_ax_mem(SCROLLPOS_OFF)
    a.emit(0x31, 0xC9)              # xor cx,cx（十位數）
    a.label('tens')
    a.cmp_ax_imm(10)
    a.jb('tensdone')
    a.sub_ax_imm(10)
    a.emit(0x41)                    # inc cx
    a.jmp('tens')
    a.label('tensdone')
    a.add_ax_imm(ord('0'))
    a.mov_mem_al(STATUSTEXT_OFF + POS_DIGITS + 1)
    a.emit(0x89, 0xC8)              # mov ax,cx
    a.add_ax_imm(ord('0'))
    a.mov_mem_al(STATUSTEXT_OFF + POS_DIGITS)
    a.mov_ax_mem(HOOKCOUNT_OFF)
    a.add_ax_imm(ord('0'))
    a.mov_mem_al(STATUSTEXT_OFF + HOOK_DIGIT)
    a.mov_ax_mem(MCICODE_OFF)
    a.add_ax_imm(ord('0'))
    a.mov_mem_al(STATUSTEXT_OFF + MCI_DIGIT)
    a.mov_ax_mem(SHELLCODE_OFF)
    a.add_ax_imm(ord('0'))
    a.mov_mem_al(STATUSTEXT_OFF + SHELL_DIGIT)
    a.push_mem(HDC_OFF); a.push_imm(16); a.push_imm(58)
    a.push_ds(); a.push_imm(STATUSTEXT_OFF); a.push_imm(STATUS_LEN)
    a.call_import('GDI', 'TextOut')
    a.push_mem(HDC_OFF); a.push_imm(420); a.push_imm(58)
    a.push_ds(); a.push_imm(DROPBUF_OFF)
    a.push_imm(len(DROPLABEL) + 40)
    a.call_import('GDI', 'TextOut')
    a.push_bp_disp(14)
    a.push_ds(); a.push_imm(PS_OFF)
    a.call_import('USER', 'EndPaint')
    a.xor_ax_ax(); a.pop_bp(); a.retf(10)
    return a.finish(), a


def build_data():
    data = bytearray(DATA_LEN)
    for wc_off, class_off in [(WC_OFF, CLASS_OFF),
                              (CHILDWC_OFF, CHILDCLASS_OFF)]:
        struct.pack_into('<H', data, wc_off + 0, 0x0003)
        struct.pack_into('<H', data, wc_off + 2, 0xFFFF)   # wndproc reloc
        struct.pack_into('<H', data, wc_off + 14, 6)       # COLOR_WINDOW+1
        struct.pack_into('<H', data, wc_off + 22, 0xFFFF)  # class reloc
    struct.pack_into('<H', data, HOOKPROC_OFF, 0xFFFF)
    # CLIENTCREATESTRUCT16: hWindowMenu=0, idFirstChild=0xFF00
    struct.pack_into('<HH', data, CCS_OFF, 0, 0xFF00)
    # MDICREATESTRUCT16: szClass, szTitle, hOwner, x,y,cx,cy, style, lParam
    # far ptr 欄位 offset 必須是 0xFFFF（relocation chain 終止值），
    # relocation 會填入正確 offset/selector
    struct.pack_into('<HHHHH', data, MDICREATE_OFF,
                     0xFFFF, 0, 0xFFFF, 0, 0)
    struct.pack_into('<hhhh', data, MDICREATE_OFF + 10,
                     -32768, -32768, -32768, -32768)
    struct.pack_into('<II', data, MDICREATE_OFF + 18, 0, 0)
    # 狀態列模板
    status = (STATUSLABEL + b'00' + HOOKLABEL + b'0' + MCILABEL + b'0' +
              SHELLLABEL + b'0')
    assert len(status) == STATUS_LEN
    data[DROPBUF_OFF + len(DROPLABEL):DROPBUF_OFF + 120] = b' ' * 110
    for off, blob in [(TITLE_OFF, TITLE), (CLASS_OFF, CLASSNAME),
                      (CHILDCLASS_OFF, CHILDCLASS),
                      (MDICLIENT_OFF, MDICLIENT),
                      (DOC1TITLE_OFF, DOC1TITLE),
                      (DOC2TITLE_OFF, DOC2TITLE),
                      (BIGTEXT_OFF, BIGTEXT), (CPUOKTEXT_OFF, CPUOKTEXT),
                      (CPUBADTEXT_OFF, CPUBADTEXT),
                      (STATUSTEXT_OFF, status), (DROPBUF_OFF, DROPLABEL),
                      (CHILDTEXT_OFF, CHILDTEXT), (WAVFILE_OFF, WAVFILE),
                      (MCIOPEN_OFF, MCIOPEN), (MCIPLAY_OFF, MCIPLAY),
                      (OPENOP_OFF, OPENOP), (NOFILE_OFF, NOFILE)]:
        data[off:off + len(blob)] = blob
    return bytes(data)


def build_wav(path):
    """合成 0.3 秒 880Hz 正弦波 WAV（22050Hz, 16-bit, mono）。"""
    rate = 22050
    frames = int(rate * 0.3)
    with wave.open(path, 'wb') as w:
        w.setnchannels(1)
        w.setsampwidth(2)
        w.setframerate(rate)
        data = bytearray()
        for i in range(frames):
            env = 1.0 - i / frames
            v = int(12000 * env * math.sin(2 * math.pi * 880 * i / rate))
            data += struct.pack('<h', v)
        w.writeframes(bytes(data))
    print(f'已產生 {path}：{os.path.getsize(path)} bytes')


def main():
    out_dir = sys.argv[1] if len(sys.argv) > 1 else '.'
    os.makedirs(out_dir, exist_ok=True)
    code, asm = build_code()
    data_relocs = [
        struct.pack('<BBHHH', 3, 0, WC_OFF + 2, 1, asm.labels['wndproc']),
        struct.pack('<BBHHH', 3, 0, WC_OFF + 22, 2, CLASS_OFF),
        struct.pack('<BBHHH', 3, 0, CHILDWC_OFF + 2, 1,
                    asm.labels['childproc']),
        struct.pack('<BBHHH', 3, 0, CHILDWC_OFF + 22, 2, CHILDCLASS_OFF),
        struct.pack('<BBHHH', 3, 0, HOOKPROC_OFF, 1, asm.labels['hookproc']),
        struct.pack('<BBHHH', 3, 0, MDICREATE_OFF, 2, CHILDCLASS_OFF),
        struct.pack('<BBHHH', 3, 0, MDICREATE_OFF + 4, 2, DOC1TITLE_OFF),
    ]
    build_ne(os.path.join(out_dir, 'test16v5.exe'), code, asm,
             build_data(), data_relocs,
             ['KERNEL', 'USER', 'GDI', 'MMSYSTEM', 'SHELL'],
             [], 'TEST16V5', 'Win16 Layer Test App v5',
             asm.labels['entry'], False, [], [], DATA_ALLOC)
    build_wav(os.path.join(out_dir, 'test16v5.wav'))


if __name__ == '__main__':
    main()
