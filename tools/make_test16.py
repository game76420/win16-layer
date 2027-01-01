#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""產生最小 Win16 NE 測試程式 test16.exe。

不用微軟原版 exe：本工具以手寫 x86-16 機器碼組出 NE 檔，
程式行為：RegisterClass -> CreateWindow（標題「Win16 轉換層測試」）
-> ShowWindow -> 訊息迴圈；WM_PAINT 用 TextOut 畫字，
WM_DESTROY 呼叫 PostQuitMessage 結束。

用法：python make_test16.py [輸出路徑]
"""
import struct
import sys

# ---------------------------------------------------------------------------
# 迷你組譯器（只支援測試程式用到的指令）
# ---------------------------------------------------------------------------
class Asm:
    def __init__(self):
        self.code = bytearray()
        self.labels = {}
        self.fixups = []      # (pos, label, kind) kind: rel8/rel16
        self.imports = []     # (pos_of_far_ptr, module, name)

    def label(self, name):
        self.labels[name] = len(self.code)

    def emit(self, *bs):
        self.code += bytes(bs)

    def imm16(self, v):
        self.code += struct.pack('<H', v & 0xFFFF)

    def push_imm(self, v):
        self.emit(0x68); self.imm16(v)

    def push_ds(self):
        self.emit(0x1E)

    def push_ax(self):
        self.emit(0x50)

    def push_bp(self):
        self.emit(0x55)

    def pop_bp(self):
        self.emit(0x5D)

    def push_mem(self, addr):          # push word [addr]
        self.emit(0xFF, 0x36); self.imm16(addr)

    def push_bp_disp(self, disp):      # push word [bp+disp]
        self.emit(0xFF, 0x76, disp & 0xFF)

    def mov_bp_sp(self):
        self.emit(0x89, 0xE5)

    def mov_mem_ax(self, addr):        # mov [addr], ax
        self.emit(0xA3); self.imm16(addr)

    def test_ax_ax(self):
        self.emit(0x85, 0xC0)

    def xor_ax_ax(self):
        self.emit(0x31, 0xC0)

    def cmp_ax_imm(self, v):
        self.emit(0x3D); self.imm16(v)

    def cmp_bp_disp_imm(self, disp, v):  # cmp word [bp+disp], imm16
        self.emit(0x81, 0x7E, disp & 0xFF); self.imm16(v)

    def je(self, label):
        self.emit(0x74); self.fixups.append((len(self.code), label, 'rel8'))
        self.emit(0)

    def jmp(self, label):
        self.emit(0xE9); self.fixups.append((len(self.code), label, 'rel16'))
        self.imm16(0)

    def call_import(self, module, name):
        self.emit(0x9A)  # call far ptr16:16（relocation 填入 thunk）
        self.imports.append((len(self.code), module, name))
        self.imm16(0xFFFF); self.imm16(0)  # offset 欄位為 chain 終止值

    def retf(self, n):
        self.emit(0xCA); self.imm16(n)

    def finish(self):
        for pos, label, kind in self.fixups:
            target = self.labels[label]
            if kind == 'rel8':
                self.code[pos] = (target - (pos + 1)) & 0xFF
            else:
                struct.pack_into('<h', self.code, pos, target - (pos + 2))
        return bytes(self.code)


# ---------------------------------------------------------------------------
# 資料段佈局
# ---------------------------------------------------------------------------
TITLE = 'Win16 轉換層測試'.encode('big5')
CLASSNAME = b'Test16Class'
PAINT_TEXT = 'Hello from Win16! 這是 Win3.1 程式'.encode('big5')

WC_OFF = 0x0000        # WNDCLASS16 (26 bytes)
MSG_OFF = 0x0020       # MSG16 (18 bytes)
PS_OFF = 0x0040        # PAINTSTRUCT16 (32 bytes)
HWND_OFF = 0x0060      # hwnd 變數
TITLE_OFF = 0x0080
CLASS_OFF = 0x00C0
TEXT_OFF = 0x0100
DATA_LEN = 0x0200
DATA_ALLOC = 0x4000    # minAlloc（含 stack 空間）


def build_code():
    a = Asm()
    # ---- WinMain 入口 ----
    a.label('entry')
    # hInstance = GetModuleHandle(NULL)
    a.push_imm(0); a.push_imm(0)
    a.call_import('KERNEL', 'GetModuleHandle')
    a.mov_mem_ax(WC_OFF + 10)              # wc.hInstance
    # RegisterClass(&wc)
    a.push_ds(); a.push_imm(WC_OFF)
    a.call_import('USER', 'RegisterClass')
    a.test_ax_ax(); a.je('exit')
    # CreateWindow(class, title, WS_OVERLAPPEDWINDOW|WS_VISIBLE,
    #              120, 80, 520, 360, NULL, NULL, hInstance, NULL)
    a.push_ds(); a.push_imm(CLASS_OFF)
    a.push_ds(); a.push_imm(TITLE_OFF)
    a.push_imm(0x10CF); a.push_imm(0x0000)  # style 高/低字
    a.push_imm(120); a.push_imm(80); a.push_imm(520); a.push_imm(360)
    a.push_imm(0); a.push_imm(0)
    a.push_mem(WC_OFF + 10)
    a.push_imm(0); a.push_imm(0)
    a.call_import('USER', 'CreateWindow')
    a.mov_mem_ax(HWND_OFF)
    a.test_ax_ax(); a.je('exit')
    # ShowWindow(hwnd, SW_SHOWNORMAL)
    a.push_mem(HWND_OFF); a.push_imm(1)
    a.call_import('USER', 'ShowWindow')
    # UpdateWindow(hwnd)
    a.push_mem(HWND_OFF)
    a.call_import('USER', 'UpdateWindow')
    # 訊息迴圈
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
    a.retf(10)  # WinMain 參數 10 bytes

    # ---- WndProc(hwnd, message, wParam, lParam) ----
    # [bp+14]=hwnd [bp+12]=message [bp+10]=wParam [bp+8]=lParam高 [bp+6]=lParam低
    a.label('wndproc')
    a.push_bp(); a.mov_bp_sp()
    a.cmp_bp_disp_imm(12, 0x000F)   # WM_PAINT
    a.je('paint')
    a.cmp_bp_disp_imm(12, 0x0002)   # WM_DESTROY
    a.je('destroy')
    # DefWindowProc(hwnd, message, wParam, lParam)
    a.push_bp_disp(14); a.push_bp_disp(12); a.push_bp_disp(10)
    a.push_bp_disp(8); a.push_bp_disp(6)
    a.call_import('USER', 'DefWindowProc')
    a.pop_bp(); a.retf(10)
    a.label('destroy')
    a.push_imm(0)
    a.call_import('USER', 'PostQuitMessage')
    a.xor_ax_ax()
    a.pop_bp(); a.retf(10)
    a.label('paint')
    # hdc = BeginPaint(hwnd, &ps)
    a.push_bp_disp(14)
    a.push_ds(); a.push_imm(PS_OFF)
    a.call_import('USER', 'BeginPaint')
    # TextOut(hdc, 24, 24, text, len)
    a.push_ax()
    a.push_imm(24); a.push_imm(24)
    a.push_ds(); a.push_imm(TEXT_OFF)
    a.push_imm(len(PAINT_TEXT))
    a.call_import('GDI', 'TextOut')
    # EndPaint(hwnd, &ps)
    a.push_bp_disp(14)
    a.push_ds(); a.push_imm(PS_OFF)
    a.call_import('USER', 'EndPaint')
    a.xor_ax_ax()
    a.pop_bp(); a.retf(10)
    code = a.finish()
    return code, a


def build_data(wndproc_off):
    data = bytearray(DATA_LEN)
    # WNDCLASS16
    struct.pack_into('<H', data, WC_OFF + 0, 0x0003)   # CS_VREDRAW|CS_HREDRAW
    # lpfnWndProc far ptr（relocation: internal seg1）
    struct.pack_into('<H', data, WC_OFF + 2, 0xFFFF)  # chain 終止，實際 offset 在 reloc
    struct.pack_into('<H', data, WC_OFF + 4, 0)
    struct.pack_into('<H', data, WC_OFF + 14, 6)       # hbrBackground=COLOR_WINDOW+1
    # lpszClassName far ptr（relocation: internal seg2）
    struct.pack_into('<H', data, WC_OFF + 22, 0xFFFF)
    struct.pack_into('<H', data, WC_OFF + 24, 0)
    data[TITLE_OFF:TITLE_OFF + len(TITLE)] = TITLE
    data[CLASS_OFF:CLASS_OFF + len(CLASSNAME)] = CLASSNAME
    data[TEXT_OFF:TEXT_OFF + len(PAINT_TEXT)] = PAINT_TEXT
    return bytes(data)


def build_ne(out_path):
    code, asm = build_code()
    wndproc_off = asm.labels['wndproc']
    data = build_data(wndproc_off)

    modules = ['KERNEL', 'USER', 'GDI']
    # imported names table：模組名與函式名（length-prefixed）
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

    # relocations
    def reloc_entry(rtype, flags, off, a16, b16):
        return struct.pack('<BBHHH', rtype, flags, off, a16, b16)

    code_relocs = []
    for pos, mod, name in asm.imports:
        # type=3 far ptr, flags=2 import by name
        code_relocs.append(reloc_entry(3, 2, pos, modules.index(mod) + 1,
                                       imp_offsets[name]))
    data_relocs = [
        # wc.lpfnWndProc -> seg1:wndproc（internal, flags=0）
        reloc_entry(3, 0, WC_OFF + 2, 1, wndproc_off),
        # wc.lpszClassName -> seg2:CLASS_OFF
        reloc_entry(3, 0, WC_OFF + 22, 2, CLASS_OFF),
    ]

    def reloc_block(entries):
        return struct.pack('<H', len(entries)) + b''.join(entries)

    code_block = code + reloc_block(code_relocs)
    data_block = data + reloc_block(data_relocs)

    # ---- 檔案佈局 ----
    ALIGN = 4  # 16 bytes
    dos_stub = bytearray(0x80)
    dos_stub[0:2] = b'MZ'
    struct.pack_into('<H', dos_stub, 0x02, 0x80)       # last page bytes
    struct.pack_into('<H', dos_stub, 0x04, 1)          # pages
    struct.pack_into('<H', dos_stub, 0x08, 4)          # header paragraphs
    struct.pack_into('<I', dos_stub, 0x3C, 0x80)       # NE header offset
    ne_off = 0x80

    # NE header 後依序：segment table, resource, resident names,
    # module ref, imported names, entry table
    seg_tbl_rel = 0x40
    res_tbl_rel = seg_tbl_rel + 2 * 8
    res_names = bytes([6]) + b'TEST16' + struct.pack('<H', 0) + b'\x00'
    res_name_rel = res_tbl_rel + 2          # resource table 空（僅 shift word）
    mod_ref_rel = res_name_rel + len(res_names)
    imp_name_rel = mod_ref_rel + len(modules) * 2
    entry_tbl_rel = imp_name_rel + len(imp_names)
    # entry table：一個 bundle，1 個 entry，segment 1
    entry_tbl = bytes([1, 1, 3]) + struct.pack('<H', 0) + b'\x00'

    header_end = ne_off + entry_tbl_rel + len(entry_tbl)

    def align16(n):
        return (n + 15) & ~15

    code_file_off = align16(header_end)
    data_file_off = align16(code_file_off + len(code_block))
    nonres_off = align16(data_file_off + len(data_block))
    nonres = bytes([22]) + b'Win16 Layer Test App' + struct.pack('<H', 0) + b'\x00'

    ne = bytearray(0x40)
    ne[0:2] = b'NE'
    ne[2] = 5; ne[3] = 10                       # linker 5.10
    struct.pack_into('<H', ne, 0x04, entry_tbl_rel)
    struct.pack_into('<H', ne, 0x06, len(entry_tbl))
    struct.pack_into('<H', ne, 0x0C, 0x0000)    # flags
    struct.pack_into('<H', ne, 0x0E, 2)         # auto data segment
    struct.pack_into('<H', ne, 0x10, 0)         # heap
    struct.pack_into('<H', ne, 0x12, 0x2000)    # stack size
    struct.pack_into('<H', ne, 0x14, 0)         # entry IP
    struct.pack_into('<H', ne, 0x16, 1)         # entry CS segment
    struct.pack_into('<H', ne, 0x18, DATA_ALLOC - 2)  # SP
    struct.pack_into('<H', ne, 0x1A, 2)         # SS segment
    struct.pack_into('<H', ne, 0x1C, 2)         # segment count
    struct.pack_into('<H', ne, 0x1E, len(modules))
    struct.pack_into('<H', ne, 0x20, len(nonres))
    struct.pack_into('<H', ne, 0x22, seg_tbl_rel)
    struct.pack_into('<H', ne, 0x24, res_tbl_rel)
    struct.pack_into('<H', ne, 0x26, res_name_rel)
    struct.pack_into('<H', ne, 0x28, mod_ref_rel)
    struct.pack_into('<H', ne, 0x2A, imp_name_rel)
    struct.pack_into('<I', ne, 0x2C, nonres_off)
    struct.pack_into('<H', ne, 0x32, ALIGN)
    ne[0x36] = 2                                # target OS: Windows

    seg_tbl = b''.join([
        struct.pack('<HHHH', code_file_off >> ALIGN, len(code), 0x0140, len(code)),
        struct.pack('<HHHH', data_file_off >> ALIGN, len(data), 0x0141, DATA_ALLOC),
    ])
    res_tbl = struct.pack('<H', 0)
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
    out += b'\x00' * (nonres_off - len(out))
    out += nonres

    with open(out_path, 'wb') as f:
        f.write(out)
    print(f'已產生 {out_path}：{len(out)} bytes，code={len(code)} bytes，'
          f'imports={len(asm.imports)}，wndproc@{wndproc_off:#x}')


if __name__ == '__main__':
    build_ne(sys.argv[1] if len(sys.argv) > 1 else 'test16.exe')
