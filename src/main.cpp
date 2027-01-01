// Win16 轉換層最小原型
// NE 載入器 + x86-16 CPU 模擬子集 + Win16 API thunk 轉 Win32
// 目的：在 Win11（64 位元，無 NTVDM）上讓 16 位元 Win3.1 exe 開出真視窗。
// 這是子集原型，不宣稱能跑任意程式；未實作 opcode/API 會記錄並停機/回傳 0。

#ifndef NOMINMAX
#define NOMINMAX
#endif
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <windows.h>
#include <windowsx.h>
#include <commdlg.h>
#include <mmsystem.h>
#include <shellapi.h>

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <vector>

static bool g_logApi = true;
static void Logf(const char* fmt, ...) {
    char buf[1024];
    va_list ap; va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    printf("%s", buf);
    // 第十五輪：逐次 fflush+OutputDebugString 使逐格繪製程式
    // （Castle dissolve 2898 格 BitBlt）慢到截圖只畫 20%。
    // 批次 flush，重要行立即 flush。
    static int pending = 0;
    if (++pending >= 128 || strstr(buf, "未實作") ||
        strstr(buf, "停機") || strstr(buf, "MessageBox")) {
        fflush(stdout);
        pending = 0;
    }
}

// ---------------------------------------------------------------------------
// 模擬記憶體：selector -> segment（最大 64K）
// ---------------------------------------------------------------------------
static const uint16_t SEL_THUNK = 0xF000;    // API thunk segment
static const uint16_t SEL_SENTINEL = 0xF001; // 回呼/程式結束 sentinel
static const uint16_t SEL_CBSTACK = 0xE000;  // 回呼專用 stack segment
static const uint16_t SEL_AHCONST = 0xE008;  // __AHINCR/__AHSHIFT 常數段

struct GuestMem {
    // shared_ptr 讓 alias selector（AllocDStoCSAlias 等）共用同一塊記憶體
    std::map<uint16_t, std::shared_ptr<std::vector<uint8_t>>> segs;
    std::map<uint16_t, size_t> bases;  // huge block 槽 base offset
    uint16_t nextSel = 0x1000;
    // 第十六輪 microman 根因：>64K huge block 以 selector+8
    // （__AHINCR）逐段存取，舊 Alloc 只留一槽、下一配置佔走
    // sel+8，RLE 解碼溢位污染相鄰 buffer、片頭上半黑。
    // Alloc 保留 ceil(size/64K) 槽，sel+8i base=i*64K 共用
    // 同一 backing store（完整 size，不截 64K）。
    uint16_t Alloc(size_t size) {
        uint16_t sel = nextSel;
        size_t slots = (std::max<size_t>(size, 16) + 0xFFFF) / 0x10000;
        nextSel += (uint16_t)(8 * slots);
        auto backing = std::make_shared<std::vector<uint8_t>>(
            std::max<size_t>(size, 16), 0);
        for (size_t i = 0; i < slots; ++i) {
            segs[(uint16_t)(sel + 8 * i)] = backing;
            bases[(uint16_t)(sel + 8 * i)] = i * 0x10000;
        }
        return sel;
    }
    void FreeBlock(uint16_t sel) {
        auto it = segs.find(sel);
        if (it == segs.end()) return;
        auto backing = it->second;
        for (auto itr = segs.begin(); itr != segs.end();) {
            if (itr->second == backing) {
                bases.erase(itr->first);
                itr = segs.erase(itr);
            } else ++itr;
        }
    }
    void Set(uint16_t sel, size_t size) {
        segs[sel] = std::make_shared<std::vector<uint8_t>>(size, 0);
    }
    void Free(uint16_t sel) { segs.erase(sel); }
    // 建立 alias selector：與原 selector 共用記憶體
    uint16_t Alias(uint16_t sel) {
        auto it = segs.find(sel);
        if (it == segs.end()) return 0;
        uint16_t alias = nextSel;
        nextSel += 8;
        segs[alias] = it->second;
        return alias;
    }
    bool Resize(uint16_t sel, size_t size) {
        auto it = segs.find(sel);
        if (it == segs.end()) return false;
        it->second->resize(std::max<size_t>(size, 16), 0);
        // 成長跨 64K 時補 huge 槽（槽位已被佔用則不覆蓋）
        size_t base = bases.count(sel) ? bases[sel] : 0;
        if (base == 0) {
            size_t slots = (std::max<size_t>(size, 16) + 0xFFFF) / 0x10000;
            for (size_t i = 1; i < slots; ++i) {
                uint16_t s2 = (uint16_t)(sel + 8 * i);
                if (!segs.count(s2)) {
                    segs[s2] = it->second;
                    bases[s2] = i * 0x10000;
                }
            }
        }
        return true;
    }
    size_t Size(uint16_t sel) const {
        auto it = segs.find(sel);
        if (it == segs.end()) return 0;
        size_t base = bases.count(sel) ? bases.at(sel) : 0;
        return it->second->size() > base ? it->second->size() - base : 0;
    }
    bool Valid(uint16_t sel) const { return segs.count(sel) != 0; }
    uint8_t Read8(uint16_t sel, uint16_t off) const {
        auto it = segs.find(sel);
        if (it == segs.end()) return 0;
        size_t pos = (bases.count(sel) ? bases.at(sel) : 0) + off;
        if (pos >= it->second->size()) return 0;
        return (*it->second)[pos];
    }
    void Write8(uint16_t sel, uint16_t off, uint8_t v) {
        auto it = segs.find(sel);
        if (it == segs.end()) return;
        size_t pos = (bases.count(sel) ? bases[sel] : 0) + off;
        if (pos >= it->second->size()) it->second->resize(pos + 1, 0);
        (*it->second)[pos] = v;
    }
    uint16_t Read16(uint16_t sel, uint16_t off) const {
        return Read8(sel, off) | (Read8(sel, (uint16_t)(off + 1)) << 8);
    }
    void Write16(uint16_t sel, uint16_t off, uint16_t v) {
        Write8(sel, off, v & 0xFF);
        Write8(sel, (uint16_t)(off + 1), v >> 8);
    }
    uint32_t Read32(uint16_t sel, uint16_t off) const {
        return Read16(sel, off) | ((uint32_t)Read16(sel, (uint16_t)(off + 2)) << 16);
    }
    void Write32(uint16_t sel, uint16_t off, uint32_t v) {
        Write16(sel, off, v & 0xFFFF);
        Write16(sel, (uint16_t)(off + 2), v >> 16);
    }
    std::string ReadStr(uint16_t sel, uint16_t off, int maxLen = 512) const {
        std::string s;
        for (int i = 0; i < maxLen; ++i) {
            uint8_t c = Read8(sel, (uint16_t)(off + i));
            if (!c) break;
            s.push_back((char)c);
        }
        return s;
    }
};
static GuestMem g_mem;
// INT21 DOS 檔案子集狀態（明標非完整 DOS 支援）
static std::map<int, FILE*> g_dosFiles;
static int g_dosNextHandle = 5;
static std::string g_dosBaseDir;  // guest exe 目錄（相對路徑基準）
static std::string g_lastFileFail;  // 最近開啟失敗檔案（停機診斷用）
static uint16_t g_dtaSel = 0, g_dtaOff = 0x80;

// ANSI（Big5/CP950）轉寬字元
static std::wstring ToWide(const std::string& s) {
    if (s.empty()) return L"";
    int n = MultiByteToWideChar(950, 0, s.data(), (int)s.size(), nullptr, 0);
    if (n <= 0) {
        n = MultiByteToWideChar(CP_ACP, 0, s.data(), (int)s.size(), nullptr, 0);
        std::wstring w(n, 0);
        MultiByteToWideChar(CP_ACP, 0, s.data(), (int)s.size(), w.data(), n);
        return w;
    }
    std::wstring w(n, 0);
    MultiByteToWideChar(950, 0, s.data(), (int)s.size(), w.data(), n);
    return w;
}

// ---------------------------------------------------------------------------
// CPU 模擬器（x86-16 子集）
// ---------------------------------------------------------------------------
struct Cpu {
    uint16_t r[8] = {};       // AX CX DX BX SP BP SI DI（低 16 位）
    uint16_t hi[8] = {};      // EAX..EDI 高 16 位（386 擴充，第五輪）
    uint16_t seg[4] = {};     // ES CS SS DS
    uint16_t segFs = 0, segGs = 0;  // FS/GS（386）
    uint16_t ip = 0;
    bool cf = false, pf = false, af = false, zf = false, sf = false;
    bool df = false, of = false, intf = true;
    bool halted = false;
    std::string fault;
    uint16_t intVec[256][2] = {};  // INT 向量表（AH=25/35 用，實測樣本啟動段）

    uint16_t& AX() { return r[0]; } uint16_t& CX() { return r[1]; }
    uint16_t& DX() { return r[2]; } uint16_t& BX() { return r[3]; }
    uint16_t& SP() { return r[4]; } uint16_t& BP() { return r[5]; }
    uint16_t& SI() { return r[6]; } uint16_t& DI() { return r[7]; }
    uint16_t& ES() { return seg[0]; } uint16_t& CS() { return seg[1]; }
    uint16_t& SS() { return seg[2]; } uint16_t& DS() { return seg[3]; }

    uint32_t GetR32(int i) const { return r[i] | ((uint32_t)hi[i] << 16); }
    void SetR32(int i, uint32_t v) {
        r[i] = (uint16_t)v; hi[i] = (uint16_t)(v >> 16);
    }
    uint32_t GetReg(int i, int bits) const {
        return bits == 8 ? GetR8(i) : bits == 16 ? r[i] : GetR32(i);
    }
    void SetReg(int i, int bits, uint32_t v) {
        if (bits == 8) SetR8(i, (uint8_t)v);
        else if (bits == 16) r[i] = (uint16_t)v;
        else SetR32(i, v);
    }
    uint8_t GetR8(int i) const {
        if (i < 4) return r[i] & 0xFF;
        return (r[i - 4] >> 8) & 0xFF;
    }
    void SetR8(int i, uint8_t v) {
        if (i < 4) r[i] = (r[i] & 0xFF00) | v;
        else r[i - 4] = (r[i - 4] & 0x00FF) | (v << 8);
    }
    void Push16(uint16_t v) {
        SP() -= 2;
        g_mem.Write16(SS(), SP(), v);
    }
    uint16_t Pop16() {
        uint16_t v = g_mem.Read16(SS(), SP());
        SP() += 2;
        return v;
    }
    void Push32(uint32_t v) {
        SP() = (uint16_t)(SP() - 4);
        g_mem.Write32(SS(), SP(), v);
    }
    uint32_t Pop32() {
        uint32_t v = g_mem.Read32(SS(), SP());
        SP() = (uint16_t)(SP() + 4);
        return v;
    }
    uint8_t Fetch8() { return g_mem.Read8(CS(), ip++); }
    uint16_t Fetch16() {
        uint16_t v = g_mem.Read16(CS(), ip);
        ip += 2;
        return v;
    }
    uint32_t Fetch32() {
        uint32_t v = g_mem.Read32(CS(), ip);
        ip = (uint16_t)(ip + 4);
        return v;
    }
    void SetSZP(uint32_t v, int bits) {
        uint32_t mask = bits == 8 ? 0xFFu : bits == 16 ? 0xFFFFu : 0xFFFFFFFFu;
        v &= mask;
        zf = (v == 0);
        sf = (v >> (bits - 1)) & 1;
        int bitsSet = 0;
        for (int i = 0; i < 8; ++i) if (v & (1u << i)) ++bitsSet;
        pf = (bitsSet % 2 == 0);
    }
    uint32_t DoAdd(uint32_t a, uint32_t b, int bits, bool carry = false) {
        uint32_t mask = bits == 8 ? 0xFFu : bits == 16 ? 0xFFFFu : 0xFFFFFFFFu;
        uint32_t carryIn = (carry && cf) ? 1 : 0;
        uint64_t res64 = (uint64_t)(a & mask) + (b & mask) + carryIn;
        uint32_t res = (uint32_t)res64;
        cf = res64 > mask;
        af = ((a & 0xF) + (b & 0xF) + carryIn) > 0xF;
        uint32_t sign = 1u << (bits - 1);
        of = ((a ^ res) & (b ^ res) & sign) != 0;
        SetSZP(res, bits);
        return res & mask;
    }
    uint32_t DoSub(uint32_t a, uint32_t b, int bits, bool borrow = false) {
        uint32_t mask = bits == 8 ? 0xFFu : bits == 16 ? 0xFFFFu : 0xFFFFFFFFu;
        uint64_t sub = (uint64_t)(b & mask) + ((borrow && cf) ? 1 : 0);
        uint32_t res = (uint32_t)((a & mask) - sub);
        cf = (uint64_t)(a & mask) < sub;
        af = (a & 0xF) < (sub & 0xF);
        uint32_t sign = 1u << (bits - 1);
        of = ((a ^ b) & (a ^ res) & sign) != 0;
        SetSZP(res, bits);
        return res & mask;
    }
    uint32_t DoLogic(uint32_t res, int bits) {
        cf = false; of = false; af = false;
        SetSZP(res, bits);
        return res & (bits == 8 ? 0xFFu : bits == 16 ? 0xFFFFu : 0xFFFFFFFFu);
    }
    bool Cond(int cc) const {
        switch (cc) {
            case 0x0: return of; case 0x1: return !of;
            case 0x2: return cf; case 0x3: return !cf;
            case 0x4: return zf; case 0x5: return !zf;
            case 0x6: return cf || zf; case 0x7: return !cf && !zf;
            case 0x8: return sf; case 0x9: return !sf;
            case 0xA: return pf; case 0xB: return !pf;
            case 0xC: return sf != of; case 0xD: return sf == of;
            case 0xE: return zf || (sf != of);
            case 0xF: return !zf && (sf == of);
        }
        return false;
    }
    // --- x87 FPU（第六輪）：堆疊以 double 保存，fpu[0]=ST(0) ---
    double fpu[8] = {};
    int fpuDepth = 0;
    uint16_t fpuCw = 0x037F;  // 控制字
    uint16_t fpuSw = 0;       // 狀態字（C0/C1/C2/C3 = bits 8/9/10/14）
    void FpuInit() {
        fpuDepth = 0;
        fpuCw = 0x037F;
        fpuSw = 0;
        for (double& v : fpu) v = 0;
    }
    void FpuPush(double v) {
        if (fpuDepth >= 8) {  // 溢位：丟棄最底層（近似）
            for (int i = 7; i > 0; --i) fpu[i] = fpu[i - 1];
        } else {
            for (int i = fpuDepth; i > 0; --i) fpu[i] = fpu[i - 1];
            ++fpuDepth;
        }
        fpu[0] = v;
    }
    double FpuPop() {
        if (fpuDepth <= 0) return 0.0;
        double v = fpu[0];
        for (int i = 0; i + 1 < fpuDepth; ++i) fpu[i] = fpu[i + 1];
        --fpuDepth;
        return v;
    }
    double FpuSt(int i) const {
        return (i >= 0 && i < fpuDepth) ? fpu[i] : 0.0;
    }
    void FpuSetSt(int i, double v) {
        if (i < 0 || i >= 8) return;
        if (i >= fpuDepth) fpuDepth = i + 1;
        fpu[i] = v;
    }
    void FpuCompare(double a, double b) {
        fpuSw &= ~0x4500;  // 清 C0/C2/C3
        if (std::isnan(a) || std::isnan(b)) fpuSw |= 0x4500;
        else if (a < b) fpuSw |= 0x0100;        // C0
        else if (a == b) fpuSw |= 0x4000;       // C3
    }
    void Fault(const char* what, uint16_t atIp, int opcode) {
        char buf[256];
        snprintf(buf, sizeof(buf), "%s CS:IP=%04X:%04X opcode=%02X",
                 what, CS(), atIp, opcode);
        fault = buf;
        halted = true;
        Logf("[CPU] 停機：%s\n", buf);
    }
};
static Cpu g_cpu;

// ModRM 解碼結果
struct RM {
    int mod = 0, reg = 0, rm = 0;
    bool isMem = false;
    uint16_t segSel = 0, off = 0;
};
static uint16_t SegByOverride(Cpu& c, int segOverride) {
    if (segOverride < 4) return c.seg[segOverride];
    return segOverride == 4 ? c.segFs : c.segGs;
}
static RM DecodeRM(Cpu& c, int segOverride, bool addr32 = false) {
    uint8_t m = c.Fetch8();
    RM out;
    out.mod = m >> 6; out.reg = (m >> 3) & 7; out.rm = m & 7;
    if (out.mod == 3) { out.isMem = false; return out; }
    out.isMem = true;
    if (addr32) {
        // 67h：32 位元定址（SIB），有效位址截斷為 segment 內 offset
        uint32_t ea = 0;
        bool useSS = false;
        if (out.rm == 4) {  // SIB
            uint8_t sib = c.Fetch8();
            int scale = sib >> 6, index = (sib >> 3) & 7, base = sib & 7;
            if (index != 4) ea += c.GetR32(index) << scale;
            if (base == 5 && out.mod == 0) {
                ea += c.Fetch32();
            } else {
                ea += c.GetR32(base);
                if (base == 4 || base == 5) useSS = true;
            }
        } else if (out.rm == 5 && out.mod == 0) {
            ea = c.Fetch32();
        } else {
            ea = c.GetR32(out.rm);
            if (out.rm == 4 || out.rm == 5) useSS = true;
        }
        if (out.mod == 1) ea += (int8_t)c.Fetch8();
        else if (out.mod == 2) ea += (int32_t)c.Fetch32();
        out.off = (uint16_t)ea;
        out.segSel = segOverride >= 0 ? SegByOverride(c, segOverride)
                                      : (useSS ? c.SS() : c.DS());
        return out;
    }
    uint32_t ea = 0;
    bool useSS = false;
    switch (out.rm) {
        case 0: ea = c.BX() + c.SI(); break;
        case 1: ea = c.BX() + c.DI(); break;
        case 2: ea = c.BP() + c.SI(); useSS = true; break;
        case 3: ea = c.BP() + c.DI(); useSS = true; break;
        case 4: ea = c.SI(); break;
        case 5: ea = c.DI(); break;
        case 6:
            if (out.mod == 0) { ea = c.Fetch16(); }
            else { ea = c.BP(); useSS = true; }
            break;
        case 7: ea = c.BX(); break;
    }
    if (out.mod == 1) ea += (int8_t)c.Fetch8();
    else if (out.mod == 2) ea += c.Fetch16();
    out.off = (uint16_t)ea;
    if (segOverride >= 0) out.segSel = SegByOverride(c, segOverride);
    else out.segSel = useSS ? c.SS() : c.DS();
    return out;
}
static uint32_t ReadRM(Cpu& c, const RM& rm, int bits) {
    if (!rm.isMem) return c.GetReg(rm.rm, bits);
    if (bits == 8) return g_mem.Read8(rm.segSel, rm.off);
    if (bits == 16) return g_mem.Read16(rm.segSel, rm.off);
    return g_mem.Read32(rm.segSel, rm.off);
}
static void WriteRM(Cpu& c, const RM& rm, int bits, uint32_t v) {
    if (!rm.isMem) c.SetReg(rm.rm, bits, v);
    else if (bits == 8) g_mem.Write8(rm.segSel, rm.off, (uint8_t)v);
    else if (bits == 16) g_mem.Write16(rm.segSel, rm.off, (uint16_t)v);
    else g_mem.Write32(rm.segSel, rm.off, v);
}

// ALU 操作 0=ADD 1=OR 2=ADC 3=SBB 4=AND 5=SUB 6=XOR 7=CMP
static uint32_t Alu(Cpu& c, int op, uint32_t a, uint32_t b, int bits) {
    switch (op) {
        case 0: return c.DoAdd(a, b, bits);
        case 1: return c.DoLogic(a | b, bits);
        case 2: return c.DoAdd(a, b, bits, true);
        case 3: return c.DoSub(a, b, bits, true);
        case 4: return c.DoLogic(a & b, bits);
        case 5: return c.DoSub(a, b, bits);
        case 6: return c.DoLogic(a ^ b, bits);
        case 7: return c.DoSub(a, b, bits);
    }
    return 0;
}


// ---------------------------------------------------------------------------
// x87 FPU 子集（第六輪）：暫存器堆疊以 double 保存，80 位元 extended
// 載入/儲存時轉換（精度上限為 double，約 15-16 位十進位數字，明標限制）
// ---------------------------------------------------------------------------
static double FpuReadFloat(uint16_t sel, uint16_t off) {
    uint32_t bits = g_mem.Read32(sel, off);
    float f;
    memcpy(&f, &bits, 4);
    return f;
}
static void FpuWriteFloat(uint16_t sel, uint16_t off, double v) {
    float f = (float)v;
    uint32_t bits;
    memcpy(&bits, &f, 4);
    g_mem.Write32(sel, off, bits);
}
static double FpuReadDouble(uint16_t sel, uint16_t off) {
    uint64_t bits = g_mem.Read32(sel, off) |
                    ((uint64_t)g_mem.Read32(sel, (uint16_t)(off + 4)) << 32);
    double d;
    memcpy(&d, &bits, 8);
    return d;
}
static void FpuWriteDouble(uint16_t sel, uint16_t off, double v) {
    uint64_t bits;
    memcpy(&bits, &v, 8);
    g_mem.Write32(sel, off, (uint32_t)bits);
    g_mem.Write32(sel, (uint16_t)(off + 4), (uint32_t)(bits >> 32));
}
static double FpuReadTbyte(uint16_t sel, uint16_t off) {
    uint64_t mant = g_mem.Read32(sel, off) |
                    ((uint64_t)g_mem.Read32(sel, (uint16_t)(off + 4)) << 32);
    uint16_t se = g_mem.Read16(sel, (uint16_t)(off + 8));
    int exp = se & 0x7FFF;
    bool neg = (se & 0x8000) != 0;
    double v;
    if (exp == 0x7FFF) {
        v = mant == 0x8000000000000000ull ? INFINITY : NAN;
    } else if (exp == 0 && mant == 0) {
        v = 0.0;
    } else {
        // mantissa 含 explicit integer bit：value = mant / 2^63 * 2^(exp-16383)
        v = ldexp((double)mant, (exp == 0 ? -16382 : exp - 16383) - 63);
    }
    return neg ? -v : v;
}
static void FpuWriteTbyte(uint16_t sel, uint16_t off, double v) {
    uint64_t mant = 0;
    int exp = 0;
    bool neg = std::signbit(v) != 0;
    double a = fabs(v);
    if (std::isnan(a)) {
        exp = 0x7FFF; mant = 0xC000000000000000ull;
    } else if (std::isinf(a)) {
        exp = 0x7FFF; mant = 0x8000000000000000ull;
    } else if (a > 0) {
        int e = 0;
        double frac = frexp(a, &e);  // a = frac * 2^e, frac in [0.5,1)
        exp = e - 1 + 16383;
        mant = (uint64_t)ldexp(frac, 64);  // integer bit 落在 bit63
        if (exp >= 0x7FFF) { exp = 0x7FFF; mant = 0x8000000000000000ull; }
        if (exp <= 0) { exp = 0; mant = 0; }  // 下溢近似為 0
    }
    g_mem.Write32(sel, off, (uint32_t)mant);
    g_mem.Write32(sel, (uint16_t)(off + 4), (uint32_t)(mant >> 32));
    g_mem.Write16(sel, (uint16_t)(off + 8),
                  (uint16_t)(exp | (neg ? 0x8000 : 0)));
}
static int64_t FpuReadInt(uint16_t sel, uint16_t off, int bytes) {
    if (bytes == 2) return (int16_t)g_mem.Read16(sel, off);
    if (bytes == 4) return (int32_t)g_mem.Read32(sel, off);
    uint64_t bits = g_mem.Read32(sel, off) |
                    ((uint64_t)g_mem.Read32(sel, (uint16_t)(off + 4)) << 32);
    return (int64_t)bits;
}
static void FpuWriteInt(Cpu& c, uint16_t sel, uint16_t off, int bytes,
                        double v) {
    // 依控制字 RC 欄位（bits 10-11）捨入
    double r;
    switch ((c.fpuCw >> 10) & 3) {
        case 1: r = floor(v); break;
        case 2: r = ceil(v); break;
        case 3: r = trunc(v); break;
        default: r = nearbyint(v); break;
    }
    if (bytes == 2) {
        int64_t iv = (int64_t)r;
        if (std::isnan(r) || iv > 32767 || iv < -32768) iv = -32768;
        g_mem.Write16(sel, off, (uint16_t)iv);
    } else if (bytes == 4) {
        int64_t iv = (int64_t)r;
        if (std::isnan(r) || iv > INT32_MAX || iv < INT32_MIN)
            iv = INT32_MIN;
        g_mem.Write32(sel, off, (uint32_t)iv);
    } else {
        int64_t iv = (int64_t)r;
        if (std::isnan(r) || r > 9.223372036854776e18 ||
            r < -9.223372036854776e18)
            iv = INT64_MIN;
        g_mem.Write32(sel, off, (uint32_t)iv);
        g_mem.Write32(sel, (uint16_t)(off + 4), (uint32_t)((uint64_t)iv >> 32));
    }
}
// packed BCD（18 位十進位 + 符號 byte）
static double FpuReadBcd(uint16_t sel, uint16_t off) {
    double v = 0;
    for (int i = 8; i >= 0; --i) {
        uint8_t b = g_mem.Read8(sel, (uint16_t)(off + i));
        v = v * 100 + ((b >> 4) & 0xF) * 10 + (b & 0xF);
    }
    if (g_mem.Read8(sel, (uint16_t)(off + 9)) & 0x80) v = -v;
    return v;
}
static void FpuWriteBcd(Cpu& c, uint16_t sel, uint16_t off, double v) {
    double r = nearbyint(fabs(v));
    (void)c;
    for (int i = 0; i < 9; ++i) {
        int pair = (int)fmod(r, 100.0);
        r = floor(r / 100.0);
        g_mem.Write8(sel, (uint16_t)(off + i),
                     (uint8_t)(((pair / 10) << 4) | (pair % 10)));
    }
    g_mem.Write8(sel, (uint16_t)(off + 9), v < 0 ? 0x80 : 0);
}
static uint16_t FpuTagWord(const Cpu& c) {
    uint16_t tag = 0;
    for (int i = 0; i < 8; ++i) {
        int t;
        if (i >= c.fpuDepth) t = 3;                 // empty
        else if (c.fpu[i] == 0) t = 1;              // zero
        else if (!std::isfinite(c.fpu[i])) t = 2;   // special
        else t = 0;                                 // valid
        tag |= (uint16_t)(t << (i * 2));
    }
    return tag;
}
// 環境（14 bytes：cw, sw, tag, ip, cs/opcode, operand ptr）近似存取
static void FpuStoreEnv(Cpu& c, uint16_t sel, uint16_t off) {
    g_mem.Write16(sel, off, c.fpuCw);
    g_mem.Write16(sel, (uint16_t)(off + 2), c.fpuSw);
    g_mem.Write16(sel, (uint16_t)(off + 4), FpuTagWord(c));
    for (int i = 6; i < 14; i += 2)
        g_mem.Write16(sel, (uint16_t)(off + i), 0);
}
static void FpuLoadEnv(Cpu& c, uint16_t sel, uint16_t off) {
    c.fpuCw = g_mem.Read16(sel, off);
    c.fpuSw = g_mem.Read16(sel, (uint16_t)(off + 2)) & 0x4700;
}
// 執行一條 x87 指令（op = D8-DF）
static void FpuStep(Cpu& c, uint8_t op, int segOverride, bool addr32,
                    uint16_t startIp) {
    RM rm = DecodeRM(c, segOverride, addr32);
    int ext = rm.reg;
    int i = rm.rm;  // mod=3 時為 ST(i)
    auto fault = [&]() {
        char buf[64];
        snprintf(buf, sizeof(buf), "未實作 FPU 指令 %02X /%d mod=%d",
                 op, ext, rm.mod);
        c.Fault(buf, startIp, op);
    };
    if (rm.isMem) {
        uint16_t sel = rm.segSel, off = rm.off;
        switch (op) {
            case 0xD8: case 0xDC: {  // m32real / m64real 算術
                double v = op == 0xD8 ? FpuReadFloat(sel, off)
                                      : FpuReadDouble(sel, off);
                double s = c.FpuSt(0);
                switch (ext) {
                    case 0: c.FpuSetSt(0, s + v); break;
                    case 1: c.FpuSetSt(0, s * v); break;
                    case 2: c.FpuCompare(s, v); break;
                    case 3: c.FpuCompare(s, v); c.FpuPop(); break;
                    case 4: c.FpuSetSt(0, s - v); break;
                    case 5: c.FpuSetSt(0, v - s); break;
                    case 6: c.FpuSetSt(0, s / v); break;
                    case 7: c.FpuSetSt(0, v / s); break;
                }
                return;
            }
            case 0xD9:
                switch (ext) {
                    case 0: c.FpuPush(FpuReadFloat(sel, off)); return;
                    case 2: FpuWriteFloat(sel, off, c.FpuSt(0)); return;
                    case 3:
                        FpuWriteFloat(sel, off, c.FpuSt(0)); c.FpuPop();
                        return;
                    case 4: FpuLoadEnv(c, sel, off); return;
                    case 5: c.fpuCw = g_mem.Read16(sel, off); return;
                    case 6: FpuStoreEnv(c, sel, off); return;
                    case 7: g_mem.Write16(sel, off, c.fpuCw); return;
                    default: fault(); return;
                }
            case 0xDA: case 0xDE: {  // m32int / m16int 算術
                double v = (double)FpuReadInt(sel, off, op == 0xDA ? 4 : 2);
                double s = c.FpuSt(0);
                switch (ext) {
                    case 0: c.FpuSetSt(0, s + v); break;
                    case 1: c.FpuSetSt(0, s * v); break;
                    case 2: c.FpuCompare(s, v); break;
                    case 3: c.FpuCompare(s, v); c.FpuPop(); break;
                    case 4: c.FpuSetSt(0, s - v); break;
                    case 5: c.FpuSetSt(0, v - s); break;
                    case 6: c.FpuSetSt(0, s / v); break;
                    case 7: c.FpuSetSt(0, v / s); break;
                }
                return;
            }
            case 0xDB:
                switch (ext) {
                    case 0:
                        c.FpuPush((double)FpuReadInt(sel, off, 4)); return;
                    case 2: FpuWriteInt(c, sel, off, 4, c.FpuSt(0)); return;
                    case 3:
                        FpuWriteInt(c, sel, off, 4, c.FpuSt(0));
                        c.FpuPop(); return;
                    case 5: c.FpuPush(FpuReadTbyte(sel, off)); return;
                    case 7:
                        FpuWriteTbyte(sel, off, c.FpuSt(0)); c.FpuPop();
                        return;
                    default: fault(); return;
                }
            case 0xDD:
                switch (ext) {
                    case 0: c.FpuPush(FpuReadDouble(sel, off)); return;
                    case 2: FpuWriteDouble(sel, off, c.FpuSt(0)); return;
                    case 3:
                        FpuWriteDouble(sel, off, c.FpuSt(0)); c.FpuPop();
                        return;
                    case 4: {  // FRSTOR（環境 + 8 個 tbyte，近似）
                        FpuLoadEnv(c, sel, off);
                        c.fpuDepth = 0;
                        for (int k = 0; k < 8; ++k) {
                            double v = FpuReadTbyte(
                                sel, (uint16_t)(off + 14 + k * 10));
                            c.fpu[k] = v;
                        }
                        c.fpuDepth = 8;
                        return;
                    }
                    case 6: {  // FNSAVE（存環境 + 暫存器後 finit）
                        FpuStoreEnv(c, sel, off);
                        for (int k = 0; k < 8; ++k)
                            FpuWriteTbyte(sel, (uint16_t)(off + 14 + k * 10),
                                          k < c.fpuDepth ? c.fpu[k] : 0.0);
                        c.FpuInit();
                        return;
                    }
                    case 7: g_mem.Write16(sel, off, c.fpuSw); return;
                    default: fault(); return;
                }
            case 0xDF:
                switch (ext) {
                    case 0:
                        c.FpuPush((double)FpuReadInt(sel, off, 2)); return;
                    case 2: FpuWriteInt(c, sel, off, 2, c.FpuSt(0)); return;
                    case 3:
                        FpuWriteInt(c, sel, off, 2, c.FpuSt(0));
                        c.FpuPop(); return;
                    case 4: c.FpuPush(FpuReadBcd(sel, off)); return;
                    case 5:
                        c.FpuPush((double)FpuReadInt(sel, off, 8)); return;
                    case 6:
                        FpuWriteBcd(c, sel, off, c.FpuSt(0)); c.FpuPop();
                        return;
                    case 7:
                        FpuWriteInt(c, sel, off, 8, c.FpuSt(0));
                        c.FpuPop(); return;
                    default: fault(); return;
                }
        }
        fault();
        return;
    }
    // mod = 3：暫存器形式
    double s = c.FpuSt(0), t = c.FpuSt(i);
    switch (op) {
        case 0xD8:  // 算術 ST, ST(i)
            switch (ext) {
                case 0: c.FpuSetSt(0, s + t); return;
                case 1: c.FpuSetSt(0, s * t); return;
                case 2: c.FpuCompare(s, t); return;
                case 3: c.FpuCompare(s, t); c.FpuPop(); return;
                case 4: c.FpuSetSt(0, s - t); return;
                case 5: c.FpuSetSt(0, t - s); return;
                case 6: c.FpuSetSt(0, s / t); return;
                case 7: c.FpuSetSt(0, t / s); return;
            }
            break;
        case 0xD9:
            if (ext == 0) { c.FpuPush(t); return; }        // FLD ST(i)
            if (ext == 1) {                                // FXCH ST(i)
                c.FpuSetSt(0, t); c.FpuSetSt(i, s); return;
            }
            if (ext == 2 && i == 0) return;                // FNOP
            if (ext == 4) {
                switch (i) {
                    case 0: c.FpuSetSt(0, -s); return;     // FCHS
                    case 1: c.FpuSetSt(0, fabs(s)); return;  // FABS
                    case 4: c.FpuCompare(s, 0.0); return;  // FTST
                    case 5: {                              // FXAM
                        c.fpuSw &= ~0x4700;
                        if (std::signbit(s)) c.fpuSw |= 0x0200;  // C1=sign
                        if (std::isnan(s)) c.fpuSw |= 0x0100;
                        else if (std::isinf(s)) c.fpuSw |= 0x0500;
                        else if (s == 0) c.fpuSw |= 0x4000;
                        else c.fpuSw |= 0x0400;
                        return;
                    }
                    default: fault(); return;
                }
            }
            if (ext == 5) {  // 載入常數
                switch (i) {
                    case 0: c.FpuPush(1.0); return;                  // FLD1
                    case 1: c.FpuPush(3.321928094887362); return;    // FLDL2T
                    case 2: c.FpuPush(1.442695040888963); return;    // FLDL2E
                    case 3: c.FpuPush(3.141592653589793); return;    // FLDPI
                    case 4: c.FpuPush(0.301029995663981); return;    // FLDLG2
                    case 5: c.FpuPush(0.693147180559945); return;    // FLDLN2
                    case 6: c.FpuPush(0.0); return;                  // FLDZ
                    default: fault(); return;
                }
            }
            if (ext == 6) {
                switch (i) {
                    case 0:  // F2XM1
                        c.FpuSetSt(0, pow(2.0, s) - 1.0); return;
                    case 1: {  // FYL2X：ST(1) *= log2(ST)，pop
                        double r = c.FpuSt(1) * (log(s) / log(2.0));
                        c.FpuPop(); c.FpuSetSt(0, r); return;
                    }
                    case 2:  // FPTAN
                        c.FpuSetSt(0, tan(s)); c.FpuPush(1.0); return;
                    case 3: {  // FPATAN
                        double r = atan2(c.FpuSt(1), s);
                        c.FpuPop(); c.FpuSetSt(0, r); return;
                    }
                    case 4: {  // FXTRACT
                        int e = 0;
                        double frac = frexp(s, &e);
                        c.FpuSetSt(0, (double)(e - 1));
                        c.FpuPush(frac * 2.0);
                        return;
                    }
                    case 5:  // FPREM1
                        c.FpuSetSt(0, remainder(s, c.FpuSt(1))); return;
                    case 6: {  // FDECSTP（堆疊指標遞減，近似旋轉）
                        double last = c.fpu[7];
                        for (int k = 7; k > 0; --k) c.fpu[k] = c.fpu[k - 1];
                        c.fpu[0] = last;
                        if (c.fpuDepth < 8) ++c.fpuDepth;
                        return;
                    }
                    case 7: {  // FINCSTP
                        double first = c.fpu[0];
                        for (int k = 0; k < 7; ++k) c.fpu[k] = c.fpu[k + 1];
                        c.fpu[7] = first;
                        if (c.fpuDepth > 0) --c.fpuDepth;
                        return;
                    }
                }
            }
            if (ext == 7) {
                switch (i) {
                    case 0:  // FPREM
                        c.FpuSetSt(0, fmod(s, c.FpuSt(1))); return;
                    case 1: {  // FYL2XP1
                        double r = c.FpuSt(1) * (log1p(s) / log(2.0));
                        c.FpuPop(); c.FpuSetSt(0, r); return;
                    }
                    case 2: c.FpuSetSt(0, sqrt(s)); return;   // FSQRT
                    case 3: {                                 // FSINCOS
                        c.FpuSetSt(0, sin(s));
                        c.FpuPush(cos(s));
                        return;
                    }
                    case 4: c.FpuSetSt(0, nearbyint(s)); return;  // FRNDINT
                    case 5:  // FSCALE
                        c.FpuSetSt(0, ldexp(s, (int)trunc(c.FpuSt(1))));
                        return;
                    case 6: c.FpuSetSt(0, sin(s)); return;    // FSIN
                    case 7: c.FpuSetSt(0, cos(s)); return;    // FCOS
                }
            }
            break;
        case 0xDA:
            if (ext == 5 && i == 1) {  // FUCOMPP
                c.FpuCompare(s, c.FpuSt(1));
                c.FpuPop(); c.FpuPop();
                return;
            }
            break;
        case 0xDB:
            if (ext == 4) {
                if (i == 2) { c.fpuSw &= ~0x00FF; return; }  // FNCLEX
                if (i == 3) { c.FpuInit(); return; }         // FNINIT
                if (i == 0 || i == 1 || i == 4) return;      // FNENI/FNDISI/FNSETPM
                fault(); return;
            }
            if (ext == 5 || ext == 6) {  // FUCOMI / FCOMI ST, ST(i)
                c.zf = c.pf = c.cf = false;
                if (std::isnan(s) || std::isnan(t)) {
                    c.zf = c.pf = c.cf = true;
                } else if (s < t) c.cf = true;
                else if (s == t) c.zf = true;
                return;
            }
            break;
        case 0xDC:  // 算術 ST(i), ST（sub/div 編碼方向與 D8 相反）
            switch (ext) {
                case 0: c.FpuSetSt(i, t + s); return;
                case 1: c.FpuSetSt(i, t * s); return;
                case 4: c.FpuSetSt(i, s - t); return;   // FSUBR ST(i),ST
                case 5: c.FpuSetSt(i, t - s); return;   // FSUB ST(i),ST
                case 6: c.FpuSetSt(i, s / t); return;   // FDIVR ST(i),ST
                case 7: c.FpuSetSt(i, t / s); return;   // FDIV ST(i),ST
                default: fault(); return;
            }
        case 0xDD:
            switch (ext) {
                case 0:  // FFREE ST(i)（移除該元素近似）
                    if (i < c.fpuDepth) {
                        for (int k = i; k + 1 < c.fpuDepth; ++k)
                            c.fpu[k] = c.fpu[k + 1];
                        --c.fpuDepth;
                    }
                    return;
                case 2: c.FpuSetSt(i, s); return;       // FST ST(i)
                case 3: c.FpuSetSt(i, s); c.FpuPop(); return;  // FSTP
                case 4: c.FpuCompare(s, t); return;     // FUCOM ST(i)
                case 5: c.FpuCompare(s, t); c.FpuPop(); return;  // FUCOMP
                default: fault(); return;
            }
        case 0xDE:  // 算術並 pop ST(i), ST
            if (ext == 3 && i == 1) {  // FCOMPP
                c.FpuCompare(s, c.FpuSt(1));
                c.FpuPop(); c.FpuPop();
                return;
            }
            switch (ext) {
                case 0: c.FpuSetSt(i, t + s); c.FpuPop(); return;
                case 1: c.FpuSetSt(i, t * s); c.FpuPop(); return;
                case 4: c.FpuSetSt(i, s - t); c.FpuPop(); return;
                case 5: c.FpuSetSt(i, t - s); c.FpuPop(); return;
                case 6: c.FpuSetSt(i, s / t); c.FpuPop(); return;
                case 7: c.FpuSetSt(i, t / s); c.FpuPop(); return;
                default: fault(); return;
            }
        case 0xDF:
            if (ext == 4 && i == 0) {  // FNSTSW AX
                c.AX() = c.fpuSw;
                return;
            }
            if (ext == 5 || ext == 6) {  // FUCOMIP / FCOMIP
                c.zf = c.pf = c.cf = false;
                if (std::isnan(s) || std::isnan(t)) {
                    c.zf = c.pf = c.cf = true;
                } else if (s < t) c.cf = true;
                else if (s == t) c.zf = true;
                c.FpuPop();
                return;
            }
            break;
    }
    fault();
}

// 執行一條指令；thunk/sentinel 由呼叫端在 step 前攔截
static void CpuStep(Cpu& c) {
    if (c.halted) return;
    uint16_t startIp = c.ip;
    int segOverride = -1;
    int rep = 0;  // 0 無, 2 REPNZ, 3 REPZ
    bool op32 = false;    // 66h operand-size prefix（386）
    bool addr32 = false;  // 67h address-size prefix（386）
    uint8_t op;
    for (;;) {
        op = c.Fetch8();
        if (op == 0x26) segOverride = 0;       // ES:
        else if (op == 0x2E) segOverride = 1;  // CS:
        else if (op == 0x36) segOverride = 2;  // SS:
        else if (op == 0x3E) segOverride = 3;  // DS:
        else if (op == 0x64) segOverride = 4;  // FS:
        else if (op == 0x65) segOverride = 5;  // GS:
        else if (op == 0x66) op32 = true;
        else if (op == 0x67) addr32 = true;
        else if (op == 0xF2) rep = 2;
        else if (op == 0xF3) rep = 3;
        else if (op == 0xF0) { /* LOCK 忽略 */ }
        else break;
    }
    const int W = op32 ? 32 : 16;  // operand size（word/dword）
    auto segOr = [&](uint16_t def) {
        return segOverride >= 0 ? SegByOverride(c, segOverride) : def;
    };
    auto fetchImmW = [&]() -> uint32_t {
        return op32 ? c.Fetch32() : c.Fetch16();
    };

    // ALU reg/mem forms 00-3D（每 8 個一組，尾數 0-5）
    if (op <= 0x3D && (op & 7) <= 5 && ((op >> 3) & 7) <= 7 &&
        !(op == 0x0F)) {
        int aluOp = (op >> 3) & 7;
        int form = op & 7;
        if (form <= 3) {
            int bits = (form & 1) ? W : 8;
            RM rm = DecodeRM(c, segOverride, addr32);
            uint32_t regVal = c.GetReg(rm.reg, bits);
            uint32_t rmVal = ReadRM(c, rm, bits);
            if (form & 2) {  // reg op= r/m
                uint32_t res = Alu(c, aluOp, regVal, rmVal, bits);
                if (aluOp != 7) c.SetReg(rm.reg, bits, res);
            } else {         // r/m op= reg
                uint32_t res = Alu(c, aluOp, rmVal, regVal, bits);
                if (aluOp != 7) WriteRM(c, rm, bits, res);
            }
        } else {             // accumulator, imm
            int bits = form == 4 ? 8 : W;
            uint32_t imm = bits == 8 ? c.Fetch8() : fetchImmW();
            uint32_t acc = c.GetReg(0, bits);
            uint32_t res = Alu(c, aluOp, acc, imm, bits);
            if (aluOp != 7) c.SetReg(0, bits, res);
        }
        return;
    }
    // PUSH/POP segment 06/07/0E/16/17/1E/1F（0F 為二字節前綴，未支援）
    if (op == 0x06 || op == 0x0E || op == 0x16 || op == 0x1E) {
        c.Push16(c.seg[(op >> 3) & 3]); return;
    }
    if (op == 0x07 || op == 0x17 || op == 0x1F) {
        c.seg[(op >> 3) & 3] = c.Pop16(); return;
    }
    if (op >= 0x40 && op <= 0x47) {  // INC r16/r32
        int i = op & 7; bool oldCf = c.cf;
        c.SetReg(i, W, c.DoAdd(c.GetReg(i, W), 1, W)); c.cf = oldCf; return;
    }
    if (op >= 0x48 && op <= 0x4F) {  // DEC r16/r32
        int i = op & 7; bool oldCf = c.cf;
        c.SetReg(i, W, c.DoSub(c.GetReg(i, W), 1, W)); c.cf = oldCf; return;
    }
    if (op >= 0x50 && op <= 0x57) {
        if (op32) c.Push32(c.GetR32(op & 7)); else c.Push16(c.r[op & 7]);
        return;
    }
    if (op >= 0x58 && op <= 0x5F) {
        if (op32) c.SetR32(op & 7, c.Pop32()); else c.r[op & 7] = c.Pop16();
        return;
    }
    if (op == 0x60) {  // PUSHA/PUSHAD
        if (op32) {
            uint32_t esp = c.GetR32(4);
            for (int i : {0, 1, 2, 3}) c.Push32(c.GetR32(i));
            c.Push32(esp);
            for (int i : {5, 6, 7}) c.Push32(c.GetR32(i));
        } else {
            uint16_t sp = c.SP();
            c.Push16(c.AX()); c.Push16(c.CX()); c.Push16(c.DX());
            c.Push16(c.BX()); c.Push16(sp); c.Push16(c.BP());
            c.Push16(c.SI()); c.Push16(c.DI());
        }
        return;
    }
    if (op == 0x61) {  // POPA/POPAD
        if (op32) {
            c.SetR32(7, c.Pop32()); c.SetR32(6, c.Pop32());
            c.SetR32(5, c.Pop32()); c.Pop32();
            c.SetR32(3, c.Pop32()); c.SetR32(2, c.Pop32());
            c.SetR32(1, c.Pop32()); c.SetR32(0, c.Pop32());
        } else {
            c.DI() = c.Pop16(); c.SI() = c.Pop16(); c.BP() = c.Pop16();
            c.Pop16(); c.BX() = c.Pop16(); c.DX() = c.Pop16();
            c.CX() = c.Pop16(); c.AX() = c.Pop16();
        }
        return;
    }
    if (op == 0x68) {  // PUSH imm16/imm32
        if (op32) c.Push32(c.Fetch32()); else c.Push16(c.Fetch16());
        return;
    }
    if (op == 0x6A) {  // PUSH imm8（sign-extend）
        int8_t v = (int8_t)c.Fetch8();
        if (op32) c.Push32((uint32_t)(int32_t)v);
        else c.Push16((uint16_t)(int16_t)v);
        return;
    }
    if (op >= 0x70 && op <= 0x7F) {  // Jcc rel8
        int8_t d = (int8_t)c.Fetch8();
        if (c.Cond(op & 0xF)) c.ip += d;
        return;
    }
    if (op == 0x80 || op == 0x81 || op == 0x82 || op == 0x83) {  // ALU r/m, imm
        int bits = (op == 0x80 || op == 0x82) ? 8 : W;
        RM rm = DecodeRM(c, segOverride, addr32);
        uint32_t imm;
        if (op == 0x81) imm = fetchImmW();
        else if (op == 0x83)
            imm = op32 ? (uint32_t)(int32_t)(int8_t)c.Fetch8()
                       : (uint16_t)(int16_t)(int8_t)c.Fetch8();
        else imm = c.Fetch8();
        uint32_t res = Alu(c, rm.reg, ReadRM(c, rm, bits), imm, bits);
        if (rm.reg != 7) WriteRM(c, rm, bits, res);
        return;
    }
    if (op == 0x84 || op == 0x85) {  // TEST r/m, reg
        int bits = op == 0x84 ? 8 : W;
        RM rm = DecodeRM(c, segOverride, addr32);
        c.DoLogic(ReadRM(c, rm, bits) & c.GetReg(rm.reg, bits), bits);
        return;
    }
    if (op == 0x86 || op == 0x87) {  // XCHG r/m, reg
        int bits = op == 0x86 ? 8 : W;
        RM rm = DecodeRM(c, segOverride, addr32);
        uint32_t a = ReadRM(c, rm, bits);
        WriteRM(c, rm, bits, c.GetReg(rm.reg, bits));
        c.SetReg(rm.reg, bits, a);
        return;
    }
    if (op >= 0x88 && op <= 0x8B) {  // MOV r/m <-> reg
        int bits = (op & 1) ? W : 8;
        RM rm = DecodeRM(c, segOverride, addr32);
        if (op & 2) c.SetReg(rm.reg, bits, ReadRM(c, rm, bits));
        else WriteRM(c, rm, bits, c.GetReg(rm.reg, bits));
        return;
    }
    if (op == 0x8C) {  // MOV r/m, seg（66h 時 zero-extend 32 位元）
        RM rm = DecodeRM(c, segOverride, addr32);
        uint16_t sv = rm.reg < 4 ? c.seg[rm.reg]
                                 : (rm.reg == 4 ? c.segFs : c.segGs);
        WriteRM(c, rm, W, sv);
        return;
    }
    if (op == 0x8D) {  // LEA
        RM rm = DecodeRM(c, segOverride, addr32);
        c.SetReg(rm.reg, W, rm.off);
        return;
    }
    if (op == 0x8E) {  // MOV seg, r/m16
        RM rm = DecodeRM(c, segOverride, addr32);
        uint16_t sv = (uint16_t)ReadRM(c, rm, 16);
        if (rm.reg < 4) c.seg[rm.reg] = sv;
        else if (rm.reg == 4) c.segFs = sv;
        else if (rm.reg == 5) c.segGs = sv;
        return;
    }
    if (op == 0x8F) {  // POP r/m
        RM rm = DecodeRM(c, segOverride, addr32);
        if (op32) WriteRM(c, rm, 32, c.Pop32());
        else WriteRM(c, rm, 16, c.Pop16());
        return;
    }
    if (op == 0x90) return;  // NOP
    if (op == 0x9B) return;  // WAIT（FPU 同步，忽略）
    if (op >= 0x91 && op <= 0x97) {  // XCHG AX/EAX, r
        if (op32) {
            uint32_t t = c.GetR32(0);
            c.SetR32(0, c.GetR32(op & 7));
            c.SetR32(op & 7, t);
        } else std::swap(c.AX(), c.r[op & 7]);
        return;
    }
    if (op == 0x98) {  // CBW / CWDE
        if (op32) c.SetR32(0, (uint32_t)(int32_t)(int16_t)c.AX());
        else c.AX() = (uint16_t)(int16_t)(int8_t)(c.AX() & 0xFF);
        return;
    }
    if (op == 0x99) {  // CWD / CDQ
        if (op32)
            c.SetR32(2, (c.GetR32(0) & 0x80000000u) ? 0xFFFFFFFFu : 0);
        else c.DX() = (c.AX() & 0x8000) ? 0xFFFF : 0;
        return;
    }
    if (op == 0x9A) {  // CALL far（66h：ptr16:32，offset 截斷）
        uint32_t off = op32 ? c.Fetch32() : c.Fetch16();
        uint16_t sel = c.Fetch16();
        c.Push16(c.CS()); c.Push16(c.ip);
        c.CS() = sel; c.ip = (uint16_t)off;
        return;
    }
    if (op == 0x9C) {  // PUSHF/PUSHFD
        uint32_t f = 0x0002 | (c.cf ? 1 : 0) | (c.pf ? 4 : 0) |
                     (c.af ? 0x10 : 0) | (c.zf ? 0x40 : 0) |
                     (c.sf ? 0x80 : 0) | (c.intf ? 0x200 : 0) |
                     (c.df ? 0x400 : 0) | (c.of ? 0x800 : 0);
        if (op32) c.Push32(f); else c.Push16((uint16_t)f);
        return;
    }
    if (op == 0x9D) {  // POPF/POPFD
        uint32_t f = op32 ? c.Pop32() : c.Pop16();
        c.cf = f & 1; c.pf = f & 4; c.af = f & 0x10; c.zf = f & 0x40;
        c.sf = f & 0x80; c.intf = f & 0x200; c.df = f & 0x400; c.of = f & 0x800;
        return;
    }
    if (op >= 0xA0 && op <= 0xA3) {  // MOV moffs（67h 時 disp32）
        uint16_t off = addr32 ? (uint16_t)c.Fetch32() : c.Fetch16();
        uint16_t sel = segOr(c.DS());
        if (op == 0xA0) c.SetR8(0, g_mem.Read8(sel, off));
        else if (op == 0xA1) c.SetReg(0, W, W == 32 ? g_mem.Read32(sel, off)
                                                    : g_mem.Read16(sel, off));
        else if (op == 0xA2) g_mem.Write8(sel, off, c.GetR8(0));
        else if (W == 32) g_mem.Write32(sel, off, c.GetR32(0));
        else g_mem.Write16(sel, off, c.AX());
        return;
    }
    if (op >= 0xA4 && op <= 0xAF) {  // string ops
        int bits = (op & 1) ? W : 8;
        int step = (bits / 8) * (c.df ? -1 : 1);
        auto readAt = [&](uint16_t sel, uint16_t off) -> uint32_t {
            if (bits == 8) return g_mem.Read8(sel, off);
            if (bits == 16) return g_mem.Read16(sel, off);
            return g_mem.Read32(sel, off);
        };
        auto writeAt = [&](uint16_t sel, uint16_t off, uint32_t v) {
            if (bits == 8) g_mem.Write8(sel, off, (uint8_t)v);
            else if (bits == 16) g_mem.Write16(sel, off, (uint16_t)v);
            else g_mem.Write32(sel, off, v);
        };
        auto one = [&]() {
            switch (op & 0xFE) {
                case 0xA4:  // MOVS
                    writeAt(c.ES(), c.DI(), readAt(segOr(c.DS()), c.SI()));
                    c.SI() = (uint16_t)(c.SI() + step);
                    c.DI() = (uint16_t)(c.DI() + step);
                    break;
                case 0xA6:  // CMPS
                    c.DoSub(readAt(segOr(c.DS()), c.SI()),
                            readAt(c.ES(), c.DI()), bits);
                    c.SI() = (uint16_t)(c.SI() + step);
                    c.DI() = (uint16_t)(c.DI() + step);
                    break;
                case 0xA8: {  // TEST acc, imm
                    uint32_t imm = bits == 8 ? c.Fetch8() : fetchImmW();
                    c.DoLogic(c.GetReg(0, bits) & imm, bits);
                    break;
                }
                case 0xAA:  // STOS
                    writeAt(c.ES(), c.DI(), c.GetReg(0, bits));
                    c.DI() = (uint16_t)(c.DI() + step);
                    break;
                case 0xAC:  // LODS
                    c.SetReg(0, bits, readAt(segOr(c.DS()), c.SI()));
                    c.SI() = (uint16_t)(c.SI() + step);
                    break;
                case 0xAE:  // SCAS
                    c.DoSub(c.GetReg(0, bits), readAt(c.ES(), c.DI()), bits);
                    c.DI() = (uint16_t)(c.DI() + step);
                    break;
            }
        };
        if (rep && (op & 0xFE) != 0xA8) {
            // 67h 時計數用 ECX，否則 CX
            while ((addr32 ? c.GetR32(1) : c.CX()) != 0) {
                one();
                if (addr32) c.SetR32(1, c.GetR32(1) - 1);
                else c.CX()--;
                if ((op & 0xFE) == 0xA6 || (op & 0xFE) == 0xAE) {
                    if (rep == 3 && !c.zf) break;
                    if (rep == 2 && c.zf) break;
                }
            }
        } else one();
        return;
    }
    if (op >= 0xB0 && op <= 0xB7) { c.SetR8(op & 7, c.Fetch8()); return; }
    if (op >= 0xB8 && op <= 0xBF) {  // MOV r, imm16/imm32
        c.SetReg(op & 7, W, fetchImmW());
        return;
    }
    if (op == 0xC0 || op == 0xC1 || op == 0xD0 || op == 0xD1 ||
        op == 0xD2 || op == 0xD3) {  // shifts
        int bits = (op & 1) ? W : 8;
        RM rm = DecodeRM(c, segOverride, addr32);
        int count;
        if (op == 0xC0 || op == 0xC1) count = c.Fetch8() & 0x1F;
        else if (op == 0xD0 || op == 0xD1) count = 1;
        else count = c.GetR8(1) & 0x1F;
        uint32_t v = ReadRM(c, rm, bits);
        uint32_t mask = bits == 8 ? 0xFFu : bits == 16 ? 0xFFFFu : 0xFFFFFFFFu;
        uint32_t sign = 1u << (bits - 1);
        for (int i = 0; i < count; ++i) {
            switch (rm.reg) {
                case 0: c.cf = (v & sign) != 0; v = ((v << 1) | (c.cf ? 1 : 0)) & mask; break;  // ROL
                case 1: c.cf = v & 1; v = (v >> 1) | (c.cf ? sign : 0); break;                    // ROR
                case 2: { bool ncf = (v & sign) != 0; v = ((v << 1) | (c.cf ? 1 : 0)) & mask; c.cf = ncf; break; }  // RCL
                case 3: { bool ncf = v & 1; v = (v >> 1) | (c.cf ? sign : 0); c.cf = ncf; break; }                    // RCR
                case 4: case 6: c.cf = (v & sign) != 0; v = (v << 1) & mask; break;  // SHL
                case 5: c.cf = v & 1; v >>= 1; break;                                // SHR
                case 7: c.cf = v & 1; v = (v >> 1) | (v & sign); break;              // SAR
            }
        }
        if (count) {
            if (rm.reg >= 4) c.SetSZP(v, bits);
            if (count == 1) {
                if (rm.reg == 4 || rm.reg == 6) c.of = c.cf != ((v & sign) != 0);
                else if (rm.reg == 5) c.of = ((ReadRM(c, rm, bits) & sign) != 0);
                else if (rm.reg == 7) c.of = false;
            }
        }
        WriteRM(c, rm, bits, v);
        return;
    }
    if (op == 0xC2) {
        uint16_t n = c.Fetch16();
        c.ip = op32 ? (uint16_t)c.Pop32() : c.Pop16();
        c.SP() = (uint16_t)(c.SP() + n);
        return;
    }
    if (op == 0xC3) { c.ip = op32 ? (uint16_t)c.Pop32() : c.Pop16(); return; }
    if (op == 0xC4 || op == 0xC5) {  // LES/LDS
        RM rm = DecodeRM(c, segOverride, addr32);
        if (op32) {
            c.SetR32(rm.reg, g_mem.Read32(rm.segSel, rm.off));
            c.seg[op == 0xC4 ? 0 : 3] =
                g_mem.Read16(rm.segSel, (uint16_t)(rm.off + 4));
        } else {
            c.r[rm.reg] = g_mem.Read16(rm.segSel, rm.off);
            c.seg[op == 0xC4 ? 0 : 3] =
                g_mem.Read16(rm.segSel, (uint16_t)(rm.off + 2));
        }
        return;
    }
    if (op == 0xC6 || op == 0xC7) {  // MOV r/m, imm
        int bits = op == 0xC6 ? 8 : W;
        RM rm = DecodeRM(c, segOverride, addr32);
        WriteRM(c, rm, bits, bits == 8 ? c.Fetch8() : fetchImmW());
        return;
    }
    if (op == 0xC8) {  // ENTER（level 忽略）
        uint16_t size = c.Fetch16(); c.Fetch8();
        if (op32) {
            c.Push32(c.GetR32(5));
            c.SetR32(5, c.SP());
        } else {
            c.Push16(c.BP()); c.BP() = c.SP();
        }
        c.SP() = (uint16_t)(c.SP() - size);
        return;
    }
    if (op == 0xC9) {  // LEAVE
        c.SP() = c.BP();
        if (op32) c.SetR32(5, c.Pop32()); else c.BP() = c.Pop16();
        return;
    }
    if (op == 0xCA) {  // RETF imm
        uint16_t n = c.Fetch16();
        c.ip = op32 ? (uint16_t)c.Pop32() : c.Pop16();
        c.CS() = c.Pop16();
        c.SP() = (uint16_t)(c.SP() + n);
        return;
    }
    if (op == 0xCB) {  // RETF
        c.ip = op32 ? (uint16_t)c.Pop32() : c.Pop16();
        c.CS() = c.Pop16();
        return;
    }
    if (op == 0xCC) { c.Fault("INT3", startIp, op); return; }
    if (op == 0xCD) {  // INT imm（實測樣本啟動段常用子集）
        uint8_t n = c.Fetch8();
        uint8_t ah = c.GetR8(4), al = c.GetR8(0);
        if (n == 0x21) {
            Logf("[DOS] INT21 AH=%02X AL=%02X BX=%04X CX=%04X DX=%04X\n",
                 ah, al, c.BX(), c.CX(), c.DX());
            switch (ah) {
            case 0x30: c.AX() = 0x0005; c.BX() = 0; c.CX() = 0; return;  // DOS 5.0
            case 0x25: c.intVec[al][0] = c.DS(); c.intVec[al][1] = c.DX(); return;
            case 0x35: c.ES() = c.intVec[al][0] ? c.intVec[al][0] : 0xF000;
                       c.BX() = c.intVec[al][1]; return;
            case 0x4C: { char buf[64];
                snprintf(buf, sizeof(buf), "guest INT21 AH=4C 結束 AL=%u", al);
                c.halted = true; c.fault = buf; Logf("[CPU] %s\n", buf); return; }
            case 0x00: c.halted = true; c.fault = "guest INT21 AH=00 結束"; return;
            case 0x19: c.SetR8(0, 2); return;                 // 目前磁碟 C:
            case 0x0E: c.SetR8(0, 26); return;                // 磁碟數
            case 0x47: g_mem.Write8(c.DS(), c.SI(), 0); c.cf = false; return;  // cwd=""
            case 0x2A: { SYSTEMTIME st; GetLocalTime(&st);
                c.CX() = st.wYear; c.SetR8(6, (uint8_t)st.wMonth);
                c.SetR8(2, (uint8_t)st.wDay); c.SetR8(0, (uint8_t)st.wDayOfWeek); return; }
            case 0x2C: { SYSTEMTIME st; GetLocalTime(&st);
                c.SetR8(5, (uint8_t)st.wHour); c.SetR8(1, (uint8_t)st.wMinute);
                c.SetR8(6, (uint8_t)st.wSecond); c.SetR8(2, (uint8_t)(st.wMilliseconds / 10)); return; }
            case 0x3D: case 0x3C: {  // 開啟/建立檔案 DS:DX
                std::string name = g_mem.ReadStr(c.DS(), c.DX());
                std::string path = name;
                if (path.find(':') == std::string::npos &&
                    (path.empty() || path[0] != '\\') && !g_dosBaseDir.empty()) {
                    // name 可能已含 guest 路徑（GetModuleFileName
                    // 衍生，Hangman HANGMAN.DAT），先試原名再加前綴
                    FILE* probe = fopen(path.c_str(), "rb");
                    if (probe) fclose(probe);
                    else path = g_dosBaseDir + path;
                }
                else if (!g_dosBaseDir.empty()) {
                    // C:\defaultw.map 等絕對路徑：宿主無此檔時對映
                    // guest 目錄同名檔（Fractint 實測）
                    FILE* probe = fopen(path.c_str(), "rb");
                    if (probe) fclose(probe);
                    else {
                        size_t sl = path.find_last_of("\\/");
                        std::string alt = g_dosBaseDir +
                            (sl == std::string::npos ? path
                                                     : path.substr(sl + 1));
                        FILE* p2 = fopen(alt.c_str(), "rb");
                        if (p2) { fclose(p2); path = alt; }
                    }
                }
                const char* mode = ah == 0x3C ? "wb+" :
                    (al & 3) == 1 ? "ab" : (al & 3) == 2 ? "rb+" : "rb";
                FILE* f = fopen(path.c_str(), mode);
                if (!f && (al & 3) == 2) f = fopen(path.c_str(), "rb");
                Logf("[DOS] INT21 AH=%02X %s -> %s\n", ah, name.c_str(),
                     f ? "OK" : "失敗");
                if (!f) { c.cf = true; c.AX() = 2; return; }
                int h = g_dosNextHandle++;
                g_dosFiles[h] = f;
                c.AX() = (uint16_t)h; c.cf = false; return; }
            case 0x3E: {  // 關閉 handle BX
                auto it = g_dosFiles.find(c.BX());
                if (it != g_dosFiles.end()) { fclose(it->second);
                    g_dosFiles.erase(it); }
                c.cf = false; return; }
            case 0x42: {  // seek BX, CX:DX, AL=origin
                auto it = g_dosFiles.find(c.BX());
                if (it == g_dosFiles.end()) { c.cf = true; c.AX() = 6; return; }
                long off = (int32_t)(((uint32_t)c.CX() << 16) | c.DX());
                fseek(it->second, off, al == 1 ? SEEK_CUR :
                      al == 2 ? SEEK_END : SEEK_SET);
                long pos = ftell(it->second);
                c.AX() = (uint16_t)pos; c.DX() = (uint16_t)(pos >> 16);
                c.cf = false; return; }
            case 0x40: {  // 寫入 handle
                if (c.BX() <= 2) {
                    std::string s = g_mem.ReadStr(c.DS(), c.DX(), c.CX());
                    Logf("[DOS] stdout: %s\n", s.c_str());
                    c.AX() = c.CX(); c.cf = false; return;
                }
                auto it = g_dosFiles.find(c.BX());
                if (it == g_dosFiles.end()) { c.cf = true; c.AX() = 6; return; }
                int n = 0;
                for (int i = 0; i < c.CX(); ++i)
                    if (fputc(g_mem.Read8(c.DS(), (uint16_t)(c.DX() + i)),
                              it->second) != EOF) ++n;
                fflush(it->second);
                c.AX() = (uint16_t)n; c.cf = false; return; }
            case 0x3F: {  // 讀取 handle BX -> DS:DX, CX bytes
                auto it = g_dosFiles.find(c.BX());
                if (it == g_dosFiles.end()) { c.AX() = 0; c.cf = false; return; }
                int n = 0;
                for (int i = 0; i < c.CX(); ++i) {
                    int ch = fgetc(it->second);
                    if (ch == EOF) break;
                    g_mem.Write8(c.DS(), (uint16_t)(c.DX() + i), (uint8_t)ch);
                    ++n;
                }
                Logf("[DOS] INT21 AH=3F handle=%u read %d/%u\n",
                     c.BX(), n, c.CX());
                c.AX() = (uint16_t)n; c.cf = false; return; }
            case 0x44: {  // IOCTL：AL=0 取得裝置資訊
                if (al == 0) {
                    // 一般檔案 DX bit7=0；console bit7=1。
                    // 舊版一律回 0x0080，CRT 誤判檔案為裝置
                    // （Fractint QuickWin error 嫌疑）。
                    c.DX() = g_dosFiles.count(c.BX()) ? 0x0002 : 0x80D3;
                }
                c.cf = false; return; }
            case 0x45: {  // dup handle BX -> AX
                auto it = g_dosFiles.find(c.BX());
                if (it == g_dosFiles.end()) { c.cf = true; c.AX() = 6; return; }
                int h = g_dosNextHandle++;
                g_dosFiles[h] = it->second;
                c.AX() = (uint16_t)h; c.cf = false; return; }
            case 0x46: {  // forced dup BX -> CX
                auto it = g_dosFiles.find(c.BX());
                if (it == g_dosFiles.end()) { c.cf = true; c.AX() = 6; return; }
                g_dosFiles[c.CX()] = it->second;
                c.AX() = c.CX(); c.cf = false; return; }
            case 0x68: case 0x5C: c.cf = false; return;  // commit/lock
            case 0x39: case 0x3A: case 0x3B:  // mkdir/rmdir/chdir：視為成功
                c.cf = false; return;
            case 0x41: {  // delete DS:DX
                std::string name = g_mem.ReadStr(c.DS(), c.DX());
                std::string path = name.find(':') == std::string::npos
                    ? g_dosBaseDir + name : name;
                c.cf = remove(path.c_str()) != 0;
                if (c.cf) c.AX() = 2;
                return; }
            case 0x4E: case 0x4F: {  // find first/next：DTA 填單一結果
                // 簡化：只支援確切檔名（無萬用字元）存在性檢查
                if (ah == 0x4F) { c.cf = true; c.AX() = 18; return; }
                std::string name = g_mem.ReadStr(c.DS(), c.DX());
                std::string path = name;
                FILE* f = fopen(path.c_str(), "rb");
                if (!f && name.find(':') == std::string::npos) {
                    path = g_dosBaseDir + name;
                    f = fopen(path.c_str(), "rb");
                }
                if (!f) {
                    size_t sl2 = name.find_last_of("\\/");
                    if (sl2 != std::string::npos) {
                        path = g_dosBaseDir + name.substr(sl2 + 1);
                        f = fopen(path.c_str(), "rb");
                    }
                }
                if (!f) { c.cf = true; c.AX() = 2; return; }
                fseek(f, 0, SEEK_END);
                long sz = ftell(f); fclose(f);
                uint16_t dtaSel = g_dtaSel, dtaOff = g_dtaOff;
                if (!dtaSel) { dtaSel = 0x0AB0; dtaOff = 0x80; }
                g_mem.Write8(dtaSel, (uint16_t)(dtaOff + 21), 0x20);
                g_mem.Write16(dtaSel, (uint16_t)(dtaOff + 22), 0);
                g_mem.Write16(dtaSel, (uint16_t)(dtaOff + 24), 0x5821);
                g_mem.Write32(dtaSel, (uint16_t)(dtaOff + 26), (uint32_t)sz);
                size_t sl = name.find_last_of("\\/");
                std::string base = sl == std::string::npos
                    ? name : name.substr(sl + 1);
                for (size_t i = 0; i < base.size() && i < 12; ++i)
                    g_mem.Write8(dtaSel, (uint16_t)(dtaOff + 30 + i),
                                 (uint8_t)toupper((unsigned char)base[i]));
                g_mem.Write8(dtaSel, (uint16_t)(dtaOff + 30 +
                             std::min<size_t>(base.size(), 12)), 0);
                c.cf = false; return; }
            case 0x51: case 0x62: c.BX() = 0x0ABC; return;    // PSP
            case 0x48: c.cf = true; c.AX() = 8; c.BX() = 0; return;  // 配置記憶體失敗
            case 0x1A: g_dtaSel = c.DS(); g_dtaOff = c.DX(); return;
            case 0x2F: c.ES() = g_dtaSel ? g_dtaSel : 0x0AB0;
                       c.BX() = g_dtaOff; return;
            case 0x43: c.CX() = 0x20; c.cf = false; return;   // 檔案屬性 archive
            case 0x57: c.CX() = 0; c.DX() = 0x5821; c.cf = false; return;  // 檔案日期時間
            case 0x36: c.AX() = 8; c.BX() = 0xFFFF; c.CX() = 512; c.DX() = 0xFFFF; return;  // 磁碟空間
            default: {
                static std::set<int> seen;
                if (!seen.count(ah)) { seen.insert(ah);
                    Logf("[DOS] INT21 AH=%02X 未實作，CF=1 AX=1\n", ah); }
                c.cf = true; c.AX() = 1; return; }
            }
        }
        if (n == 0x10) {  // 顯示
            if (ah == 0x0F) { c.SetR8(0, 3); c.SetR8(4, 80); c.SetR8(7, 0); }
            return;
        }
        if (n == 0x16) {  // 鍵盤
            if (ah == 0x01 || ah == 0x11) c.zf = true;
            else c.AX() = 0;
            return;
        }
        if (n == 0x1A) {  // 計時 tick
            DWORD t = GetTickCount() / 55;
            c.CX() = (uint16_t)(t >> 16); c.DX() = (uint16_t)t; c.SetR8(0, 0);
            return;
        }
        if (n == 0x33) { c.AX() = 0; c.BX() = 0; return; }  // 滑鼠：無
        if (n == 0x3F) return;  // overlay 管理略過
        if (n == 0x2F) {  // DOS multiplex 子集（第十九輪 Win3.1 應用程式實測）
            uint16_t ax = c.AX();
            Logf("[DOS] INT2F AX=%04X BX=%04X CX=%04X DX=%04X\n",
                 ax, c.BX(), c.CX(), c.DX());
            switch (ax) {
            case 0x1600:  // Windows 增強模式檢查：AL=3（Win3.x enhanced）
                c.SetR8(0, 3); return;
            case 0x1605: case 0x1606:  // Windows init/exit 廣播
            case 0x1607: case 0x1608:
                return;
            case 0x1680:  // 釋放時間片
                c.SetR8(0, 0); return;
            case 0x1687:  // DPMI 偵測：有（INT31 子集），BX=1 32位元支援
                c.AX() = 0; c.BX() = 1; c.SetR8(1, 4);  // CL=486
                c.DX() = 0x005A; c.SI() = 0;  // DPMI 0.90，不需額外段
                c.ES() = 0xF000; c.DI() = 0xFFF0; return;
            case 0x1686:  // 目前 VM id
                c.BX() = 1; return;
            case 0x1689:  // idle 通知
                return;
            case 0x1700:  // WinOldAp clipboard 安裝檢查
                c.SetR8(0, 0); return;
            case 0x4A00:  // DOS 5 task switcher
                c.SetR8(0, 0); return;
            default:  // multiplex 未安裝慣例 AL=00，不停機
                c.SetR8(0, 0); return;
            }
        }
        if (n == 0x31) {  // DPMI 子集（第十九輪 CTCD 實測）
            uint16_t ax = c.AX();
            Logf("[DPMI] INT31 AX=%04X BX=%04X CX=%04X DX=%04X\n",
                 ax, c.BX(), c.CX(), c.DX());
            switch (ax) {
            case 0x0400:  // 取版本：AH=major AL=minor
                c.AX() = 0x0009; c.BX() = 1; c.SetR8(1, 4);
                c.DX() = 0x0870; c.cf = false; return;
            case 0x0000: {  // 配置 LDT descriptor CX 個
                uint16_t sel = g_mem.Alloc(0x10000);
                c.AX() = sel; c.cf = false; return; }
            case 0x0001:  // 釋放 descriptor BX
                c.cf = false; return;
            case 0x0002: {  // real-mode segment BX -> selector
                uint16_t sel = g_mem.Alloc(0x10000);
                c.AX() = sel; c.cf = false; return; }
            case 0x0003:  // 下一 selector 增量
                c.AX() = 8; c.cf = false; return;
            case 0x0006:  // 取 segment base BX -> CX:DX
                c.CX() = 0; c.DX() = 0; c.cf = false; return;
            case 0x0007: case 0x0008: case 0x0009:  // set base/limit/rights
                c.cf = false; return;
            case 0x000A: {  // 建 alias descriptor BX
                uint16_t sel = g_mem.Alias(c.BX());
                if (sel) { c.AX() = sel; c.cf = false; }
                else { c.cf = true; c.AX() = 0x8021; }
                return; }
            case 0x000B:  // 取 descriptor BX -> ES:DI（零填）
                for (int i = 0; i < 8; ++i)
                    g_mem.Write8(c.ES(), (uint16_t)(c.DI() + i), 0);
                c.cf = false; return;
            case 0x000C:  // 設定 descriptor
                c.cf = false; return;
            case 0x0100: {  // 配置 DOS 記憶體 BX paragraphs
                uint16_t sel = g_mem.Alloc((size_t)c.BX() * 16 + 16);
                c.AX() = (uint16_t)(sel >> 3); c.DX() = sel;
                c.cf = false; return; }
            case 0x0101: case 0x0102:  // 釋放/調整 DOS 記憶體
                c.cf = false; return;
            case 0x0200: case 0x0204:  // 取中斷向量
                c.CX() = 0xF000; c.DX() = 0; c.cf = false; return;
            case 0x0201: case 0x0205:  // 設定中斷向量（記錄略）
                c.cf = false; return;
            case 0x0300: case 0x0301: case 0x0302:  // 模擬 real-mode 呼叫
                c.cf = false; return;
            case 0x0303:  // 配置 real-mode callback
                c.cf = true; c.AX() = 0x8015; return;
            case 0x0500: {  // 自由記憶體資訊 ES:DI（30h bytes）
                for (int i = 0; i < 0x30; ++i)
                    g_mem.Write8(c.ES(), (uint16_t)(c.DI() + i), 0xFF);
                g_mem.Write32(c.ES(), c.DI(), 0x00800000);
                c.cf = false; return; }
            case 0x0501: {  // 配置記憶體 BX:CX bytes
                uint32_t sz = ((uint32_t)c.BX() << 16) | c.CX();
                uint16_t sel = g_mem.Alloc(sz ? sz : 16);
                c.BX() = 0; c.CX() = 0; c.SI() = sel; c.DI() = sel;
                c.cf = false; return; }
            case 0x0502: case 0x0503:  // 釋放/調整
                c.cf = false; return;
            case 0x0600: case 0x0601: case 0x0602: case 0x0603:
            case 0x0700: case 0x0701: case 0x0702: case 0x0703:
                c.cf = false; return;  // lock/paging 視為成功
            case 0x0604:  // page size
                c.BX() = 0; c.CX() = 0x1000; c.cf = false; return;
            case 0x0800:  // physical address mapping：不支援
                c.cf = true; c.AX() = 0x8003; return;
            case 0x0900: case 0x0901: case 0x0902:  // 中斷旗標
                c.SetR8(0, 1); c.cf = false; return;
            default:
                Logf("[DPMI] AX=%04X 未實作，CF=1\n", ax);
                c.cf = true; c.AX() = 1; return;
            }
        }
        if (n == 0x25 || n == 0x26) {
            // 絕對磁碟讀/寫：不支援，CF=1 AX=0x0101（未知裝置）。
            // INT 25h/26h 返回時 flags 留在 stack，guest 會 popf，
            // 故推入目前 flags（第十九輪 WINFILE 實測停機）
            Logf("[DOS] INT %02Xh 絕對磁碟存取不支援 CF=1\n", n);
            c.cf = true; c.AX() = 0x0101;
            c.Push16((uint16_t)(0x0002 | (c.cf ? 1 : 0) |
                                (c.zf ? 0x40 : 0) | (c.sf ? 0x80 : 0) |
                                (c.df ? 0x400 : 0)));
            return;
        }
        char buf[64]; snprintf(buf, sizeof(buf), "INT %02Xh 未支援", n);
        c.Fault(buf, startIp, op); return;
    }
    if (op == 0x9E) {  // SAHF
        uint8_t ah = c.GetR8(4);
        c.sf = ah & 0x80; c.zf = ah & 0x40; c.af = ah & 0x10;
        c.pf = ah & 0x04; c.cf = ah & 0x01;
        return;
    }
    if (op == 0x9F) {  // LAHF
        c.SetR8(4, (c.sf ? 0x80 : 0) | (c.zf ? 0x40 : 0) |
                       (c.af ? 0x10 : 0) | (c.pf ? 0x04 : 0) | 0x02 |
                       (c.cf ? 0x01 : 0));
        return;
    }
    if (op == 0xD7) {  // XLAT
        uint16_t sel = segOr(c.DS());
        c.SetR8(0, g_mem.Read8(sel, (uint16_t)(c.BX() + c.GetR8(0))));
        return;
    }
    if (op == 0x37 || op == 0x3F || op == 0x27 || op == 0x2F ||
        op == 0xD6 || op == 0xCE) return;  // AAA/AAS/DAA/DAS/SALC/INTO 近似略過
    if (op == 0xD4) {  // AAM imm8
        uint8_t base = c.Fetch8();
        if (base) { c.SetR8(4, c.GetR8(0) / base); c.SetR8(0, c.GetR8(0) % base); }
        return;
    }
    if (op == 0xD5) {  // AAD imm8
        uint8_t base = c.Fetch8();
        c.SetR8(0, (uint8_t)(c.GetR8(4) * base + c.GetR8(0)));
        c.SetR8(4, 0);
        return;
    }
    if (op >= 0xE4 && op <= 0xE7) {  // IN/OUT AL/AX, imm8
        uint8_t port = c.Fetch8();
        if (op == 0xE4) c.SetR8(0, 0);
        else if (op == 0xE5) c.AX() = 0;
        (void)port;
        return;
    }
    if (op >= 0xEC && op <= 0xEF) {  // IN/OUT AL/AX, DX
        if (op == 0xEC) c.SetR8(0, (uint8_t)(GetTickCount() & 0xFF));
        else if (op == 0xED) c.AX() = (uint16_t)GetTickCount();
        return;
    }
    if (op == 0xE0 || op == 0xE1 || op == 0xE2) {  // LOOPNZ/LOOPZ/LOOP
        int8_t d = (int8_t)c.Fetch8();
        uint32_t cnt;
        if (addr32) { cnt = c.GetR32(1) - 1; c.SetR32(1, cnt); }
        else cnt = --c.CX();
        bool take = cnt != 0;
        if (op == 0xE0) take = take && !c.zf;
        if (op == 0xE1) take = take && c.zf;
        if (take) c.ip = (uint16_t)(c.ip + d);
        return;
    }
    if (op == 0xE3) {  // JCXZ/JECXZ
        int8_t d = (int8_t)c.Fetch8();
        if (!(addr32 ? c.GetR32(1) : c.CX()))
            c.ip = (uint16_t)(c.ip + d);
        return;
    }
    if (op == 0xE8) {  // CALL rel16/rel32
        int32_t d = op32 ? (int32_t)c.Fetch32() : (int16_t)c.Fetch16();
        if (op32) c.Push32(c.ip); else c.Push16(c.ip);
        c.ip = (uint16_t)(c.ip + d);
        return;
    }
    if (op == 0xE9) {  // JMP rel16/rel32
        int32_t d = op32 ? (int32_t)c.Fetch32() : (int16_t)c.Fetch16();
        c.ip = (uint16_t)(c.ip + d);
        return;
    }
    if (op == 0xEA) {  // JMP far
        uint32_t off = op32 ? c.Fetch32() : c.Fetch16();
        uint16_t sel = c.Fetch16();
        c.ip = (uint16_t)off; c.CS() = sel;
        return;
    }
    if (op == 0xEB) { int8_t d = (int8_t)c.Fetch8(); c.ip += d; return; }
    if (op == 0xF4) { c.Fault("HLT", startIp, op); return; }
    if (op == 0xF5) { c.cf = !c.cf; return; }
    if (op == 0xF6 || op == 0xF7) {  // group3
        int bits = op == 0xF6 ? 8 : W;
        RM rm = DecodeRM(c, segOverride, addr32);
        uint32_t v = ReadRM(c, rm, bits);
        switch (rm.reg) {
            case 0: {  // TEST imm
                uint32_t imm = bits == 8 ? c.Fetch8() : fetchImmW();
                c.DoLogic(v & imm, bits); break;
            }
            case 2: WriteRM(c, rm, bits, ~v); break;  // NOT
            case 3: {  // NEG
                uint32_t res = c.DoSub(0, v, bits);
                c.cf = v != 0;
                WriteRM(c, rm, bits, res); break;
            }
            case 4:  // MUL
                if (bits == 8) { uint32_t r = c.GetR8(0) * v; c.AX() = (uint16_t)r; c.cf = c.of = (r >> 8) != 0; }
                else if (bits == 16) { uint32_t r = (uint32_t)c.AX() * v; c.AX() = r & 0xFFFF; c.DX() = r >> 16; c.cf = c.of = c.DX() != 0; }
                else { uint64_t r = (uint64_t)c.GetR32(0) * v;
                       c.SetR32(0, (uint32_t)r); c.SetR32(2, (uint32_t)(r >> 32));
                       c.cf = c.of = c.GetR32(2) != 0; }
                break;
            case 5:  // IMUL
                if (bits == 8) { int32_t r = (int8_t)c.GetR8(0) * (int8_t)v; c.AX() = (uint16_t)r; c.cf = c.of = (r != (int8_t)r); }
                else if (bits == 16) { int32_t r = (int16_t)c.AX() * (int16_t)v; c.AX() = r & 0xFFFF; c.DX() = (r >> 16) & 0xFFFF; c.cf = c.of = (r != (int16_t)r); }
                else { int64_t r = (int64_t)(int32_t)c.GetR32(0) * (int32_t)v;
                       c.SetR32(0, (uint32_t)r);
                       c.SetR32(2, (uint32_t)((uint64_t)r >> 32));
                       c.cf = c.of = (r != (int32_t)r); }
                break;
            case 6:  // DIV
                if (!v) { c.Fault("DIV by zero", startIp, op); return; }
                if (bits == 8) { uint32_t dvd = c.AX(); c.SetR8(0, dvd / v); c.SetR8(4, dvd % v); }
                else if (bits == 16) { uint32_t dvd = ((uint32_t)c.DX() << 16) | c.AX(); c.AX() = dvd / v; c.DX() = dvd % v; }
                else { uint64_t dvd = ((uint64_t)c.GetR32(2) << 32) | c.GetR32(0);
                       uint64_t q = dvd / v;
                       if (q > 0xFFFFFFFFull) { c.Fault("DIV overflow", startIp, op); return; }
                       c.SetR32(0, (uint32_t)q); c.SetR32(2, (uint32_t)(dvd % v)); }
                break;
            case 7:  // IDIV
                if (!v) { c.Fault("IDIV by zero", startIp, op); return; }
                if (bits == 8) { int32_t dvd = (int16_t)c.AX(); c.SetR8(0, dvd / (int8_t)v); c.SetR8(4, dvd % (int8_t)v); }
                else if (bits == 16) { int32_t dvd = (int32_t)(((uint32_t)c.DX() << 16) | c.AX()); c.AX() = dvd / (int16_t)v; c.DX() = dvd % (int16_t)v; }
                else { int64_t dvd = (int64_t)(((uint64_t)c.GetR32(2) << 32) | c.GetR32(0));
                       int64_t q = dvd / (int32_t)v;
                       if (q > INT32_MAX || q < INT32_MIN) { c.Fault("IDIV overflow", startIp, op); return; }
                       c.SetR32(0, (uint32_t)q);
                       c.SetR32(2, (uint32_t)(dvd % (int32_t)v)); }
                break;
            default: c.Fault("未實作 group3", startIp, op); return;
        }
        return;
    }
    if (op == 0xF8) { c.cf = false; return; }
    if (op == 0xF9) { c.cf = true; return; }
    if (op == 0xFA) { c.intf = false; return; }
    if (op == 0xFB) { c.intf = true; return; }
    if (op == 0xFC) { c.df = false; return; }
    if (op == 0xFD) { c.df = true; return; }
    if (op == 0xFE || op == 0xFF) {  // group5
        int bits = op == 0xFE ? 8 : W;
        RM rm = DecodeRM(c, segOverride, addr32);
        uint32_t v = ReadRM(c, rm, bits);
        bool oldCf = c.cf;
        switch (rm.reg) {
            case 0: WriteRM(c, rm, bits, c.DoAdd(v, 1, bits)); c.cf = oldCf; break;
            case 1: WriteRM(c, rm, bits, c.DoSub(v, 1, bits)); c.cf = oldCf; break;
            case 2: if (op == 0xFF) {
                        if (op32) c.Push32(c.ip); else c.Push16(c.ip);
                        c.ip = (uint16_t)v;
                    } else c.Fault("CALL r/m8", startIp, op);
                    break;
            case 3: if (op == 0xFF) {
                        uint32_t off = op32 ? g_mem.Read32(rm.segSel, rm.off)
                                            : g_mem.Read16(rm.segSel, rm.off);
                        uint16_t sel = g_mem.Read16(
                            rm.segSel, (uint16_t)(rm.off + (op32 ? 4 : 2)));
                        c.Push16(c.CS()); c.Push16(c.ip);
                        c.CS() = sel; c.ip = (uint16_t)off;
                    } else c.Fault("CALL far r/m8", startIp, op);
                    break;
            case 4: if (op == 0xFF) c.ip = (uint16_t)v; else c.Fault("JMP r/m8", startIp, op); break;
            case 5: if (op == 0xFF) {
                        uint32_t off = op32 ? g_mem.Read32(rm.segSel, rm.off)
                                            : g_mem.Read16(rm.segSel, rm.off);
                        c.ip = (uint16_t)off;
                        c.CS() = g_mem.Read16(
                            rm.segSel, (uint16_t)(rm.off + (op32 ? 4 : 2)));
                    } else c.Fault("JMP far r/m8", startIp, op);
                    break;
            case 6: if (op == 0xFF) {
                        if (op32) c.Push32(v); else c.Push16((uint16_t)v);
                    } else c.Fault("PUSH r/m8", startIp, op);
                    break;
            default: c.Fault("未實作 group5", startIp, op); return;
        }
        return;
    }
    if (op == 0x69 || op == 0x6B) {  // IMUL reg, r/m, imm
        RM rm = DecodeRM(c, segOverride, addr32);
        int64_t imm = op == 0x69
                          ? (op32 ? (int32_t)c.Fetch32() : (int16_t)c.Fetch16())
                          : (int8_t)c.Fetch8();
        int64_t src = op32 ? (int32_t)ReadRM(c, rm, 32)
                           : (int16_t)ReadRM(c, rm, 16);
        int64_t res = src * imm;
        c.SetReg(rm.reg, W, (uint32_t)res);
        c.cf = c.of = op32 ? (res != (int32_t)res) : (res != (int16_t)res);
        c.SetSZP((uint32_t)res, W);
        return;
    }
    if (op == 0x0F) {  // 386 二字節 opcode 子集（第五輪）
        uint8_t op2 = c.Fetch8();
        if (op2 >= 0x80 && op2 <= 0x8F) {  // Jcc rel16/rel32
            int32_t d = op32 ? (int32_t)c.Fetch32() : (int16_t)c.Fetch16();
            if (c.Cond(op2 & 0xF)) c.ip = (uint16_t)(c.ip + d);
            return;
        }
        if (op2 >= 0x90 && op2 <= 0x9F) {  // SETcc r/m8
            RM rm = DecodeRM(c, segOverride, addr32);
            WriteRM(c, rm, 8, c.Cond(op2 & 0xF) ? 1 : 0);
            return;
        }
        if (op2 == 0xA0 || op2 == 0xA8) {  // PUSH FS/GS
            uint16_t sv = op2 == 0xA0 ? c.segFs : c.segGs;
            if (op32) c.Push32(sv); else c.Push16(sv);
            return;
        }
        if (op2 == 0xA1 || op2 == 0xA9) {  // POP FS/GS
            uint16_t sv = op32 ? (uint16_t)c.Pop32() : c.Pop16();
            if (op2 == 0xA1) c.segFs = sv; else c.segGs = sv;
            return;
        }
        if (op2 == 0xA2) {  // CPUID（基本：回報 486 等級）
            c.SetR32(0, 1); c.SetR32(3, 0); c.SetR32(1, 0); c.SetR32(2, 0);
            return;
        }
        if (op2 == 0xA3 || op2 == 0xAB || op2 == 0xB3 || op2 == 0xBB ||
            op2 == 0xBA) {  // BT/BTS/BTR/BTC
            RM rm = DecodeRM(c, segOverride, addr32);
            int32_t idx;
            int kind;  // 0=BT 1=BTS 2=BTR 3=BTC
            if (op2 == 0xBA) {
                if (rm.reg < 4) { c.Fault("未實作 0F BA group", startIp, op2); return; }
                kind = rm.reg - 4;
                idx = c.Fetch8();
            } else {
                kind = op2 == 0xA3 ? 0 : op2 == 0xAB ? 1 : op2 == 0xB3 ? 2 : 3;
                idx = (int32_t)c.GetReg(rm.reg, W);
            }
            uint32_t mask = W == 32 ? 0xFFFFFFFFu : 0xFFFFu;
            RM target = rm;
            int bit;
            if (rm.isMem) {
                int unit = W / 8;
                int32_t byteOff = (idx >> 3) & ~(unit - 1);
                target.off = (uint16_t)(rm.off + byteOff);
                bit = idx & (W - 1);
            } else bit = idx & (W - 1);
            uint32_t v = ReadRM(c, target, W) & mask;
            c.cf = (v >> bit) & 1;
            if (kind == 1) v |= (1u << bit);
            else if (kind == 2) v &= ~(1u << bit);
            else if (kind == 3) v ^= (1u << bit);
            if (kind) WriteRM(c, target, W, v);
            return;
        }
        if (op2 == 0xA4 || op2 == 0xA5 || op2 == 0xAC || op2 == 0xAD) {
            // SHLD/SHRD r/m, reg, imm8/CL
            RM rm = DecodeRM(c, segOverride, addr32);
            int count = (op2 & 1) ? (c.GetR8(1) & 0x1F)
                                  : (c.Fetch8() & 0x1F);
            if (!count) return;
            uint32_t dst = ReadRM(c, rm, W);
            uint32_t src = c.GetReg(rm.reg, W);
            uint64_t wide;
            uint32_t res;
            if (op2 == 0xA4 || op2 == 0xA5) {  // SHLD
                wide = ((uint64_t)dst << W) | src;
                res = (uint32_t)(wide >> (W - count));
                c.cf = (dst >> (W - count)) & 1;
            } else {                            // SHRD
                wide = ((uint64_t)src << W) | dst;
                res = (uint32_t)(wide >> count);
                c.cf = (dst >> (count - 1)) & 1;
            }
            WriteRM(c, rm, W, res);
            c.SetSZP(res, W);
            return;
        }
        if (op2 == 0xAF) {  // IMUL reg, r/m
            RM rm = DecodeRM(c, segOverride, addr32);
            int64_t res = (int64_t)(op32 ? (int32_t)c.GetR32(rm.reg)
                                         : (int16_t)c.r[rm.reg]) *
                          (op32 ? (int32_t)ReadRM(c, rm, 32)
                                : (int16_t)ReadRM(c, rm, 16));
            c.SetReg(rm.reg, W, (uint32_t)res);
            c.cf = c.of = op32 ? (res != (int32_t)res)
                               : (res != (int16_t)res);
            c.SetSZP((uint32_t)res, W);
            return;
        }
        if (op2 == 0xB0 || op2 == 0xB1) {  // CMPXCHG r/m, reg
            int bits = op2 == 0xB0 ? 8 : W;
            RM rm = DecodeRM(c, segOverride, addr32);
            uint32_t acc = c.GetReg(0, bits);
            uint32_t cur = ReadRM(c, rm, bits);
            c.DoSub(acc, cur, bits);
            if (acc == cur) WriteRM(c, rm, bits, c.GetReg(rm.reg, bits));
            else c.SetReg(0, bits, cur);
            return;
        }
        if (op2 == 0xB2 || op2 == 0xB4 || op2 == 0xB5) {  // LSS/LFS/LGS
            RM rm = DecodeRM(c, segOverride, addr32);
            c.SetReg(rm.reg, W, ReadRM(c, rm, W));
            uint16_t sv = g_mem.Read16(rm.segSel,
                                       (uint16_t)(rm.off + W / 8));
            if (op2 == 0xB2) c.SS() = sv;
            else if (op2 == 0xB4) c.segFs = sv;
            else c.segGs = sv;
            return;
        }
        if (op2 == 0xB6 || op2 == 0xB7 || op2 == 0xBE || op2 == 0xBF) {
            // MOVZX/MOVSX reg, r/m8|r/m16
            int srcBits = (op2 == 0xB6 || op2 == 0xBE) ? 8 : 16;
            RM rm = DecodeRM(c, segOverride, addr32);
            uint32_t v = ReadRM(c, rm, srcBits);
            if (op2 >= 0xBE)  // sign-extend
                v = srcBits == 8 ? (uint32_t)(int32_t)(int8_t)v
                                 : (uint32_t)(int32_t)(int16_t)v;
            c.SetReg(rm.reg, W, v);
            return;
        }
        if (op2 == 0xBC || op2 == 0xBD) {  // BSF/BSR
            RM rm = DecodeRM(c, segOverride, addr32);
            uint32_t v = ReadRM(c, rm, W);
            c.zf = (v == 0);
            if (v) {
                int idx = 0;
                if (op2 == 0xBC) { while (!((v >> idx) & 1)) ++idx; }
                else { idx = W - 1; while (!((v >> idx) & 1)) --idx; }
                c.SetReg(rm.reg, W, idx);
            }
            return;
        }
        if (op2 == 0xC0 || op2 == 0xC1) {  // XADD r/m, reg
            int bits = op2 == 0xC0 ? 8 : W;
            RM rm = DecodeRM(c, segOverride, addr32);
            uint32_t a = ReadRM(c, rm, bits);
            uint32_t b = c.GetReg(rm.reg, bits);
            WriteRM(c, rm, bits, c.DoAdd(a, b, bits));
            c.SetReg(rm.reg, bits, a);
            return;
        }
        if (op2 >= 0xC8 && op2 <= 0xCF) {  // BSWAP r32
            uint32_t v = c.GetR32(op2 & 7);
            c.SetR32(op2 & 7, ((v & 0xFF) << 24) | ((v & 0xFF00) << 8) |
                                  ((v >> 8) & 0xFF00) | (v >> 24));
            return;
        }
        if (op2 == 0x1F || op2 == 0x0D) {  // NOP r/m / PREFETCH
            DecodeRM(c, segOverride, addr32);
            return;
        }
        c.Fault("未實作 0F opcode", startIp, op2);
        return;
    }
    if (op >= 0xD8 && op <= 0xDF) {  // x87 FPU（第六輪）
        FpuStep(c, op, segOverride, addr32, startIp);
        return;
    }
    c.Fault("未實作 opcode", startIp, op);
}

// ---------------------------------------------------------------------------
// NE 載入器
// ---------------------------------------------------------------------------
struct Import {
    std::string module;
    std::string name;      // by name 時
    int ordinal = -1;      // by ordinal 時
    uint16_t thunkOff = 0; // SEL_THUNK 內的 stub offset
    uint32_t guestTarget = 0;  // guest DLL 匯出 far ptr（非 0 時直接呼叫，不走 thunk）
};
struct NeResource {
    int type = 0;          // RT_*（named type 時為 -1）
    int id = 0;            // 資源 id（named 時為 -1）
    std::string typeName;
    std::string name;
    std::vector<uint8_t> data;
    uint16_t flags = 0;
};
struct NeModule {
    std::string path;
    std::vector<uint8_t> fileBytes;
    std::vector<NeResource> resources;
    std::string moduleName;
    std::vector<uint16_t> segSelectors;  // index 0 = segment 1
    std::vector<int> segFlags;
    std::vector<Import> imports;
    uint16_t entrySeg = 0, entryOff = 0;
    uint16_t stackSeg = 0, stackOff = 0;
    uint16_t autoDataSeg = 0;
    uint16_t heapSize = 0, stackSize = 0;
    uint16_t autoDataMinAlloc = 0;  // DGROUP 靜態資料大小（heap 起點）
    int unsupportedRelocs = 0;
    int osFixups = 0;  // OS fixup（80x87）已處理處數（第十三輪）
    // Borland 資源名稱表：(type, 大寫名稱) -> id（第十三輪）
    std::map<std::pair<int, std::string>, int> resNameIds;
    // 第三輪：guest DLL
    bool isDll = false;
    bool loaded = false;
    bool entryCalled = false;
    int refCount = 0;
    uint16_t handle = 0;              // guest HINSTANCE/HMODULE
    uint16_t neFlags = 0;
    bool selfLoad = false;            // NE flags 0x0800（Shrinker 等）
    uint16_t headerSel = 0;           // in-memory module header selector
    std::map<int, uint32_t> exportsByOrdinal;       // ordinal -> far ptr
    std::map<std::string, uint32_t> exportsByName;  // 大寫名稱 -> far ptr
    uint16_t DataSel() const {
        if (autoDataSeg >= 1 && autoDataSeg <= (int)segSelectors.size())
            return segSelectors[autoDataSeg - 1];
        return 0;
    }
};
static NeModule g_ne;  // 主程式模組
// Shrinker self-load：modref handle -> 模組名（EntryAddrProc 分派）
static std::map<uint16_t, std::string> g_shrinkerModHandles;
static uint16_t SystemModuleHandle(const std::string& raw);  // 前向宣告
static std::vector<std::unique_ptr<NeModule>> g_dlls;  // guest DLL
// thunk offset -> (模組鍵, import index)；模組鍵 -1=主程式，其餘為 g_dlls 索引
static std::map<uint16_t, std::pair<int, int>> g_thunkMap;
static uint16_t g_nextThunkOff = 0;
static uint16_t g_nextModuleHandle = 0x500;
static const uint16_t FAKE_HINSTANCE_FWD = 0x0ABC;

static std::string UpperStr(std::string v) {
    for (auto& ch : v) ch = (char)toupper((unsigned char)ch);
    return v;
}
// 系統 DLL：攔截為宿主 API，不載入真檔
static bool IsSystemModule(const std::string& raw) {
    std::string n = UpperStr(raw);
    size_t dot = n.rfind('.');
    if (dot != std::string::npos) n = n.substr(0, dot);
    static const char* sys[] = {
        "KERNEL", "USER", "GDI", "COMMDLG", "SHELL", "KEYBOARD", "MOUSE",
        "DISPLAY", "SOUND", "MMSYSTEM", "WIN87EM", "TOOLHELP", "DDEML",
        "OLECLI", "OLESVR", "VER", "LZEXPAND", "CTL3D", "COMCTL",
        "KRNL386", "WINOLDAP", "SYSTEM", "STORAGE", "WINSOCK", "WSOCK32",
        "OLE2", "COMPOBJ", "WINNLS", "BWCC",  // BWCC 攔截子集（Bor* 類別對映）
        "CTL3DV2", "CTL3D",  // CTL3D 攔截子集（回 TRUE，標準外觀）
    };
    for (auto* m : sys) if (n == m) return true;
    return false;
}
static std::string ModuleBaseName(const std::string& raw) {
    std::string n = UpperStr(raw);
    size_t slash = n.find_last_of("\\/");
    if (slash != std::string::npos) n = n.substr(slash + 1);
    size_t dot = n.rfind('.');
    if (dot != std::string::npos) n = n.substr(0, dot);
    return n;
}
static NeModule* ModuleByHandle(uint16_t h);  // 前向宣告（定義在 API 區）
static uint32_t CallGuestDS(uint16_t sel, uint16_t off,
                            const std::vector<uint16_t>& args, uint16_t dsSel);
static NeModule* LoadGuestDll(const std::string& nameOrPath, std::string& err);
static bool LoadModuleInto(NeModule& mod, const std::string& path,
                           bool isDll, std::string& err);

static uint16_t Rd16(const std::vector<uint8_t>& d, size_t o) {
    if (o + 2 > d.size()) return 0;
    return d[o] | (d[o + 1] << 8);
}
static uint32_t Rd32(const std::vector<uint8_t>& d, size_t o) {
    return Rd16(d, o) | ((uint32_t)Rd16(d, o + 2) << 16);
}

// NE resource table 解析（shift word + type entries，typeID=0 結尾）
static void ParseResources(NeModule& mod, const std::vector<uint8_t>& d,
                           uint32_t neOff, uint16_t resTblOff,
                           uint16_t resNameOff) {
    if (resTblOff >= resNameOff) {
        Logf("resources: 無資源表\n");
        return;
    }
    size_t p = neOff + resTblOff;
    if (p + 2 > d.size()) return;
    uint16_t shift = Rd16(d, p);
    p += 2;
    auto resNameAt = [&](uint16_t off) {
        size_t q = neOff + resTblOff + off;
        if (q >= d.size()) return std::string("?");
        uint8_t len = d[q];
        return std::string((char*)&d[q + 1],
                           std::min<size_t>(len, d.size() - q - 1));
    };
    while (p + 8 <= d.size()) {
        uint16_t typeId = Rd16(d, p);
        if (typeId == 0) break;
        uint16_t count = Rd16(d, p + 2);
        p += 8;  // type, count, reserved dword
        for (int i = 0; i < count && p + 12 <= d.size(); ++i) {
            uint32_t off = (uint32_t)Rd16(d, p) << shift;
            uint32_t len = (uint32_t)Rd16(d, p + 2) << shift;
            uint16_t flags = Rd16(d, p + 4);
            uint16_t id = Rd16(d, p + 6);
            p += 12;
            NeResource r;
            r.flags = flags;
            if (typeId & 0x8000) r.type = typeId & 0x7FFF;
            else { r.type = -1; r.typeName = resNameAt(typeId); }
            if (id & 0x8000) r.id = id & 0x7FFF;
            else { r.id = -1; r.name = resNameAt(id); }
            if (off < d.size()) {
                size_t n = std::min<size_t>(len, d.size() - off);
                r.data.assign(d.begin() + off, d.begin() + off + n);
            }
            Logf("  resource type=%d%s id=%d%s size=%u flags=%04X\n",
                 r.type, r.typeName.empty() ? "" : ("(" + r.typeName + ")").c_str(),
                 r.id, r.name.empty() ? "" : ("(" + r.name + ")").c_str(),
                 (unsigned)r.data.size(), flags);
            mod.resources.push_back(std::move(r));
        }
    }
    Logf("resources 共 %d 個\n", (int)mod.resources.size());
    // Borland 資源名稱表（第十三輪，WSIMON/POKER 實測）：資源以
    // 數字 id 存放，名稱對映表另置於檔案中，entry 格式
    // WORD size(=8+名稱長) WORD type WORD id|0x8000 BYTE 0 名稱 NUL，
    // 連續排列。掃描全檔找 >=3 連續合法 entry 才採信，避免誤判。
    auto parseNameEntry = [&](size_t q, int& type, int& id,
                              std::string& nm) -> size_t {
        if (q + 8 > d.size()) return 0;
        uint16_t sz = Rd16(d, q), tp = Rd16(d, q + 2), idf = Rd16(d, q + 4);
        // 第十五輪 variant B（HEARTS CARD_DEF）：自訂 type
        // tp=0xFF01（typeId 0x7F01|0x8000）、id 無 0x8000、
        // 名稱在 q+6（無前導零 byte），sz=8+名稱長
        if ((tp & 0x8000) && (tp & 0x7FFF) >= 0x7F00 && !(idf & 0x8000)) {
            size_t nl = 0;
            while (q + 6 + nl < d.size() && d[q + 6 + nl]) {
                uint8_t ch = d[q + 6 + nl];
                if (!((ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') ||
                      ch == '_'))
                    return 0;
                ++nl;
            }
            if (nl < 2 || sz != 8 + nl) return 0;
            type = tp & 0x7FFF; id = idf;
            nm.assign((char*)&d[q + 6], nl);
            return sz;
        }
        if (tp < 1 || tp > 24 || !(idf & 0x8000) || d[q + 6] != 0) return 0;
        size_t nl = 0;
        while (q + 7 + nl < d.size() && d[q + 7 + nl]) {
            uint8_t ch = d[q + 7 + nl];
            if (!((ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') ||
                  ch == '_'))
                return 0;
            ++nl;
        }
        if (nl < 2 || sz != 8 + nl) return 0;
        type = tp; id = idf & 0x7FFF;
        nm.assign((char*)&d[q + 7], nl);
        return sz;
    };
    for (size_t q = 0; q + 8 <= d.size();) {
        int type, id; std::string nm;
        size_t step = parseNameEntry(q, type, id, nm);
        if (!step) { ++q; continue; }
        // 驗證連續鏈
        std::vector<std::tuple<int, int, std::string>> chain;
        size_t r = q;
        while (size_t st = parseNameEntry(r, type, id, nm)) {
            chain.push_back({type, id, nm});
            r += st;
        }
        if (chain.size() >= 3) {
            for (auto& e : chain) {
                auto key = std::make_pair(std::get<0>(e), std::get<2>(e));
                if (!mod.resNameIds.count(key))
                    mod.resNameIds[key] = std::get<1>(e);
                else if (mod.resNameIds[key] != std::get<1>(e)) {
                    // 同名多 id（CARD_DEF id 2..14）：以 name#id 分存
                    auto key2 = std::make_pair(
                        std::get<0>(e),
                        std::get<2>(e) + "#" +
                            std::to_string(std::get<1>(e)));
                    mod.resNameIds[key2] = std::get<1>(e);
                }
            }
            Logf("Borland 資源名稱表 %d 筆 @%zu\n", (int)chain.size(), q);
            q = r;
        } else q += step;
    }
}

static const NeResource* FindResIn(const NeModule& mod, int type, int id,
                                   const std::string& name = "") {
    for (auto& r : mod.resources) {
        if (!name.empty()) {
            // 資源名稱不分大小寫（WinFracMenu vs WINFRACMENU）
            if (r.type == type && _stricmp(r.name.c_str(), name.c_str()) == 0)
                return &r;
            // Borland 名稱表對映（第十三輪）：GrayUp -> bitmap id 11
            auto nit = mod.resNameIds.find({type, UpperStr(name)});
            if (nit != mod.resNameIds.end() && r.type == type &&
                r.id == nit->second)
                return &r;
        } else if (r.type == type && r.id == id) {
            return &r;
        }
    }
    return nullptr;
}
static const NeResource* FindRes(int type, int id, const std::string& name = "") {
    return FindResIn(g_ne, type, id, name);
}

static bool LoadModuleInto(NeModule& mod, const std::string& path,
                           bool isDll, std::string& err) {
    FILE* f = fopen(path.c_str(), "rb");
    if (!f) { err = "無法開啟檔案"; return false; }
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    std::vector<uint8_t> d(sz);
    if (sz > 0 && fread(d.data(), 1, sz, f) != (size_t)sz) {
        fclose(f); err = "讀取失敗"; return false;
    }
    fclose(f);
    if (d.size() < 0x40 || d[0] != 'M' || d[1] != 'Z') {
        err = "不是 MZ/NE 檔"; return false;
    }
    uint32_t neOff = Rd32(d, 0x3C);
    if (neOff + 0x40 > d.size() || d[neOff] != 'N' || d[neOff + 1] != 'E') {
        err = "找不到 NE header（可能是 PE/DOS 程式）"; return false;
    }
    mod.isDll = isDll;
    if (!mod.handle)
        mod.handle = isDll ? g_nextModuleHandle++
                           : FAKE_HINSTANCE_FWD;
    mod.path = path;
    uint16_t entryTblOff = Rd16(d, neOff + 0x04);
    uint16_t entryTblSize = Rd16(d, neOff + 0x06);
    mod.autoDataSeg = Rd16(d, neOff + 0x0E);
    mod.heapSize = Rd16(d, neOff + 0x10);
    mod.stackSize = Rd16(d, neOff + 0x12);
    mod.entryOff = Rd16(d, neOff + 0x14);
    mod.entrySeg = Rd16(d, neOff + 0x16);
    mod.stackOff = Rd16(d, neOff + 0x18);
    mod.stackSeg = Rd16(d, neOff + 0x1A);
    uint16_t segCount = Rd16(d, neOff + 0x1C);
    uint16_t modRefCount = Rd16(d, neOff + 0x1E);
    uint16_t segTblOff = Rd16(d, neOff + 0x22);
    uint16_t resTblOff = Rd16(d, neOff + 0x24);
    uint16_t resNameOff = Rd16(d, neOff + 0x26);
    uint16_t modRefOff = Rd16(d, neOff + 0x28);
    uint16_t impNameOff = Rd16(d, neOff + 0x2A);
    uint32_t nonResOff = Rd32(d, neOff + 0x2C);
    uint16_t alignShift = Rd16(d, neOff + 0x32);
    mod.neFlags = Rd16(d, neOff + 0x0C);
    mod.selfLoad = (mod.neFlags & 0x0800) != 0;  // self-loading NE

    Logf("=== NE 解析：%s ===\n", path.c_str());
    Logf("NE header @0x%X, segments=%d, module refs=%d, align shift=%d\n",
         neOff, segCount, modRefCount, alignShift);
    Logf("entry CS:IP = seg%d:%04X, SS:SP = seg%d:%04X, auto data seg=%d, heap=%u stack=%u\n",
         mod.entrySeg, mod.entryOff, mod.stackSeg, mod.stackOff,
         mod.autoDataSeg, mod.heapSize, mod.stackSize);
    Logf("entry table @+%04X size %u, resource table @+%04X\n",
         entryTblOff, entryTblSize, resTblOff);

    // resident names：第一個是模組名，其餘為匯出名稱（name + ordinal）
    std::vector<std::pair<std::string, int>> exportNames;
    if (resNameOff) {
        size_t p = neOff + resNameOff;
        bool first = true;
        while (p < d.size() && d[p] != 0) {
            uint8_t len = d[p];
            std::string nm((char*)&d[p + 1],
                           std::min<size_t>(len, d.size() - p - 1));
            uint16_t ord = Rd16(d, p + 1 + len);
            if (first) {
                mod.moduleName = nm;
                Logf("module name: %s\n", mod.moduleName.c_str());
                first = false;
            } else {
                exportNames.push_back({nm, ord});
            }
            p += 1 + len + 2;
        }
    }
    // nonresident names：第一個是說明，其餘為匯出名稱
    if (nonResOff && nonResOff < d.size()) {
        size_t p = nonResOff;
        bool first = true;
        while (p < d.size() && d[p] != 0) {
            uint8_t len = d[p];
            std::string nm((char*)&d[p + 1],
                           std::min<size_t>(len, d.size() - p - 1));
            uint16_t ord = Rd16(d, p + 1 + len);
            if (first) {
                Logf("nonresident name: %s\n", nm.c_str());
                first = false;
            } else {
                exportNames.push_back({nm, ord});
            }
            p += 1 + len + 2;
        }
    }
    // module reference table -> 模組名清單
    std::vector<std::string> modules;
    for (int i = 0; i < modRefCount; ++i) {
        uint16_t nameOff = Rd16(d, neOff + modRefOff + i * 2);
        size_t p = neOff + impNameOff + nameOff;
        uint8_t len = (p < d.size()) ? d[p] : 0;
        std::string name((char*)&d[p + 1],
                         std::min<size_t>(len, d.size() - p - 1));
        modules.push_back(name);
        Logf("  module[%d] = %s\n", i + 1, name.c_str());
    }
    auto impNameAt = [&](uint16_t nameOff) {
        size_t p = neOff + impNameOff + nameOff;
        if (p >= d.size()) return std::string("?");
        uint8_t len = d[p];
        return std::string((char*)&d[p + 1],
                           std::min<size_t>(len, d.size() - p - 1));
    };

    // segment table + 載入
    struct SegInfo { uint32_t fileOff; uint16_t len, flags, minAlloc; };
    std::vector<SegInfo> segs;
    for (int i = 0; i < segCount; ++i) {
        size_t p = neOff + segTblOff + i * 8;
        SegInfo s;
        s.fileOff = (uint32_t)Rd16(d, p) << alignShift;
        s.len = Rd16(d, p + 2);
        s.flags = Rd16(d, p + 4);
        s.minAlloc = Rd16(d, p + 6);
        segs.push_back(s);
        size_t alloc = std::max<size_t>(s.minAlloc, s.len);
        if (i + 1 == mod.autoDataSeg) {
            // DGROUP = 靜態資料 + local heap + stack（真實載入器配置）。
            // 只給 minAlloc 時 CRT near heap/stack 落在零填區，
            // static constructor 可能成環（TEXTMAN 忙迴圈嫌疑）。
            mod.autoDataMinAlloc = s.minAlloc ? s.minAlloc : s.len;
            // DGROUP 給滿 64K：local heap 與 stack 分居兩端
            // （heap 由 data 尾往上、stack 由 0xFFFE 往下），
            // 小 DGROUP 應用程式 heap 撞 stack 是 NOTEPAD/
            // CALENDAR 跳無效 segment 根因（第十九輪）
            alloc = 0x10000;
            if (alloc < (size_t)s.len) alloc = s.len;
        }
        if (alloc == 0) alloc = 0x10000;
        // self-load：只有 seg1（loader）正常載入，其餘 segment
        // 為壓縮資料，由 guest loader 解壓（BootApp/LoadAppSeg）
        bool skipLoad = mod.selfLoad && i > 0;
        uint16_t sel = g_mem.Alloc(skipLoad ? 16 : alloc);
        mod.segSelectors.push_back(sel);
        mod.segFlags.push_back(s.flags);
        size_t copyLen = std::min<size_t>(s.len, d.size() - std::min<size_t>(s.fileOff, d.size()));
        if (!skipLoad && s.fileOff < d.size())
            memcpy(g_mem.segs[sel]->data(), &d[s.fileOff], copyLen);
        Logf("  seg%d sel=%04X fileOff=0x%X len=%u flags=%04X (%s%s) minAlloc=%u\n",
             i + 1, sel, s.fileOff, s.len, s.flags,
             (s.flags & 1) ? "DATA" : "CODE",
             (s.flags & 0x100) ? "+RELOC" : "", s.minAlloc);
    }
    // entry table：匯出函式（bundle: count, seg/flags；0xFE=movable 6 bytes/entry，
    // 其餘為 fixed segment 3 bytes/entry；ordinal 由 1 起累加）
    {
        size_t p = neOff + entryTblOff;
        size_t pEnd = std::min<size_t>(p + entryTblSize, d.size());
        int ordinal = 1;
        while (p < pEnd) {
            uint8_t count = d[p];
            if (count == 0) break;
            uint8_t segByte = (p + 1 < pEnd) ? d[p + 1] : 0;
            p += 2;
            for (int i = 0; i < count; ++i, ++ordinal) {
                if (segByte == 0) {
                    // unused bundle：無 entry 資料
                    continue;
                } else if (segByte == 0xFF || segByte == 0xFE) {  // movable
                    if (p + 6 > pEnd) break;
                    uint16_t segNum = d[p + 3];
                    uint16_t off = Rd16(d, p + 4);
                    p += 6;
                    if (segNum >= 1 && segNum <= segCount)
                        mod.exportsByOrdinal[ordinal] =
                            ((uint32_t)mod.segSelectors[segNum - 1] << 16) | off;
                } else {  // fixed segment
                    if (p + 3 > pEnd) break;
                    uint16_t off = Rd16(d, p + 1);
                    p += 3;
                    if (segByte >= 1 && segByte <= segCount)
                        mod.exportsByOrdinal[ordinal] =
                            ((uint32_t)mod.segSelectors[segByte - 1] << 16) | off;
                }
            }
        }
        for (auto& en : exportNames) {
            auto it = mod.exportsByOrdinal.find(en.second);
            if (it != mod.exportsByOrdinal.end()) {
                mod.exportsByName[UpperStr(en.first)] = it->second;
                Logf("  export %s @ordinal %d -> %04X:%04X\n", en.first.c_str(),
                     en.second, (uint16_t)(it->second >> 16),
                     (uint16_t)it->second);
            }
        }
        if (!mod.exportsByOrdinal.empty())
            Logf("exports 共 %d 個\n", (int)mod.exportsByOrdinal.size());
    }
    // Export DS-load prolog patch（第十二輪 Chinese Solitaire 根因）：
    // 真 KERNEL 載入 single-data DLL 時把 export 入口 8C D8 90 /
    // 1E 58 90 patch 成 B8 <DGROUP>（mov ax,DGROUP），函數內
    // mov ds,ax 才換到模組自己的 DGROUP；未 patch 時 VBX 讀寫
    // 呼叫端 DGROUP 全錯。
    if (mod.isDll && mod.DataSel()) {
        int patched = 0;
        for (auto& kv : mod.exportsByOrdinal) {
            uint16_t sel = (uint16_t)(kv.second >> 16);
            uint16_t off = (uint16_t)kv.second;
            uint8_t b0 = g_mem.Read8(sel, off);
            uint8_t b1 = g_mem.Read8(sel, (uint16_t)(off + 1));
            uint8_t b2 = g_mem.Read8(sel, (uint16_t)(off + 2));
            if ((b0 == 0x8C && b1 == 0xD8 && b2 == 0x90) ||
                (b0 == 0x1E && b1 == 0x58 && b2 == 0x90)) {
                g_mem.Write8(sel, off, 0xB8);
                g_mem.Write16(sel, (uint16_t)(off + 1), mod.DataSel());
                ++patched;
            }
        }
        if (patched)
            Logf("[DLL] export prolog patch %d 處 DGROUP=%04X\n",
                 patched, mod.DataSel());
    }
    // relocations
    int moduleKey = -1;
    for (int i = 0; i < (int)g_dlls.size(); ++i)
        if (g_dlls[i].get() == &mod) moduleKey = i;
    auto getImport = [&](const std::string& mnameIn, const std::string& name,
                         int ordinal) -> uint16_t {
        std::string mname = UpperStr(mnameIn);  // 模組名正規化（第十三輪）
        for (auto& im : mod.imports)
            if (im.module == mname && im.name == name && im.ordinal == ordinal)
                return im.thunkOff;
        Import im;
        im.module = mname; im.name = name; im.ordinal = ordinal;
        im.thunkOff = g_nextThunkOff;
        g_nextThunkOff = (uint16_t)(g_nextThunkOff + 16);
        g_thunkMap[im.thunkOff] = {moduleKey, (int)mod.imports.size()};
        mod.imports.push_back(im);
        return im.thunkOff;
    };
    // guest DLL import 解析：回傳匯出 far ptr（0=非 guest DLL 或找不到）
    auto resolveGuestImport = [&](const std::string& mname,
                                  const std::string& name,
                                  int ordinal) -> uint32_t {
        if (IsSystemModule(mname)) return 0;
        std::string err2;
        NeModule* dll = LoadGuestDll(mname, err2);
        if (!dll) {
            Logf("    guest DLL %s 載入失敗：%s（改走 thunk 記錄）\n",
                 mname.c_str(), err2.c_str());
            return 0;
        }
        uint32_t target = 0;
        if (!name.empty()) {
            auto it = dll->exportsByName.find(UpperStr(name));
            if (it != dll->exportsByName.end()) target = it->second;
        } else {
            auto it = dll->exportsByOrdinal.find(ordinal);
            if (it != dll->exportsByOrdinal.end()) target = it->second;
        }
        if (!target)
            Logf("    guest DLL %s 找不到匯出 %s#%d\n", mname.c_str(),
                 name.c_str(), ordinal);
        return target;
    };
    for (int i = 0; i < segCount; ++i) {
        if (!(segs[i].flags & 0x100)) continue;
        if (mod.selfLoad && i > 0) continue;  // guest loader 自己 reloc
        size_t p = segs[i].fileOff + segs[i].len;
        uint16_t count = Rd16(d, p);
        uint16_t sel = mod.segSelectors[i];
        Logf("  seg%d relocations: %d\n", i + 1, count);
        for (int j = 0; j < count; ++j) {
            size_t e = p + 2 + j * 8;
            uint8_t type = d[e];
            uint8_t flags = d[e + 1];
            uint16_t off = Rd16(d, e + 2);
            int targetKind = flags & 3;
            bool additive = flags & 4;
            // 沿著 fixup chain 處理（additive 時只有一處）
            uint16_t cur = off;
            // chain 可達千餘處（TEXTMAN seg1 selector chain 1172 處，
            // 舊上限 1000 截斷後段 lcall segment 未修正跳無效 segment）
            for (int guard = 0; guard < 100000; ++guard) {
                uint16_t next = additive ? 0xFFFF : g_mem.Read16(sel, cur);
                if (targetKind == 0) {  // internal ref
                    int segNum = d[e + 4];
                    uint16_t entryOff = Rd16(d, e + 6);
                    uint16_t targetSel = (segNum >= 1 && segNum <= segCount)
                                             ? mod.segSelectors[segNum - 1] : 0;
                    if (segNum == 0xFF) {
                        // movable entry：entryOff 為 entry table ordinal
                        auto eit = mod.exportsByOrdinal.find(entryOff);
                        if (eit != mod.exportsByOrdinal.end()) {
                            targetSel = (uint16_t)(eit->second >> 16);
                            entryOff = (uint16_t)eit->second;
                        } else {
                            Logf("    internal reloc entry ordinal %d 找不到\n",
                                 entryOff);
                        }
                    }
                    if (type == 2) {  // selector only
                        g_mem.Write16(sel, cur, targetSel);
                    } else if (type == 3) {  // far ptr
                        if (additive) {
                            g_mem.Write16(sel, cur,
                                          g_mem.Read16(sel, cur) + entryOff);
                        } else {
                            g_mem.Write16(sel, cur, entryOff);
                        }
                        g_mem.Write16(sel, (uint16_t)(cur + 2), targetSel);
                    } else if (type == 5) {  // offset only
                        g_mem.Write16(sel, cur, entryOff);
                    } else {
                        mod.unsupportedRelocs++;
                        Logf("    未支援 internal reloc type=%d @%04X\n", type, cur);
                    }
                } else if (targetKind == 1 || targetKind == 2) {  // import
                    uint16_t modIdx = Rd16(d, e + 4);
                    std::string mname = (modIdx >= 1 && modIdx <= (int)modules.size())
                                          ? modules[modIdx - 1] : "?";
                    std::string name;
                    int ordinal = -1;
                    if (targetKind == 2) name = impNameAt(Rd16(d, e + 6));
                    else ordinal = Rd16(d, e + 6);
                    // __AHINCR/__AHSHIFT/__WINFLAGS 是匯入變數（常數），
                    // 不是函式：relocation 直接指向常數段，guest 讀取
                    // 即得正確值（by ordinal 亦同：KERNEL 113/114/178；
                    // 第十二輪 PBRUSH 靜態分析發現 __WINFLAGS 缺失）
                    bool isAhIncr = UpperStr(name) == "__AHINCR" ||
                        (UpperStr(mname) == "KERNEL" && ordinal == 114);
                    bool isAhShift = UpperStr(name) == "__AHSHIFT" ||
                        (UpperStr(mname) == "KERNEL" && ordinal == 113);
                    bool isWinFlags = UpperStr(name) == "__WINFLAGS" ||
                        (UpperStr(mname) == "KERNEL" && ordinal == 178);
                    if (isAhIncr || isAhShift || isWinFlags) {
                        if (!g_mem.Valid(SEL_AHCONST)) {
                            g_mem.Set(SEL_AHCONST, 16);
                            g_mem.Write16(SEL_AHCONST, 0, 8);  // __AHINCR
                            g_mem.Write16(SEL_AHCONST, 2, 3);  // __AHSHIFT
                            // __WINFLAGS = GetWinFlags 值
                            g_mem.Write16(SEL_AHCONST, 4, 0x0C25);
                        }
                        uint16_t coff = isAhIncr ? 0 : isAhShift ? 2 : 4;
                        if (type == 3) {
                            g_mem.Write16(sel, cur, coff);
                            g_mem.Write16(sel, (uint16_t)(cur + 2),
                                          SEL_AHCONST);
                        } else if (type == 2) {
                            g_mem.Write16(sel, cur, SEL_AHCONST);
                        } else if (type == 5) {
                            // offset-only：magic 常數值編碼在 offset
                            // 本身（mov cx,OFFSET __AHSHIFT 形式），
                            // 必須寫值 8/3/0x0C25 不是欄位偏移
                            // （第十七輪 microman 上半黑根因）
                            g_mem.Write16(sel, cur,
                                          isAhIncr ? 8 :
                                          isAhShift ? 3 : 0x0C25);
                        }
                        if (additive || next == 0xFFFF) break;
                        cur = next;
                        continue;
                    }
                    uint32_t guestTarget =
                        resolveGuestImport(mname, name, ordinal);
                    if (guestTarget) {
                        if (type == 3) {
                            g_mem.Write16(sel, cur,
                                          (uint16_t)guestTarget);
                            g_mem.Write16(sel, (uint16_t)(cur + 2),
                                          (uint16_t)(guestTarget >> 16));
                        } else if (type == 2) {
                            g_mem.Write16(sel, cur,
                                          (uint16_t)(guestTarget >> 16));
                        } else if (type == 5) {
                            g_mem.Write16(sel, cur,
                                          (uint16_t)guestTarget);
                        } else {
                            mod.unsupportedRelocs++;
                            Logf("    未支援 guest import reloc type=%d @%04X\n",
                                 type, cur);
                        }
                    } else if (type == 3 || type == 2 || type == 5) {
                        uint16_t thunk = getImport(mname, name, ordinal);
                        if (type == 3) {
                            g_mem.Write16(sel, cur, thunk);
                            g_mem.Write16(sel, (uint16_t)(cur + 2), SEL_THUNK);
                        } else if (type == 2) {
                            g_mem.Write16(sel, cur, SEL_THUNK);
                        } else {
                            g_mem.Write16(sel, cur, thunk);
                        }
                    } else {
                        mod.unsupportedRelocs++;
                        Logf("    未支援 import reloc type=%d @%04X\n", type, cur);
                    }
                } else {  // OS fixup（80x87 指令修補點）
                    // 子型 2-5 指向 9B FWAIT 前綴、6 指向 90 NOP：
                    // 無協處理器時 loader 改寫為 emulator 入口；
                    // 本層宣告 WF_80x87 且 CPU 模擬 D8-DF/9B，
                    // 留原 bytes 即正確行為（第十三輪實作，
                    // 樣本實測子型僅 2-6）。未知子型才記未支援。
                    uint16_t sub = Rd16(d, e + 4);
                    if (sub >= 2 && sub <= 6) mod.osFixups++;
                    else {
                        mod.unsupportedRelocs++;
                        Logf("    未支援 OS fixup @seg%d:%04X (type=%d sub=%d)\n",
                             i + 1, cur, type, sub);
                    }
                }
                if (additive || next == 0xFFFF) break;
                cur = next;
            }
        }
    }
    Logf("imports 共 %d 個：\n", (int)mod.imports.size());
    for (auto& im : mod.imports) {
        if (im.ordinal >= 0)
            Logf("  %s.#%d -> thunk %04X:%04X\n", im.module.c_str(),
                 im.ordinal, SEL_THUNK, im.thunkOff);
        else
            Logf("  %s.%s -> thunk %04X:%04X\n", im.module.c_str(),
                 im.name.c_str(), SEL_THUNK, im.thunkOff);
    }
    if (mod.osFixups)
        Logf("OS fixup（80x87，有協處理器留原指令）%d 處\n", mod.osFixups);
    if (mod.unsupportedRelocs)
        Logf("未支援 relocation %d 處\n", mod.unsupportedRelocs);
    mod.fileBytes = d;
    ParseResources(mod, d, neOff, resTblOff, resNameOff);
    if (mod.selfLoad && segCount >= 2) {
        // Shrinker self-loading NE（SDK self-load protocol）：
        // 建 in-memory module header，填 loader table 三個 kernel
        // thunk，呼叫 guest BootApp 解壓 DGROUP/PRELOAD segment，
        // 再逐支 LoadAppSeg 預載其餘 segment（不做 discard/reload）。
        Logf("[SHRINKER] self-load module，建 module header\n");
        uint16_t headerSel = g_mem.Alloc(0x10000);
        mod.headerSel = headerSel;
        mod.handle = headerSel;
        for (int i = 0; i < 0x40; ++i)
            g_mem.Write8(headerSel, (uint16_t)i, d[neOff + i]);
        uint16_t segtabOff = 0x40;
        uint16_t modtabOff = segtabOff + segCount * 10;
        uint16_t imptabOff = modtabOff + modRefCount * 2;
        auto copyTable = [&](uint16_t dst, uint16_t srcOff, size_t len) {
            for (size_t i = 0; i < len && neOff + srcOff + i < d.size(); ++i)
                g_mem.Write8(headerSel, (uint16_t)(dst + i),
                             d[neOff + srcOff + i]);
            return (uint16_t)(dst + len);
        };
        size_t impLen = entryTblOff > impNameOff
                            ? entryTblOff - impNameOff : 0x200;
        uint16_t restabOff = copyTable(imptabOff, impNameOff, impLen);
        size_t resNameLen = 0;
        {
            size_t p = neOff + resNameOff;
            while (p < d.size() && d[p]) { p += 1 + d[p] + 2; }
            resNameLen = (p + 1) - (neOff + resNameOff);
        }
        uint16_t rsrctabOff = copyTable(restabOff, resNameOff, resNameLen);
        size_t rsrcLen = resNameOff > resTblOff ? resNameOff - resTblOff : 0;
        uint16_t enttabOff = copyTable(rsrctabOff, resTblOff, rsrcLen);
        copyTable(enttabOff, entryTblOff, entryTblSize);
        g_mem.Write16(headerSel, 0x04, enttabOff);
        g_mem.Write16(headerSel, 0x06, entryTblSize);
        // +0x08：DGROUP segtab entry offset（guest loader 靠此辨認）
        if (mod.autoDataSeg >= 1 && mod.autoDataSeg <= segCount)
            g_mem.Write16(headerSel, 0x08,
                          segtabOff + (mod.autoDataSeg - 1) * 10);
        g_mem.Write16(headerSel, 0x22, segtabOff);
        g_mem.Write16(headerSel, 0x24, rsrctabOff);
        g_mem.Write16(headerSel, 0x26, restabOff);
        g_mem.Write16(headerSel, 0x28, modtabOff);
        g_mem.Write16(headerSel, 0x2A, imptabOff);
        // segment table 擴成 10 bytes/entry：
        // filepos, size, flags, minsize, selectorHandle
        for (int i = 0; i < segCount; ++i) {
            uint16_t e = segtabOff + i * 10;
            g_mem.Write16(headerSel, e,
                          (uint16_t)(segs[i].fileOff >> alignShift));
            g_mem.Write16(headerSel, e + 2, segs[i].len);
            g_mem.Write16(headerSel, e + 4, segs[i].flags);
            g_mem.Write16(headerSel, e + 6, segs[i].minAlloc);
            uint16_t handle = 0;
            if (i == 0) {
                handle = mod.segSelectors[0];
                // seg1 loader 已載入：設 loaded bit，否則 BootApp
                // 迴圈對 seg1 呼叫 LoadAppSeg 回 0 整體失敗
                g_mem.Write16(headerSel, e + 4,
                              (uint16_t)(segs[i].flags | 0x0004));
                // handle+1 為 selector，註冊 alias 共用記憶體
                g_mem.segs[(uint16_t)(handle + 1)] =
                    g_mem.segs[handle];
            }
            g_mem.Write16(headerSel, e + 8, handle);
        }
        // modref table 換成已載入模組 handle
        for (int i = 0; i < modRefCount; ++i) {
            std::string mname = modules[i];
            uint16_t mh = 0;
            if (IsSystemModule(mname)) {
                mh = SystemModuleHandle(mname);
            } else {
                std::string err2;
                NeModule* dll = LoadGuestDll(mname, err2);
                if (dll) mh = dll->handle;
                else Logf("[SHRINKER] guest DLL %s 載入失敗：%s\n",
                          mname.c_str(), err2.c_str());
            }
            g_mem.Write16(headerSel, modtabOff + i * 2, mh);
            if (mh) g_shrinkerModHandles[mh] = mname;
            Logf("[SHRINKER] modref[%d]=%s handle=%04X\n", i + 1,
                 mname.c_str(), mh);
        }
        // loader table（seg1 開頭）：+4 BootApp +8 LoadAppSeg
        // +0x10 MyAlloc +0x14 EntryAddrProc +0x24 SetOwner（後三者
        // 由 kernel 填入 thunk）
        uint16_t seg1 = mod.segSelectors[0];
        uint16_t bootOff = g_mem.Read16(seg1, 4);
        uint16_t bootSel = g_mem.Read16(seg1, 6);
        uint16_t loadOff = g_mem.Read16(seg1, 8);
        uint16_t loadSel = g_mem.Read16(seg1, 10);
        Logf("[SHRINKER] BootApp=%04X:%04X LoadAppSeg=%04X:%04X\n",
             bootSel, bootOff, loadSel, loadOff);
        auto fillThunk = [&](uint16_t tableOff, const char* nm) {
            uint16_t thunk = getImport("SHRINKER", nm, -1);
            g_mem.Write16(seg1, tableOff, thunk);
            g_mem.Write16(seg1, tableOff + 2, SEL_THUNK);
        };
        fillThunk(0x10, "MyAlloc");
        fillThunk(0x14, "EntryAddrProc");
        fillThunk(0x24, "SetOwner");
        // hFile：註冊在 INT21 handle 表的唯讀 EXE handle
        FILE* hf = fopen(path.c_str(), "rb");
        int hFile = g_dosNextHandle++;
        if (hf) g_dosFiles[hFile] = hf;
        // BootApp 入口 DS=seg1（loader 全域變數），內部自行
        // mov ds,hModule 讀 segtab（反組譯證實）
        g_cpu.halted = false;  // guest DLL LibEntry 可能留下 halted
        // BootApp(hModule, hFile)：反組譯證實參數順序
        uint32_t br = CallGuestDS(bootSel, bootOff,
                                  {headerSel, (uint16_t)hFile},
                                  seg1);
        Logf("[SHRINKER] BootApp 回傳 AX=%u halted=%d\n",
             br & 0xFFFF, (int)g_cpu.halted);
        // 預載未載入 segment：BootApp 只預配置 selector，
        // loaded bit（flags 0x4）未設者需 LoadAppSeg 解壓
        g_cpu.halted = false;
        for (int i = 1; i < segCount && !g_cpu.halted; ++i) {
            uint16_t e = segtabOff + i * 10;
            uint16_t segFlags = g_mem.Read16(headerSel, e + 4);
            if (segFlags & 0x4) continue;
            // LoadAppSeg(hModule, hFile, segnum)
            uint32_t lr = CallGuestDS(loadSel, loadOff,
                                      {headerSel, (uint16_t)hFile,
                                       (uint16_t)(i + 1)},
                                      seg1);
            Logf("[SHRINKER] LoadAppSeg(%d) 回傳 AX=%u handle=%04X\n",
                 i + 1, lr & 0xFFFF,
                 g_mem.Read16(headerSel, e + 8));
        }
        if (hf) { fclose(hf); g_dosFiles.erase(hFile); }
        // 更新 segSelectors = handle+1，註冊 alias
        for (int i = 0; i < segCount; ++i) {
            uint16_t e = segtabOff + i * 10;
            uint16_t handle = g_mem.Read16(headerSel, e + 8);
            if (!handle) {
                Logf("[SHRINKER] seg%d 未載入（handle=0）\n", i + 1);
                continue;
            }
            if (g_mem.Valid(handle) && !g_mem.Valid(handle + 1))
                g_mem.segs[(uint16_t)(handle + 1)] = g_mem.segs[handle];
            mod.segSelectors[i] = (uint16_t)(handle + 1);
            Logf("[SHRINKER] seg%d handle=%04X selector=%04X\n",
                 i + 1, handle, mod.segSelectors[i]);
        }
    }
    mod.loaded = true;
    return true;
}

static bool LoadNE(const std::string& path, std::string& err) {
    return LoadModuleInto(g_ne, path, false, err);
}

// guest DLL 載入：同目錄找 .DLL，遞迴解析 import，呼叫 LibEntry
static uint16_t g_pendingDI=0,g_pendingSI=0,g_pendingBX=0,g_pendingCX=0,g_pendingES=0;
static bool g_pendingRegs=false;
static NeModule* LoadGuestDll(const std::string& nameOrPath, std::string& err) {
    std::string base = ModuleBaseName(nameOrPath);
    for (auto& dll : g_dlls) {
        if (ModuleBaseName(dll->moduleName) == base ||
            ModuleBaseName(dll->path) == base) {
            if (dll->loaded) dll->refCount++;
            return dll.get();
        }
    }
    // 搜尋路徑：原名、主程式目錄、目前目錄（.DLL 後綴補齊）
    std::vector<std::string> candidates;
    auto addCand = [&](const std::string& p) {
        candidates.push_back(p);
        if (p.find('.') == std::string::npos) candidates.push_back(p + ".DLL");
    };
    addCand(nameOrPath);
    std::string mainDir;
    size_t slash = g_ne.path.find_last_of("\\/");
    if (slash != std::string::npos) mainDir = g_ne.path.substr(0, slash + 1);
    // 主程式目錄 + 原檔名（保留 .VBX 等副檔名，VB 自訂控制項）
    std::string fileName = nameOrPath;
    size_t fs = fileName.find_last_of("\\/");
    if (fs != std::string::npos) fileName = fileName.substr(fs + 1);
    if (!mainDir.empty()) {
        addCand(mainDir + fileName);
        addCand(mainDir + base + ".DLL");
        // Win16 DLL 搜尋順序補齊（第十九輪 SB16/USERFONT 實測）：
        // exe 目錄、Windows 目錄、System 目錄、PATH。
        // 以 exe 目錄為基準推導：mainDir 本身可能是 WINDOWS，
        // 也可能是 SB16/WINAPPL 等子目錄，逐層往上找 WINDOWS。
        std::string dir = mainDir;
        for (int up = 0; up < 4; ++up) {
            addCand(dir + "WINDOWS/" + fileName);
            addCand(dir + "WINDOWS/SYSTEM/" + fileName);
            addCand(dir + "SYSTEM/" + fileName);
            addCand(dir + "windows/" + fileName);
            addCand(dir + "windows/system/" + fileName);
            addCand(dir + "system/" + fileName);
            size_t s2 = dir.find_last_of("\\/", dir.size() - 2);
            if (s2 == std::string::npos) break;
            dir = dir.substr(0, s2 + 1);
        }
        if (const char* pathEnv = getenv("PATH")) {
            std::string p = pathEnv;
            size_t pos = 0;
            while (pos < p.size()) {
                size_t colon = p.find(':', pos);
                std::string d = p.substr(pos, colon - pos);
                if (!d.empty()) addCand(d + "/" + fileName);
                if (colon == std::string::npos) break;
                pos = colon + 1;
            }
        }
    }
    addCand(fileName);
    addCand(base + ".DLL");
    std::string found;
    for (auto& cand : candidates) {
        FILE* f = fopen(cand.c_str(), "rb");
        if (f) { fclose(f); found = cand; break; }
    }
    if (found.empty()) {
        err = "找不到 DLL 檔 " + base + ".DLL";
        return nullptr;
    }
    auto holder = std::make_unique<NeModule>();
    NeModule* dll = holder.get();
    g_dlls.push_back(std::move(holder));  // 先登記，支援循環 import
    Logf("=== 載入 guest DLL：%s ===\n", found.c_str());
    if (!LoadModuleInto(*dll, found, true, err)) {
        g_dlls.pop_back();
        return nullptr;
    }
    dll->refCount = 1;
    // LibEntry(hInstance, wDataSeg, wHeapSize, lpszCmdLine)
    if (!dll->entryCalled && dll->entrySeg >= 1 &&
        dll->entrySeg <= (int)dll->segSelectors.size()) {
        dll->entryCalled = true;
        uint16_t dataSel = dll->DataSel();
        // 第二十輪：MS C/MFC LibEntry 以暫存器取參數（DI=hInstance
        // SI=0 BX=stack CX=heap ES=PSP），堆疊參數被忽略；舊版
        // 全 0 使 guest DLL hInstance 全域=0（CT 系列 bitmap 全
        // 找不到、USERFONT WIFEMAN 回 0 根因）
        g_pendingDI=dll->handle; g_pendingSI=0;
        g_pendingBX=dll->stackSize; g_pendingCX=dll->heapSize;
        g_pendingES=0x0AB0; g_pendingRegs=true;
        uint32_t r = CallGuestDS(dll->segSelectors[dll->entrySeg - 1],
                                 dll->entryOff,
                                 {dll->handle, dataSel, dll->heapSize, 0, 0},
                                 dataSel);
        Logf("[DLL] %s LibEntry 回傳 AX=%u\n", base.c_str(), r & 0xFFFF);
    }
    return dll;
}


// ---------------------------------------------------------------------------
// 宿主 Win32 物件對映（guest handle 為小整數）
// ---------------------------------------------------------------------------
static HINSTANCE g_inst = nullptr;
static bool g_win31Frame = true;  // 預設 Win3.1 風格視窗框
static std::map<uint16_t, HWND> g_hwndMap;
static std::map<HWND, uint16_t> g_hwndRev;
static std::map<uint16_t, HDC> g_hdcMap;
static uint16_t g_nextHandle = 0x100;
static const uint16_t FAKE_HINSTANCE = 0x0ABC;

static HWND g_lastTopClient = nullptr;  // 最近建立的頂層 guest 視窗
static uint16_t GuestHwnd(HWND h) {
    if (!h) return 0;
    auto it = g_hwndRev.find(h);
    if (it != g_hwndRev.end()) return it->second;
    uint16_t g = g_nextHandle++;
    g_hwndMap[g] = h;
    g_hwndRev[h] = g;
    return g;
}
static HWND HostHwnd(uint16_t g) {
    auto it = g_hwndMap.find(g);
    return it == g_hwndMap.end() ? nullptr : it->second;
}
static uint16_t GuestHdc(HDC dc) {
    if (!dc) return 0;
    uint16_t g = g_nextHandle++;
    g_hdcMap[g] = dc;
    return g;
}
static HDC HostHdc(uint16_t g) {
    auto it = g_hdcMap.find(g);
    return it == g_hdcMap.end() ? nullptr : it->second;
}

struct GuestClass {
    uint16_t wndProcSel = 0, wndProcOff = 0;
    std::wstring name;
    uint16_t icon = 0;    // guest HICON
    uint16_t cursor = 0;  // guest HCURSOR
    uint16_t menuSel = 0, menuOff = 0;  // lpszMenuName far ptr（sel=0 時 off 為資源 id）
    uint16_t hbrBackground = 0;  // guest class brush（0=NULL，第十五輪）
    uint16_t classStyle = 0;
    int16_t cbClsExtra = 0, cbWndExtra = 0;  // 第十六輪 VB 控制項
};
static std::set<HWND> g_needErase;  // erase 未處理，BeginPaint 報 fErase
static std::map<std::wstring, GuestClass> g_classes;
static std::map<uint16_t, HICON> g_icons;  // guest HICON（提前宣告供 frame 繪製）
static std::map<HWND, GuestClass*> g_windowClass;
static std::set<HWND> g_createdWindows;  // 已送 WM_CREATE（之前抑制 WM_SIZE）
static std::pair<uint16_t, uint16_t> g_cbtHooks[8]{};  // WH_CBT/CALLWNDPROC
static std::map<uint16_t, int> g_cbtHookIds;  // 假 hook id -> type
// SetWindowLong(GWL_WNDPROC) 覆寫（定義在下方，此處先宣告供
// SendWmCreate 在 WM_NCCREATE 後改送新 proc）
extern std::map<HWND, std::pair<uint16_t, uint16_t>> g_wndProcOverride;
static MSG g_lastMsg{};
static bool g_haveLastMsg = false;
static int g_callbackDepth = 0;

// 執行 guest far 函式（WndProc 回呼/DLL 入口），回傳 DX:AX
static uint32_t CallGuestDS(uint16_t sel, uint16_t off,
                            const std::vector<uint16_t>& args, uint16_t dsSel) {
    Cpu saved = g_cpu;
    Cpu& c = g_cpu;
    c = Cpu{};
    // FPU 狀態與主程式共用（回呼內使用 FPU 不破壞主程式堆疊，
    // 還原 saved 時一併還原）
    for (int i = 0; i < 8; ++i) c.fpu[i] = saved.fpu[i];
    c.fpuDepth = saved.fpuDepth;
    c.fpuCw = saved.fpuCw;
    c.fpuSw = saved.fpuSw;
    c.CS() = sel; c.ip = off;
    c.DS() = dsSel ? dsSel : saved.DS();
    c.ES() = c.DS();
    c.AX() = c.DS();  // exported proc 入口 AX=DGROUP（Delphi/Borland 慣例）
    if (g_pendingRegs) {
        c.DI()=g_pendingDI; c.SI()=g_pendingSI; c.BX()=g_pendingBX;
        c.CX()=g_pendingCX; if(g_pendingES) c.ES()=g_pendingES;
        g_pendingRegs=false;
    }
    // 回呼 stack 在 DGROUP 內（SS=DS）：Delphi/Borland exported proc
    // 以 mov ax,ss / mov ds,ax 取 DGROUP，獨立 stack selector 會讓
    // DS 指向空 segment（PCMag Checkers 實測跳 0000:0000）。
    // 每深度 stride 0x1000，深度上限 15（WINTRIS 遞迴已由
    // GetSystemMetrics 對齊 + MoveWindow 同尺寸略過收斂）。
    {
        int depth = g_callbackDepth < 0 ? 0
                    : (g_callbackDepth > 15 ? 15 : g_callbackDepth);
        c.SS() = c.DS();
        c.SP() = (uint16_t)(0xFFFE - depth * 0x1000);
    }
    // Pascal：參數由左至右 push
    for (uint16_t a : args) c.Push16(a);
    c.Push16(SEL_SENTINEL);
    c.Push16(0);
    ++g_callbackDepth;
    long guard = 0;
    uint32_t trace[16] = {};
    int tracePos = 0;
    while (!c.halted && c.CS() != SEL_SENTINEL) {
        trace[tracePos++ & 15] = ((uint32_t)c.CS() << 16) | c.ip;
        if (c.CS() != SEL_THUNK && !g_mem.Valid(c.CS())) {
            Logf("[CALLBACK] 跳到無效 segment %04X:%04X entry=%04X:%04X "
                 "SS:SP=%04X:%04X BP=%04X\n",
                 c.CS(), c.ip, sel, off, c.SS(), c.SP(), c.BP());
            for (int i = 0; i < 16; ++i) {
                uint32_t t = trace[(tracePos + i) & 15];
                Logf("  trace[%d] %04X:%04X\n", i, t >> 16, t & 0xFFFF);
            }
            c.halted = true;
            break;
        }
        if (++guard > 20000000L) {
            Logf("[CALLBACK] 指令數超過上限，停機 entry=%04X:%04X "
                 "now=%04X:%04X depth=%d SS:SP=%04X:%04X BP=%04X\n",
                 sel, off, c.CS(), c.ip, g_callbackDepth,
                 c.SS(), c.SP(), c.BP());
            for (int i = 0; i < 16; ++i) {
                uint32_t t = trace[(tracePos + i) & 15];
                Logf("  trace[%d] %04X:%04X\n", i, t >> 16, t & 0xFFFF);
            }
            c.halted = true;
            break;
        }
        extern bool StepWithThunk();
        if (!StepWithThunk()) break;
    }
    --g_callbackDepth;
    uint32_t ret = ((uint32_t)c.DX() << 16) | c.AX();
    bool halted = c.halted;
    std::string fault = c.fault;
    g_cpu = saved;
    if (halted) { g_cpu.halted = true; g_cpu.fault = fault; }
    return ret;
}
static uint32_t CallGuest(uint16_t sel, uint16_t off,
                          const std::vector<uint16_t>& args) {
    return CallGuestDS(sel, off, args, 0);
}

// ---------------------------------------------------------------------------
// 第二輪狀態：記憶體管理 / GDI 物件 / 選單 / 控制項 / 對話框 / 檔案
// ---------------------------------------------------------------------------
static std::string FromWide(const std::wstring& w) {
    if (w.empty()) return "";
    int n = WideCharToMultiByte(950, 0, w.data(), (int)w.size(),
                                nullptr, 0, nullptr, nullptr);
    if (n <= 0) return "";
    std::string s(n, 0);
    WideCharToMultiByte(950, 0, w.data(), (int)w.size(), s.data(), n,
                        nullptr, nullptr);
    return s;
}
static int WriteGuestStr(uint16_t sel, uint16_t off, const std::string& s,
                         int maxLen) {
    if (!sel || maxLen <= 0) return 0;
    int n = std::min<int>((int)s.size(), maxLen - 1);
    for (int i = 0; i < n; ++i) g_mem.Write8(sel, (uint16_t)(off + i), s[i]);
    g_mem.Write8(sel, (uint16_t)(off + n), 0);
    return n;
}

// WM_NCCREATE + WM_CREATE：lParam 必須是 CREATESTRUCT16 far ptr。
// 舊版傳 0，guest 讀 lpcs 欄位（如 hInstance/lpCreateParams）會
// 判定失敗回 -1（Fractint 實測：WM_CREATE 無 API 呼叫直接退出）。
static uint32_t SendWmCreate(uint16_t procSel, uint16_t procOff,
                             uint16_t guest, DWORD style, int x, int y,
                             int w, int h, uint16_t parentGuest,
                             uint16_t menu, uint32_t createParams,
                             const std::wstring& cls,
                             const std::wstring& title,
                             HWND host = nullptr) {
    if (procSel == SEL_THUNK) return 0;  // DefWindowProc 類別（OWL 隱藏視窗）
    const uint16_t sel = 0xE600;  // CREATESTRUCT 暫存 segment
    if (!g_mem.Valid(sel)) g_mem.Set(sel, 0x1000);
    // CREATESTRUCT16: lpCreateParams(4) hInstance hMenu hwndParent
    // cy cx y x style(4) lpszName(4) lpszClass(4) dwExStyle(4)
    g_mem.Write32(sel, 0, createParams);
    Logf("[API] SendWmCreate guest=%04X createParams=%08X cls=%ls\n",
         guest, createParams, cls.c_str());
    g_mem.Write16(sel, 4, FAKE_HINSTANCE);
    g_mem.Write16(sel, 6, menu);
    g_mem.Write16(sel, 8, parentGuest);
    g_mem.Write16(sel, 10, (uint16_t)h);
    g_mem.Write16(sel, 12, (uint16_t)w);
    g_mem.Write16(sel, 14, (uint16_t)y);
    g_mem.Write16(sel, 16, (uint16_t)x);
    g_mem.Write32(sel, 18, style);
    WriteGuestStr(sel, 0x100, FromWide(title), 128);
    WriteGuestStr(sel, 0x180, FromWide(cls), 128);
    g_mem.Write16(sel, 22, 0x100); g_mem.Write16(sel, 24, sel);
    g_mem.Write16(sel, 26, 0x180); g_mem.Write16(sel, 28, sel);
    g_mem.Write32(sel, 30, 0);
    // WH_CBT HCBT_CREATEWND + WH_CALLWNDPROC：MFC 靠 CALLWNDPROC
    // hook 在 WM_NCCREATE（0x81）/WM_GETMINMAXINFO（0x24）時把
    // CWnd* this 附到視窗（TEXTMAN 反組譯證實：hook 檢查
    // CWPSTRUCT.message==0x24||0x81，舊版只送 WM_CREATE 故
    // AfxWndProc 取到 this=0 跳無效 segment）。
    auto callHooks = [&](uint16_t msg, bool cbt) {
        const uint16_t csel = 0xE620;
        if (!g_mem.Valid(csel)) g_mem.Set(csel, 0x100);
        if (cbt && g_cbtHooks[5].first) {
            g_mem.Write16(csel, 0, 0);       // lpcs offset
            g_mem.Write16(csel, 2, sel);     // lpcs segment
            g_mem.Write16(csel, 4, 0);       // hwndInsertAfter
            Logf("[HOOK] WH_CBT HCBT_CREATEWND guest=%04X proc=%04X:%04X\n",
                 guest, g_cbtHooks[5].first, g_cbtHooks[5].second);
            CallGuest(g_cbtHooks[5].first, g_cbtHooks[5].second,
                      {3, guest, csel, 0});
        }
        if (g_cbtHooks[4].first) {
            // CWPSTRUCT16: lParam(dword) wParam message hwnd
            g_mem.Write16(csel, 0, 0);
            g_mem.Write16(csel, 2, sel);
            g_mem.Write16(csel, 4, 0);
            g_mem.Write16(csel, 6, msg);
            g_mem.Write16(csel, 8, guest);
            Logf("[HOOK] WH_CALLWNDPROC msg=%04X guest=%04X proc=%04X:%04X\n",
                 msg, guest, g_cbtHooks[4].first, g_cbtHooks[4].second);
            CallGuest(g_cbtHooks[4].first, g_cbtHooks[4].second,
                      {0, 1, csel, 0});  // wParam=1 同執行緒送出
        }
    };
    // WM_GETMINMAXINFO（第十八輪）：真 Windows 在 CreateWindow 期間
    // WM_NCCREATE 之前送；Windows Command 把字元 metrics 初始化放
    // 此 handler，沒送則除數為 0、初始 WM_SIZE IDIV by zero 停機。
    // 只送頂層視窗（parent=0）降低迴歸面。
    if (!parentGuest) {
        const uint16_t moff = 0x280;  // MINMAXINFO16 暫存
        g_mem.Write16(sel, moff + 0, 0);    g_mem.Write16(sel, moff + 2, 0);
        g_mem.Write16(sel, moff + 4, 800);  g_mem.Write16(sel, moff + 6, 600);
        g_mem.Write16(sel, moff + 8, 0);    g_mem.Write16(sel, moff + 10, 0);
        g_mem.Write16(sel, moff + 12, 100); g_mem.Write16(sel, moff + 14, 50);
        g_mem.Write16(sel, moff + 16, 800); g_mem.Write16(sel, moff + 18, 600);
        callHooks(WM_GETMINMAXINFO, false);
        CallGuest(procSel, procOff,
                  {guest, WM_GETMINMAXINFO, 0, sel, moff});
    }
    callHooks(WM_NCCREATE, true);
    CallGuest(procSel, procOff, {guest, WM_NCCREATE, 0, sel, 0});
    // WM_NCCREATE 期間 guest 可能 SetWindowLong(GWL_WNDPROC)
    // 子類化（Delphi InitWndProc 只處理第一則訊息後清全域物件
    // 指標，WM_CREATE 必須送新 proc，PCMag Checkers 反組譯證實）
    if (host) {
        auto oit = g_wndProcOverride.find(host);
        if (oit != g_wndProcOverride.end() && oit->second.first &&
            oit->second.first != SEL_THUNK) {
            procSel = oit->second.first;
            procOff = oit->second.second;
        }
    }
    callHooks(WM_CREATE, false);
    uint32_t cr = CallGuest(procSel, procOff, {guest, WM_CREATE, 0, sel, 0});
    Logf("[API] WM_CREATE 回傳 %u\n", cr & 0xFFFF);
    if (host) g_createdWindows.insert(host);
    if (host && (cr & 0xFFFF) != 0xFFFF) {
        // 初始 WM_MOVE/WM_SIZE：宿主建立期間 g_windowClass 未掛上，
        // HostWndProc 轉送不到，guest 靠 WM_SIZE 佈局子視窗
        // （Checkers/BizWiz 全白嫌疑）在此補送。
        // WM_CREATE 期間也可能子類化，MOVE/SIZE 前再解析
        auto oit2 = g_wndProcOverride.find(host);
        if (oit2 != g_wndProcOverride.end() && oit2->second.first &&
            oit2->second.first != SEL_THUNK) {
            procSel = oit2->second.first;
            procOff = oit2->second.second;
        }
        RECT rc{}; GetClientRect(host, &rc);
        int cw = rc.right - rc.left, ch = rc.bottom - rc.top;
        if (cw > 0 && ch > 0) {
            CallGuest(procSel, procOff,
                      {guest, WM_MOVE, 0, 0, 0});
            CallGuest(procSel, procOff,
                      {guest, WM_SIZE, 0, (uint16_t)ch, (uint16_t)cw});
        }
    }
    return cr;
}

// Global 記憶體：handle 偶數、selector = handle+1（奇數，
// Win16 慣例 RPL=1）。第十六輪 VBRUN300 反組譯證實：VB heap
// 成長函數 GrowHeap 檢查 selector 最低位=1，偶數直接回 0
// 判定 Out of memory（Chinese Solitaire 根因）。alias 共用
// shared_ptr，handle/selector 兩邊讀寫同一塊。
struct GlobalBlock { uint32_t size = 0; int lockCount = 0; uint16_t flags = 0; };
static std::map<uint16_t, GlobalBlock> g_globalBlocks;
static uint16_t GuestGlobalAlloc(uint16_t flags, uint32_t size) {
    if (size == 0) size = 1;
    uint16_t sel = g_mem.Alloc(size);
    // handle=偶數 sel、selector=sel+1（奇數）；huge block 兩者
    // 都要逐 64K 槽（guest 以 GlobalLock 回的奇數 selector
    // +8 存取，microman 片頭上半黑根因，第十六輪）
    size_t slots = (std::max<uint32_t>(size, 16) + 0xFFFF) / 0x10000;
    for (size_t i = 0; i < slots; ++i) {
        g_mem.segs[(uint16_t)(sel + 1 + 8 * i)] = g_mem.segs[sel];
        g_mem.bases[(uint16_t)(sel + 1 + 8 * i)] = i * 0x10000;
    }
    g_globalBlocks[sel] = {size, 0, flags};
    return sel;
}
// guest 可能拿 selector（奇數）當 handle 傳回 API，正規化
static uint16_t GlobalHandleNorm(uint16_t h) {
    if ((h & 1) && g_globalBlocks.count((uint16_t)(h - 1)))
        return (uint16_t)(h - 1);
    return h;
}
// Local heap：在 auto data segment 內 bump 配置（handle = offset，近指標）
struct LocalBlock { uint16_t size = 0; bool used = false; };
static std::map<uint16_t, LocalBlock> g_localBlocks;
static uint16_t g_localHeapNext = 0x2000;
static uint32_t g_localHeapCeiling = 0xA000;
// LocalInit 明確建立的 per-segment heap（VB 表單 heap：GlobalAlloc
// 小 segment + LocalInit 後以 DS=該 segment 呼叫 LocalAlloc；
// 回傳主 heap 大 offset 會被 VB 判定超出 heap -> Out of memory，
// Chinese Solitaire 實測，第十三輪）
struct LocalHeap {
    std::map<uint16_t, LocalBlock> blocks;
    uint16_t next = 0x10;
    uint16_t limit = 0;  // 0=不限（segment 大小）
};
static std::map<uint16_t, LocalHeap> g_localHeaps;
static uint16_t LocalHeapSel() {
    if (g_ne.autoDataSeg >= 1 &&
        g_ne.autoDataSeg <= (int)g_ne.segSelectors.size())
        return g_ne.segSelectors[g_ne.autoDataSeg - 1];
    return g_cpu.DS();
}
// Delphi/VCL 系統色編碼 0x800000xx（clBtnFace 等）：&0xFFFFFF 會變
// 近黑（PC Mag Checkers 右下黑塊根因，第十三輪）
static COLORREF ResolveGuestColor(uint32_t c) {
    if (c & 0x80000000) return GetSysColor((int)(c & 0xFF));
    return c & 0xFFFFFF;
}
static uint16_t GuestLocalAlloc(uint16_t flags, uint16_t size) {
    bool zeroInit = flags & 0x0040;  // LMEM_ZEROINIT
    // DS 為 LocalInit 建立的 heap segment 時在該 heap 配置
    auto hit = g_localHeaps.find(g_cpu.DS());
    if (hit != g_localHeaps.end()) {
        LocalHeap& heap = hit->second;
        for (auto& kv : heap.blocks) {
            if (!kv.second.used && kv.second.size >= size) {
                kv.second.used = true;
                return kv.first;
            }
        }
        uint16_t off = heap.next;
        uint16_t alloc = (uint16_t)((size + 15) & ~15);
        // LocalInit 的 end 是初始 heap 大小，Win16 local heap 可
        // 在 segment 內成長（VB 表單 heap 2KB 很快用滿，硬限會
        // Unexpected error；Chinese Solitaire 實測，第十三輪）
        if ((uint32_t)off + alloc > 0xF000) return 0;
        if (g_mem.Size(g_cpu.DS()) < (size_t)off + alloc)
            g_mem.Resize(g_cpu.DS(), (size_t)off + alloc);
        // heap 成長同步 GlobalSize（VB 以 GlobalSize 算剩餘
        // 空間，舊值不更新判定耗盡 -> Out of memory 疑因，
        // Chinese Solitaire，第十四輪）
        auto git = g_globalBlocks.find(GlobalHandleNorm(g_cpu.DS()));
        if (git != g_globalBlocks.end() &&
            git->second.size < (uint32_t)off + alloc)
            git->second.size = (uint32_t)off + alloc;
        if (zeroInit)
            for (uint32_t i = 0; i < alloc; ++i)
                g_mem.Write8(g_cpu.DS(), (uint16_t)(off + i), 0);
        heap.next = off + alloc;
        heap.blocks[off] = {alloc, true};
        Logf("[MEM] LocalAlloc heap=%04X size=%u -> off=%04X\n",
             g_cpu.DS(), size, off);
        return off;
    }
    uint16_t sel = LocalHeapSel();
    if (!sel) return 0;
    // 先找可重用的空洞
    for (auto& kv : g_localBlocks) {
        if (!kv.second.used && kv.second.size >= size) {
            kv.second.used = true;
            if (zeroInit)
                for (uint32_t i = 0; i < kv.second.size; ++i)
                    g_mem.Write8(sel, (uint16_t)(kv.first + i), 0);
            return kv.first;
        }
    }
    uint16_t off = g_localHeapNext;
    uint16_t alloc = (uint16_t)((size + 15) & ~15);
    if ((uint32_t)off + alloc > g_localHeapCeiling) return 0; // heap 上限（第二十輪依 NE header）
    Logf("[MEM] LocalAlloc size=%u -> off=%04X\n", size, off);
    g_localHeapNext = off + alloc;
    if (g_mem.Size(sel) < g_localHeapNext)
        g_mem.Resize(sel, std::max<size_t>(g_localHeapNext, 0x10000));
    if (zeroInit)
        for (uint32_t i = 0; i < alloc; ++i)
            g_mem.Write8(sel, (uint16_t)(off + i), 0);
    g_localBlocks[off] = {alloc, true};
    return off;
}

// GDI 物件：guest handle -> HGDIOBJ
static std::map<uint16_t, HGDIOBJ> g_gdiObjs;
static std::map<uint16_t, bool> g_gdiStock;
static uint16_t GuestGdiObj(HGDIOBJ obj, bool stock = false) {
    if (!obj) return 0;
    uint16_t g = g_nextHandle++;
    g_gdiObjs[g] = obj;
    g_gdiStock[g] = stock;
    return g;
}
static HGDIOBJ HostGdiObj(uint16_t g) {
    auto it = g_gdiObjs.find(g);
    return it == g_gdiObjs.end() ? nullptr : it->second;
}
// 每個 DC 目前選入的 guest 物件（依 GetObjectType 分類）
static std::map<HDC, std::map<DWORD, uint16_t>> g_selectedGdi;
// DC 是否選了 guest 自建字型（stock 字型在 Wine 下 CJK 字寬異常，
// 視為未選，改用繁中預設字型，接近台版 Win3.1 System 字型效果）
static bool DcHasGuestFont(HDC dc) {
    auto it = g_selectedGdi.find(dc);
    if (it == g_selectedGdi.end()) return false;
    auto f = it->second.find(OBJ_FONT);
    if (f == it->second.end() || !f->second) return false;
    auto st = g_gdiStock.find(f->second);
    return st == g_gdiStock.end() || !st->second;
}
static HFONT DefaultTcFont() {
    // -13px：Win3.1 System 字型字寬約 8px，-16 微軟正黑體
    // 過寬導致 Casino/VPoker 面板文字裁切重疊（第十一輪）
    return CreateFontW(-13, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
                       DEFAULT_CHARSET, OUT_DEFAULT_PRECIS,
                       CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY,
                       DEFAULT_PITCH | FF_DONTCARE,
                       L"Microsoft JhengHei UI");
}

// 選單：guest 選單樹（框內自繪選單列，popup 用 Win32 HMENU）
struct GuestMenuItem {
    uint16_t flags = 0;
    uint16_t id = 0;
    std::wstring text;
    uint16_t submenu = 0;  // guest menu handle（MF_POPUP）
    uint16_t bmpUnchecked = 0, bmpChecked = 0;  // SetMenuItemBitmaps（第六輪）
};
struct GuestMenu {
    std::vector<GuestMenuItem> items;
    int defaultId = -1;      // SetMenuDefaultItem（第八輪）
    uint32_t helpId = 0;     // SetMenuContextHelpId（第八輪）
};
static std::map<uint16_t, GuestMenu> g_menus;
static uint16_t NewGuestMenu() {
    uint16_t g = g_nextHandle++;
    g_menus[g] = GuestMenu{};
    return g;
}
static GuestMenuItem* FindMenuItemRec(uint16_t menu, uint16_t id, int depth = 0) {
    if (depth > 8) return nullptr;
    auto it = g_menus.find(menu);
    if (it == g_menus.end()) return nullptr;
    for (auto& item : it->second.items) {
        if (!(item.flags & MF_POPUP) && item.id == id) return &item;
        if (item.submenu) {
            auto* found = FindMenuItemRec(item.submenu, id, depth + 1);
            if (found) return found;
        }
    }
    return nullptr;
}
static HMENU BuildHostMenu(uint16_t menu) {
    HMENU hm = CreatePopupMenu();
    auto it = g_menus.find(menu);
    if (it == g_menus.end()) return hm;
    for (auto& item : it->second.items) {
        if (item.flags & MF_SEPARATOR) {
            AppendMenuW(hm, MF_SEPARATOR, 0, nullptr);
        } else if (item.flags & MF_POPUP) {
            AppendMenuW(hm, MF_POPUP | (item.flags & (MF_GRAYED | MF_DISABLED)),
                        (UINT_PTR)BuildHostMenu(item.submenu),
                        item.text.c_str());
        } else {
            AppendMenuW(hm, MF_STRING |
                            (item.flags & (MF_GRAYED | MF_DISABLED | MF_CHECKED)),
                        item.id, item.text.c_str());
            if (item.bmpUnchecked || item.bmpChecked) {
                int idx = GetMenuItemCount(hm) - 1;
                SetMenuItemBitmaps(
                    hm, idx, MF_BYPOSITION,
                    (HBITMAP)HostGdiObj(item.bmpUnchecked),
                    (HBITMAP)HostGdiObj(item.bmpChecked));
            }
        }
    }
    return hm;
}

// 控制項與對話框登錄
static std::map<HWND, int> g_controlId;          // 控制項 hwnd -> id
static std::map<HWND, HWND> g_controlParent;     // 控制項 -> guest 父視窗
struct DlgInfo {
    uint16_t procSel = 0, procOff = 0;
    bool modal = false;
    bool ended = false;
    int result = 0;
};
static std::map<HWND, DlgInfo> g_dialogs;
static std::map<HWND, bool> g_paintValidated;

// 檔案 I/O：guest handle -> FILE*
static std::map<uint16_t, FILE*> g_files;
static uint16_t GuestFile(FILE* f) {
    if (!f) return 0xFFFF;
    // DOS/Win16 HFILE 小號語意（第十八輪 Leonardo）：Actor 把
    // handle 存 byte，0x102 被截成 2 寫入失敗。發最低可用
    // 小號（>=5、重用已關閉），與真 DOS 一致
    for (uint16_t g = 5; g < 255; ++g) {
        if (!g_files.count(g)) {
            g_files[g] = f;
            return g;
        }
    }
    uint16_t g = g_nextHandle++;
    g_files[g] = f;
    return g;
}

// 資源 handle（FindResource/LoadResource）
static std::map<uint16_t, const NeResource*> g_resHandles;

// ---------------------------------------------------------------------------
// Win3.1 風格視窗框
// 作法：宿主 frame 視窗（WS_POPUP，自繪標題列/按鈕/邊框）包住 guest 子視窗。
// 不依賴作業系統 non-client area，Win11 與 Wine 下外觀一致。
// ---------------------------------------------------------------------------
static const int FRAME_BORDER = 4;
static const int FRAME_CAPTION = 18;
static const int FRAME_BTN = 16;

struct FrameInfo {
    HWND child = nullptr;
    DWORD guestStyle = 0;
    bool active = true;
    uint16_t menu = 0;   // guest menu handle（0=無選單列）
    // 虛擬顯示狀態（第十三輪）：最大化=800x600、最小化=桌面圖示窗，
    // 不用宿主螢幕尺寸，否則 guest 以 1280x900 排版（Castle）
    bool zoomed = false;
    bool iconic = false;
    RECT restoreRect{};
    bool hasRestore = false;
};
static std::map<HWND, FrameInfo> g_frames;       // frame -> info
static std::map<HWND, HWND> g_childToFrame;      // guest child -> frame
static bool FrameZoomed(HWND f) {
    auto it = g_frames.find(f);
    return it != g_frames.end() && it->second.zoomed;
}
static bool FrameIconic(HWND f) {
    auto it = g_frames.find(f);
    return it != g_frames.end() && it->second.iconic;
}

// 第十五輪：frame border 依 guest style 分級（Win3.1 metrics）：
// WS_THICKFRAME=SM_CXFRAME 4、WS_DLGFRAME=SM_CXDLGFRAME 3、
// 其餘 caption 視窗=SM_CXBORDER 1。舊碼固定 4，CA style
// （無 thickframe，如 MISSILE/POKER/microman）client 被吃掉
// 每邊 3px，底部狀態列/牌面裁切。
static int FrameBorderForStyle(DWORD style) {
    if (style & WS_THICKFRAME) return FRAME_BORDER;
    if (style & WS_DLGFRAME) return 3;
    return 1;
}
static int FrameBorder(HWND f) {
    auto it = g_frames.find(f);
    if (it == g_frames.end()) return FRAME_BORDER;
    if (it->second.zoomed) return 0;
    return FrameBorderForStyle(it->second.guestStyle);
}

static void DrawFrameButton(HDC dc, RECT rc, int kind) {
    // kind: 0 系統選單方塊, 1 最小化▼, 2 最大化▲, 3 還原
    HBRUSH face = CreateSolidBrush(RGB(192, 192, 192));
    FillRect(dc, &rc, face);
    DeleteObject(face);
    HPEN white = CreatePen(PS_SOLID, 1, RGB(255, 255, 255));
    HPEN dark = CreatePen(PS_SOLID, 1, RGB(0, 0, 0));
    HPEN gray = CreatePen(PS_SOLID, 1, RGB(128, 128, 128));
    HGDIOBJ op = SelectObject(dc, white);
    MoveToEx(dc, rc.left, rc.bottom - 1, nullptr);
    LineTo(dc, rc.left, rc.top);
    LineTo(dc, rc.right - 1, rc.top);
    SelectObject(dc, dark);
    MoveToEx(dc, rc.right - 1, rc.top, nullptr);
    LineTo(dc, rc.right - 1, rc.bottom - 1);
    LineTo(dc, rc.left, rc.bottom - 1);
    SelectObject(dc, gray);
    MoveToEx(dc, rc.right - 2, rc.top + 1, nullptr);
    LineTo(dc, rc.right - 2, rc.bottom - 2);
    LineTo(dc, rc.left + 1, rc.bottom - 2);
    SelectObject(dc, op);
    DeleteObject(white); DeleteObject(dark); DeleteObject(gray);

    int cx = (rc.left + rc.right) / 2;
    int cy = (rc.top + rc.bottom) / 2;
    HBRUSH black = CreateSolidBrush(RGB(0, 0, 0));
    HGDIOBJ ob = SelectObject(dc, black);
    HPEN bp = CreatePen(PS_SOLID, 1, RGB(0, 0, 0));
    op = SelectObject(dc, bp);
    if (kind == 0) {
        RECT bar{cx - 6, cy - 2, cx + 6, cy + 2};  // Win3.1 粗橫槓
        FillRect(dc, &bar, black);
    } else if (kind == 1) {  // ▼
        POINT pts[3] = {{cx - 6, cy - 4}, {cx + 6, cy - 4}, {cx, cy + 5}};
        Polygon(dc, pts, 3);
    } else if (kind == 2) {  // ▲
        POINT pts[3] = {{cx - 6, cy + 4}, {cx + 6, cy + 4}, {cx, cy - 5}};
        Polygon(dc, pts, 3);
    } else {  // 還原：上下雙三角
        POINT up[3] = {{cx - 5, cy - 1}, {cx + 5, cy - 1}, {cx, cy - 7}};
        POINT dn[3] = {{cx - 5, cy + 1}, {cx + 5, cy + 1}, {cx, cy + 7}};
        Polygon(dc, up, 3);
        Polygon(dc, dn, 3);
    }
    SelectObject(dc, ob);
    SelectObject(dc, op);
    DeleteObject(black);
    DeleteObject(bp);
}

static const int FRAME_MENU = 18;
// 選單列項目矩形（frame client 座標）
static std::vector<std::pair<RECT, int>> MenuBarRects(HWND frame) {
    std::vector<std::pair<RECT, int>> out;
    auto it = g_frames.find(frame);
    if (it == g_frames.end() || !it->second.menu) return out;
    auto mit = g_menus.find(it->second.menu);
    if (mit == g_menus.end()) return out;
    int b = FrameBorder(frame);
    int x = b + 4;
    int y = b + FRAME_CAPTION;
    HDC dc = GetDC(frame);
    HFONT font = CreateFontW(-13, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
                             DEFAULT_CHARSET, OUT_DEFAULT_PRECIS,
                             CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY,
                             DEFAULT_PITCH | FF_DONTCARE,
                             L"Microsoft JhengHei UI");
    HGDIOBJ of = SelectObject(dc, font);
    for (int i = 0; i < (int)mit->second.items.size(); ++i) {
        auto& item = mit->second.items[i];
        if (item.flags & MF_SEPARATOR) continue;
        std::wstring txt = item.text;
        bool rightAlign = !txt.empty() && txt[0] == L'\b';
        if (rightAlign) txt.erase(0, 1);
        RECT rc{0, 0, 0, 0};
        DrawTextW(dc, txt.c_str(), -1, &rc,
                  DT_CALCRECT | DT_SINGLELINE);
        int w = rc.right + 16;
        int ix = x;
        if (rightAlign) {  // \b 右對齊（Help 選單）
            RECT frc; GetClientRect(frame, &frc);
            ix = frc.right - b - w;
        } else x += w;
        out.push_back({{ix, y, ix + w, y + FRAME_MENU}, i});
    }
    SelectObject(dc, of);
    DeleteObject(font);
    ReleaseDC(frame, dc);
    return out;
}
static int FrameMenuHeight(HWND frame) {
    auto it = g_frames.find(frame);
    return (it != g_frames.end() && it->second.menu) ? FRAME_MENU : 0;
}

static void PaintWin31Frame(HWND frame, HDC dc) {
    RECT rc; GetClientRect(frame, &rc);
    if (FrameIconic(frame)) {
        // 桌面圖示：灰底＋底部標題，guest 子視窗在其上自繪
        HBRUSH bg = CreateSolidBrush(RGB(192, 192, 192));
        FillRect(dc, &rc, bg);
        DeleteObject(bg);
        wchar_t title[256] = {};
        GetWindowTextW(frame, title, 256);
        if (!title[0]) {
            auto it0 = g_frames.find(frame);
            if (it0 != g_frames.end() && it0->second.child)
                GetWindowTextW(it0->second.child, title, 256);
        }
        SetBkMode(dc, TRANSPARENT);
        SetTextColor(dc, RGB(0, 0, 0));
        RECT tr{0, rc.bottom - 18, rc.right, rc.bottom};
        DrawTextW(dc, title, -1, &tr,
                  DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
        return;
    }
    int w = rc.right, h = rc.bottom;
    bool zoomed = FrameZoomed(frame);
    int b = FrameBorder(frame);
    auto it = g_frames.find(frame);
    DWORD style = it == g_frames.end() ? WS_OVERLAPPEDWINDOW : it->second.guestStyle;
    bool active = it == g_frames.end() ? true : it->second.active;
    // 邊框
    HBRUSH grayBrush = CreateSolidBrush(RGB(192, 192, 192));
    HBRUSH blackBrush = CreateSolidBrush(RGB(0, 0, 0));
    RECT full{0, 0, w, h};
    FrameRect(dc, &full, grayBrush);
    RECT inner{1, 1, w - 1, h - 1};
    FrameRect(dc, &inner, blackBrush);
    if (b > 2) {
        RECT inner2{2, 2, w - 2, h - 2};
        FrameRect(dc, &inner2, grayBrush);
        RECT inner3{b - 1, b - 1, w - b + 1, h - b + 1};
        FrameRect(dc, &inner3, blackBrush);
    }
    DeleteObject(grayBrush);
    DeleteObject(blackBrush);
    // 標題列
    RECT cap{b, b, w - b, b + FRAME_CAPTION};
    HBRUSH capBrush = CreateSolidBrush(active ? RGB(0, 0, 128)
                                              : RGB(128, 128, 128));
    FillRect(dc, &cap, capBrush);
    DeleteObject(capBrush);
    int by = b + (FRAME_CAPTION - FRAME_BTN) / 2;
    RECT sysBtn{b + 3, by, b + 3 + FRAME_BTN, by + FRAME_BTN};
    DrawFrameButton(dc, sysBtn, 0);
    // guest 類別圖示顯示在系統選單方塊上（第三輪）
    if (it != g_frames.end()) {
        auto wcit = g_windowClass.find(it->second.child);
        if (wcit != g_windowClass.end() && wcit->second->icon &&
            g_icons.count(wcit->second->icon)) {
            DrawIconEx(dc, sysBtn.left + 3, sysBtn.top + 3,
                       g_icons[wcit->second->icon], 16, 16, 0, nullptr,
                       DI_NORMAL);
        }
    }
    int rx = w - b - 3;
    if (style & WS_MAXIMIZEBOX) {
        RECT maxBtn{rx - FRAME_BTN, by, rx, by + FRAME_BTN};
        DrawFrameButton(dc, maxBtn, zoomed ? 3 : 2);
        rx -= FRAME_BTN + 2;
    }
    if (style & WS_MINIMIZEBOX) {
        RECT minBtn{rx - FRAME_BTN, by, rx, by + FRAME_BTN};
        DrawFrameButton(dc, minBtn, 1);
    }
    wchar_t title[256] = {};
    GetWindowTextW(frame, title, 256);
    HFONT font = CreateFontW(-13, 0, 0, 0, FW_BOLD, FALSE, FALSE, FALSE,
                             DEFAULT_CHARSET, OUT_DEFAULT_PRECIS,
                             CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY,
                             DEFAULT_PITCH | FF_DONTCARE,
                             L"Microsoft JhengHei UI");
    HGDIOBJ of = SelectObject(dc, font);
    SetBkMode(dc, TRANSPARENT);
    SetTextColor(dc, RGB(255, 255, 255));
    RECT tr = cap;
    tr.left += FRAME_BTN + 8;
    tr.right -= FRAME_BTN * 2 + 8;
    DrawTextW(dc, title, -1, &tr, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    SelectObject(dc, of);
    DeleteObject(font);
    // Win3.1 選單列：灰底黑字，標題列下方
    if (FrameMenuHeight(frame)) {
        RECT bar{b, b + FRAME_CAPTION, w - b, b + FRAME_CAPTION + FRAME_MENU};
        HBRUSH menuBrush = CreateSolidBrush(RGB(192, 192, 192));
        FillRect(dc, &bar, menuBrush);
        DeleteObject(menuBrush);
        HFONT mfont = CreateFontW(-13, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
                                  DEFAULT_CHARSET, OUT_DEFAULT_PRECIS,
                                  CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY,
                                  DEFAULT_PITCH | FF_DONTCARE,
                                  L"Microsoft JhengHei UI");
        HGDIOBJ mof = SelectObject(dc, mfont);
        SetBkMode(dc, TRANSPARENT);
        SetTextColor(dc, RGB(0, 0, 0));
        auto mit = g_menus.find(g_frames[frame].menu);
        for (auto& pr : MenuBarRects(frame)) {
            if (mit == g_menus.end()) break;
            auto& item = mit->second.items[pr.second];
            if (item.flags & (MF_GRAYED | MF_DISABLED))
                SetTextColor(dc, RGB(128, 128, 128));
            else
                SetTextColor(dc, RGB(0, 0, 0));
            std::wstring mtxt = item.text;
            if (!mtxt.empty() && mtxt[0] == L'\b') mtxt.erase(0, 1);
            DrawTextW(dc, mtxt.c_str(), -1, &pr.first,
                      DT_CENTER | DT_VCENTER | DT_SINGLELINE);
        }
        SelectObject(dc, mof);
        DeleteObject(mfont);
    }
}

static LRESULT FrameHitTest(HWND frame, int x, int y) {
    RECT rc; GetClientRect(frame, &rc);
    int w = rc.right, h = rc.bottom;
    bool zoomed = FrameZoomed(frame);
    int b = FrameBorder(frame);
    auto it = g_frames.find(frame);
    DWORD style = it == g_frames.end() ? WS_OVERLAPPEDWINDOW : it->second.guestStyle;
    int by = b + (FRAME_CAPTION - FRAME_BTN) / 2;
    if (y >= by && y < by + FRAME_BTN) {
        if (x >= b + 3 && x < b + 3 + FRAME_BTN) return HTSYSMENU;
        int rx = w - b - 3;
        if ((style & WS_MAXIMIZEBOX) && x >= rx - FRAME_BTN && x < rx)
            return HTMAXBUTTON;
        if (style & WS_MAXIMIZEBOX) rx -= FRAME_BTN + 2;
        if ((style & WS_MINIMIZEBOX) && x >= rx - FRAME_BTN && x < rx)
            return HTMINBUTTON;
    }
    if (!zoomed && (style & WS_THICKFRAME)) {
        bool l = x < b, r = x >= w - b, t = y < b, bo = y >= h - b;
        if (t && l) return HTTOPLEFT;
        if (t && r) return HTTOPRIGHT;
        if (bo && l) return HTBOTTOMLEFT;
        if (bo && r) return HTBOTTOMRIGHT;
        if (l) return HTLEFT;
        if (r) return HTRIGHT;
        if (t) return HTTOP;
        if (bo) return HTBOTTOM;
    }
    if (y >= b && y < b + FRAME_CAPTION) return HTCAPTION;
    return HTCLIENT;
}

static std::map<uint16_t, HWND> g_sysMenus;  // guest menu -> 宿主視窗
static void ShowSysMenu(HWND frame, int x, int y) {
    // guest 自訂系統選單（第十八輪 BailOut/Worm/WinPong）：
    // GetSystemMenu 後 Append/Remove 的項目是桌面型程式主介面，
    // 直接顯示 guest menu 本體（已含標準項），非標準 cmd 以
    // WM_SYSCOMMAND 送 guest
    auto fit0 = g_frames.find(frame);
    if (fit0 != g_frames.end() && fit0->second.child) {
        for (auto& kv : g_sysMenus) {
            if (kv.second == fit0->second.child) {
                HMENU gm = BuildHostMenu(kv.first);
                SetForegroundWindow(frame);
                int cmd = TrackPopupMenu(gm, TPM_RETURNCMD | TPM_LEFTALIGN,
                                         x, y, 0, frame, nullptr);
                DestroyMenu(gm);
                if (!cmd) return;
                if ((cmd & 0xFFF0) >= 0xF000)
                    PostMessageW(frame, WM_SYSCOMMAND, cmd, 0);
                else
                    SendMessageW(fit0->second.child, WM_SYSCOMMAND, cmd, 0);
                return;
            }
        }
    }
    HMENU menu = CreatePopupMenu();
    bool zoomed = FrameZoomed(frame);
    bool iconic = FrameIconic(frame);
    AppendMenuW(menu, MF_STRING | (zoomed || iconic ? 0 : MF_GRAYED),
                SC_RESTORE, L"還原(&R)");
    AppendMenuW(menu, MF_STRING | (zoomed ? MF_GRAYED : 0), SC_MOVE, L"移動(&M)");
    AppendMenuW(menu, MF_STRING | (zoomed ? MF_GRAYED : 0), SC_SIZE, L"大小(&S)");
    AppendMenuW(menu, MF_STRING | (iconic ? MF_GRAYED : 0),
                SC_MINIMIZE, L"最小化(&N)");
    AppendMenuW(menu, MF_STRING | (zoomed ? MF_GRAYED : 0),
                SC_MAXIMIZE, L"最大化(&X)");
    AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(menu, MF_STRING, SC_CLOSE, L"關閉(&C)\tAlt+F4");
    SetForegroundWindow(frame);
    int cmd = TrackPopupMenu(menu, TPM_RETURNCMD | TPM_LEFTALIGN,
                             x, y, 0, frame, nullptr);
    DestroyMenu(menu);
    if (cmd) PostMessageW(frame, WM_SYSCOMMAND, cmd, 0);
}

static void LayoutFrameChild(HWND frame) {
    auto it = g_frames.find(frame);
    if (it == g_frames.end() || !it->second.child) return;
    RECT rc; GetClientRect(frame, &rc);
    if (it->second.iconic) {
        // iconic：guest 子視窗填滿圖示區（底部 18px 標題列屬 frame，
        // 雙擊還原），WM_PAINT 自繪圖示（WINEYES）
        MoveWindow(it->second.child, 0, 0, rc.right,
                   std::max(0, (int)rc.bottom - 18), TRUE);
        return;
    }
    int b = FrameBorder(frame);
    int mh = FrameMenuHeight(frame);
    MoveWindow(it->second.child, b, b + FRAME_CAPTION + mh,
               std::max(0, (int)rc.right - 2 * b),
               std::max(0, (int)rc.bottom - 2 * b - FRAME_CAPTION - mh), TRUE);
}

// 虛擬顯示 ShowWindow：最大化 800x600、最小化圖示窗、還原原矩形。
// 回傳先前可見狀態（ShowWindow 語意近似）。
// iconic 預設繪圖（第十八輪 BailOut/Worm）：guest 把 paint 交給
// DefWindowProc/CallWindowProc(DefWindowProc thunk) 時畫 class icon
static std::set<HWND> g_iconicDefaultPaint;
static bool PaintIconicDefault(HWND h, uint16_t msg) {
    if (msg != WM_PAINT && msg != WM_PAINTICON) return false;
    Logf("[FRAME] PaintIconicDefault msg=%04X\n", msg);
    auto fit = g_childToFrame.find(h);
    if (fit == g_childToFrame.end() || !FrameIconic(fit->second))
        return false;
    // GetDC 而非 BeginPaint：guest 可能已 BeginPaint 再呼叫
    // DefWindowProc，巢狀 BeginPaint clip 為空畫不出圖示
    HDC dc = GetDC(h);
    RECT rc; GetClientRect(h, &rc);
    HBRUSH face = CreateSolidBrush(RGB(192, 192, 192));
    FillRect(dc, &rc, face);
    DeleteObject(face);
    HICON icon = nullptr;
    auto cit = g_windowClass.find(h);
    if (cit != g_windowClass.end() && cit->second->icon)
        icon = g_icons[cit->second->icon];
    if (!icon) icon = LoadIconW(nullptr, IDI_APPLICATION);
    DrawIconEx(dc, std::max(0L, (rc.right - 32) / 2),
               std::max(0L, (rc.bottom - 32) / 2), icon, 32, 32,
               0, nullptr, DI_NORMAL);
    ReleaseDC(h, dc);
    ValidateRect(h, nullptr);
    g_iconicDefaultPaint.insert(h);
    return true;
}
static BOOL FrameShowWindow(HWND frame, int cmd) {
    auto it = g_frames.find(frame);
    if (it == g_frames.end()) return ShowWindow(frame, cmd);
    FrameInfo& fi = it->second;
    BOOL wasVisible = IsWindowVisible(frame);
    if (cmd == SW_MAXIMIZE || cmd == 3 /*SW_SHOWMAXIMIZED*/) {
        if (!fi.zoomed && !fi.iconic) {
            GetWindowRect(frame, &fi.restoreRect);
            fi.hasRestore = true;
        }
        fi.zoomed = true;
        fi.iconic = false;
        ShowWindow(frame, SW_SHOW);
        MoveWindow(frame, 0, 0, 800, 600, TRUE);
        LayoutFrameChild(frame);
        InvalidateRect(frame, nullptr, FALSE);
        if (fi.child) InvalidateRect(fi.child, nullptr, FALSE);
        Logf("[FRAME] 虛擬最大化 800x600\n");
        return wasVisible;
    }
    if (cmd == SW_MINIMIZE || cmd == SW_SHOWMINIMIZED ||
        cmd == SW_SHOWMINNOACTIVE) {
        if (!fi.iconic && !fi.zoomed) {
            GetWindowRect(frame, &fi.restoreRect);
            fi.hasRestore = true;
        }
        fi.iconic = true;
        fi.zoomed = false;
        int hostH = GetSystemMetrics(SM_CYSCREEN);
        ShowWindow(frame, SW_SHOW);
        MoveWindow(frame, 0, std::max(0, hostH - 72), 160, 64, TRUE);
        LayoutFrameChild(frame);
        InvalidateRect(frame, nullptr, FALSE);
        if (fi.child) InvalidateRect(fi.child, nullptr, FALSE);
        Logf("[FRAME] 虛擬最小化圖示窗 160x64（iconic paint）\n");
        return wasVisible;
    }
    if (cmd == SW_RESTORE || cmd == SW_SHOWNORMAL ||
        cmd == SW_SHOW || cmd == SW_SHOWNA || cmd == SW_SHOWNOACTIVATE) {
        if (fi.iconic || fi.zoomed) {
            fi.iconic = false;
            fi.zoomed = false;
            ShowWindow(frame, SW_SHOW);
            if (fi.hasRestore)
                MoveWindow(frame, fi.restoreRect.left, fi.restoreRect.top,
                           fi.restoreRect.right - fi.restoreRect.left,
                           fi.restoreRect.bottom - fi.restoreRect.top, TRUE);
            LayoutFrameChild(frame);
            InvalidateRect(frame, nullptr, FALSE);
            if (fi.child) InvalidateRect(fi.child, nullptr, FALSE);
            Logf("[FRAME] 還原視窗矩形\n");
            return wasVisible;
        }
        return ShowWindow(frame, cmd == SW_RESTORE ? SW_SHOWNORMAL : cmd);
    }
    return ShowWindow(frame, cmd);
}

static LRESULT CALLBACK FrameWndProc(HWND frame, UINT msg, WPARAM wp, LPARAM lp) {
    if (msg == WM_DROPFILES) {
        // 拖放到 Win3.1 框：轉送 guest 子視窗
        auto it = g_frames.find(frame);
        if (it != g_frames.end() && it->second.child)
            return SendMessageW(it->second.child, WM_DROPFILES, wp, lp);
        DragFinish((HDROP)wp);
        return 0;
    }
    switch (msg) {
        case WM_PAINT: {
            PAINTSTRUCT ps;
            HDC dc = BeginPaint(frame, &ps);
            PaintWin31Frame(frame, dc);
            EndPaint(frame, &ps);
            return 0;
        }
        case WM_ERASEBKGND: {
            PaintWin31Frame(frame, (HDC)wp);
            return 1;
        }
        case WM_ACTIVATE: {
            auto it = g_frames.find(frame);
            if (it != g_frames.end()) {
                it->second.active = LOWORD(wp) != WA_INACTIVE;
                if (it->second.child) {
                    // 第十五輪：WM_ACTIVATE 只送 top-level frame，
                    // guest 以為自己是 top-level（WINSKI fActive
                    // 永遠 0、遊戲 tick 不跑），轉送給 guest 子視窗
                    SendMessageW(it->second.child, WM_ACTIVATE, wp, lp);
                    if (it->second.active)
                        SetFocus(it->second.child);
                }
            }
            InvalidateRect(frame, nullptr, FALSE);
            return 0;
        }
        case WM_SIZE:
            LayoutFrameChild(frame);
            InvalidateRect(frame, nullptr, FALSE);
            return 0;
        case WM_SETTEXT: {
            LRESULT r = DefWindowProcW(frame, msg, wp, lp);
            InvalidateRect(frame, nullptr, FALSE);
            return r;
        }
        case WM_LBUTTONDOWN: {
            int x = GET_X_LPARAM(lp), y = GET_Y_LPARAM(lp);
            {
                auto fit0 = g_frames.find(frame);
                if (fit0 != g_frames.end() && fit0->second.child)
                    SetFocus(fit0->second.child);
            }
            // 選單列點擊
            if (FrameMenuHeight(frame)) {
                for (auto& pr : MenuBarRects(frame)) {
                    POINT pt{x, y};
                    if (!PtInRect(&pr.first, pt)) continue;
                    auto fit = g_frames.find(frame);
                    auto mit = g_menus.find(fit->second.menu);
                    if (mit == g_menus.end()) return 0;
                    auto& item = mit->second.items[pr.second];
                    if (item.flags & (MF_GRAYED | MF_DISABLED)) return 0;
                    POINT sp{pr.first.left, pr.first.bottom};
                    ClientToScreen(frame, &sp);
                    if (item.flags & MF_POPUP) {
                        HMENU hm = BuildHostMenu(item.submenu);
                        SetForegroundWindow(frame);
                        int cmd = TrackPopupMenu(
                            hm, TPM_RETURNCMD | TPM_LEFTALIGN,
                            sp.x, sp.y, 0, frame, nullptr);
                        DestroyMenu(hm);
                        if (cmd && fit->second.child)
                            PostMessageW(fit->second.child, WM_COMMAND,
                                         cmd, 0);
                    } else if (fit->second.child) {
                        PostMessageW(fit->second.child, WM_COMMAND,
                                     item.id, 0);
                    }
                    return 0;
                }
            }
            LRESULT hit = FrameHitTest(frame, x, y);
            POINT pt{x, y};
            ClientToScreen(frame, &pt);
            if (hit == HTSYSMENU) {
                RECT wr; GetWindowRect(frame, &wr);
                int b = FrameBorder(frame);
                ShowSysMenu(frame, wr.left + b, wr.top + b + FRAME_CAPTION);
            } else if (hit == HTMINBUTTON) {
                FrameShowWindow(frame, SW_MINIMIZE);
            } else if (hit == HTMAXBUTTON) {
                FrameShowWindow(frame, FrameZoomed(frame) ? SW_RESTORE : SW_MAXIMIZE);
            } else if (hit == HTCAPTION || (hit >= HTLEFT && hit <= HTBOTTOMRIGHT)) {
                // 交給系統做拖曳移動/縮放
                ReleaseCapture();
                DefWindowProcW(frame, WM_NCLBUTTONDOWN, hit,
                               MAKELPARAM(pt.x, pt.y));
            }
            return 0;
        }
        case WM_LBUTTONDBLCLK: {
            LRESULT hit = FrameHitTest(frame, GET_X_LPARAM(lp), GET_Y_LPARAM(lp));
            if (hit == HTCAPTION)
                FrameShowWindow(frame, FrameZoomed(frame) ? SW_RESTORE : SW_MAXIMIZE);
            else if (FrameIconic(frame))
                FrameShowWindow(frame, SW_RESTORE);
            else if (hit == HTSYSMENU)
                PostMessageW(frame, WM_CLOSE, 0, 0);
            return 0;
        }
        case WM_RBUTTONDOWN: {
            LRESULT hit = FrameHitTest(frame, GET_X_LPARAM(lp), GET_Y_LPARAM(lp));
            if (hit == HTCAPTION) {
                POINT pt{GET_X_LPARAM(lp), GET_Y_LPARAM(lp)};
                ClientToScreen(frame, &pt);
                ShowSysMenu(frame, pt.x, pt.y);
            }
            return 0;
        }
        case WM_SYSCOMMAND:
            if ((wp & 0xFFF0) == SC_CLOSE) {
                PostMessageW(frame, WM_CLOSE, 0, 0);
                return 0;
            }
            if ((wp & 0xFFF0) == SC_MINIMIZE) {
                FrameShowWindow(frame, SW_MINIMIZE);
                return 0;
            }
            if ((wp & 0xFFF0) == SC_MAXIMIZE) {
                FrameShowWindow(frame, SW_MAXIMIZE);
                return 0;
            }
            if ((wp & 0xFFF0) == SC_RESTORE) {
                FrameShowWindow(frame, SW_RESTORE);
                return 0;
            }
            return DefWindowProcW(frame, msg, wp, lp);
        case WM_CLOSE: {
            auto it = g_frames.find(frame);
            if (it != g_frames.end() && it->second.child)
                DestroyWindow(it->second.child);  // 觸發 guest WM_DESTROY
            DestroyWindow(frame);
            return 0;
        }
        case WM_DESTROY: {
            auto it = g_frames.find(frame);
            if (it != g_frames.end()) {
                g_childToFrame.erase(it->second.child);
                g_frames.erase(it);
            }
            return 0;
        }
    }
    return DefWindowProcW(frame, msg, wp, lp);
}


// ---------------------------------------------------------------------------
// 第四輪狀態：計時器回呼 / WindowLong / FindReplace / DDE / 列印
// ---------------------------------------------------------------------------
struct GuestTimer {
    uint16_t procSel = 0, procOff = 0;
    HWND hwnd = nullptr;
    uint16_t guestId = 0;
};
static std::map<UINT_PTR, GuestTimer> g_guestTimers;
static UINT_PTR g_nextTimerId = 0x7000;
static void CALLBACK HostTimerProc(HWND hwnd, UINT, UINT_PTR id, DWORD time) {
    auto it = g_guestTimers.find(id);
    if (it == g_guestTimers.end()) return;
    GuestTimer t = it->second;
    // TimerProc(hwnd, WM_TIMER, idEvent, dwTime) Pascal
    CallGuest(t.procSel, t.procOff,
              {GuestHwnd(hwnd ? hwnd : t.hwnd), (uint16_t)WM_TIMER,
               t.guestId, (uint16_t)(time >> 16), (uint16_t)(time & 0xFFFF)});
}
// SetWindowLong(GWL_WNDPROC) 覆寫的 guest 程序（前方 extern 宣告）
std::map<HWND, std::pair<uint16_t, uint16_t>> g_wndProcOverride;
static std::map<HWND, std::map<int, uint32_t>> g_windowLongs;
// FindText/ReplaceText：host FINDREPLACE 與 guest 結構同步
static UINT g_findMsg = 0;  // RegisterWindowMessage(FINDMSGSTRING)
static wchar_t g_findBuf[256] = {};
static wchar_t g_replaceBuf[256] = {};
static FINDREPLACEW g_hostFr{};
static uint16_t g_frGuestSel = 0, g_frGuestOff = 0;
static bool g_frActive = false;
// 列印：模擬印表機 DC（無真印表機時 StartDoc 呼叫鏈驗證用）
static std::map<uint16_t, bool> g_dcPrinterSim;
static std::map<uint16_t, std::pair<uint16_t, uint16_t>> g_abortProcs;
static std::map<HDC, uint16_t> g_dcPalette;


// ---------------------------------------------------------------------------
// 第五輪狀態：MDI / hook / 拖放 / 音效 / SHELL
// ---------------------------------------------------------------------------
// MDI：MDICLIENT 宿主視窗 + MDI 子視窗（宿主子視窗，guest class proc 回呼）
static std::wstring HostClassName(const std::wstring& wcls);
static void EnsureHostClass(const std::wstring& wcls);
struct MdiClientInfo {
    HWND frame = nullptr;              // guest frame 視窗（宿主 child）
    std::vector<HWND> children;
    HWND active = nullptr;
    uint16_t firstChildId = 0xFF00;    // CLIENTCREATESTRUCT.idFirstChild
};
static std::map<HWND, MdiClientInfo> g_mdiClients;    // client -> info
static std::map<HWND, HWND> g_mdiChildClient;         // MDI child -> client
static std::map<HWND, HWND> g_mdiFrameClient;         // guest frame -> client

static void MdiActivate(HWND client, HWND child) {
    auto it = g_mdiClients.find(client);
    if (it == g_mdiClients.end() || !child) return;
    HWND prev = it->second.active;
    if (prev == child) {  // 已啟用：避免 WM_CHILDACTIVATE 遞迴
        SetWindowPos(child, HWND_TOP, 0, 0, 0, 0,
                     SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
        return;
    }
    it->second.active = child;
    Logf("[MDI] activate child=%04X prev=%04X\n", GuestHwnd(child),
         GuestHwnd(prev));
    SetWindowPos(child, HWND_TOP, 0, 0, 0, 0,
                 SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
    SetFocus(child);
    // WM_MDIACTIVATE 送給新舊子視窗（Win16: wParam=deactivate,
    // lParam=activate），直接回呼 guest 程序
    for (HWND target : {prev, child}) {
        if (!target) continue;
        auto cit = g_windowClass.find(target);
        if (cit == g_windowClass.end() || !cit->second->wndProcSel) continue;
        CallGuest(cit->second->wndProcSel, cit->second->wndProcOff,
                  {GuestHwnd(target), (uint16_t)WM_MDIACTIVATE,
                   GuestHwnd(prev), 0, GuestHwnd(child)});
        if (target == child)
            CallGuest(cit->second->wndProcSel, cit->second->wndProcOff,
                      {GuestHwnd(target), (uint16_t)WM_CHILDACTIVATE,
                       0, 0, 0});
    }
    InvalidateRect(client, nullptr, TRUE);
}

static HWND MdiCreateChild(HWND client, const std::wstring& cls,
                           const std::wstring& title, DWORD style,
                           int x, int y, int w, int h, uint32_t param) {
    auto it = g_mdiClients.find(client);
    if (it == g_mdiClients.end()) return nullptr;
    RECT rc; GetClientRect(client, &rc);
    int n = (int)it->second.children.size();
    if (x == (int)(int16_t)0x8000 || w == (int)(int16_t)0x8000) {
        x = 16 + n * 28; y = 16 + n * 28;
        w = std::max(160, (int)rc.right - 120);
        h = std::max(120, (int)rc.bottom - 100);
    }
    DWORD hostStyle = WS_CHILD | WS_VISIBLE | WS_CLIPCHILDREN |
                      WS_CAPTION | WS_SYSMENU | WS_THICKFRAME |
                      WS_MINIMIZEBOX | WS_MAXIMIZEBOX | WS_CLIPSIBLINGS;
    if (style & WS_HSCROLL) hostStyle |= WS_HSCROLL;
    if (style & WS_VSCROLL) hostStyle |= WS_VSCROLL;
    GuestClass* gc = nullptr;
    auto git = g_classes.find(cls);
    if (git != g_classes.end()) gc = &git->second;
    EnsureHostClass(cls);
    HWND child = CreateWindowExW(0, HostClassName(cls).c_str(),
                                 title.c_str(), hostStyle, x, y, w, h,
                                 client, nullptr, g_inst, gc);
    if (!child) {
        Logf("[MDI] MdiCreateChild 失敗 err=%lu\n", GetLastError());
        return nullptr;
    }
    if (gc) g_windowClass[child] = gc;
    uint16_t guest = GuestHwnd(child);
    it->second.children.push_back(child);
    g_mdiChildClient[child] = client;
    if (gc && gc->wndProcSel) {
        // 走完整 WM_NCCREATE/WM_CREATE（MFC hook 附著 this，
        // MDICREATESTRUCT.lParam 為 lpCreateParams）
        SendWmCreate(gc->wndProcSel, gc->wndProcOff, guest, style,
                     x, y, w, h, GuestHwnd(client), 0, param,
                     cls, title, child);
    }
    ShowWindow(child, SW_SHOW);
    MdiActivate(client, child);
    return child;
}

static void MdiDestroyChild(HWND client, HWND child) {
    auto it = g_mdiClients.find(client);
    if (it == g_mdiClients.end() || !child) return;
    auto& kids = it->second.children;
    kids.erase(std::remove(kids.begin(), kids.end(), child), kids.end());
    g_mdiChildClient.erase(child);
    bool wasActive = it->second.active == child;
    if (wasActive) it->second.active = nullptr;
    DestroyWindow(child);
    if (wasActive && !kids.empty()) MdiActivate(client, kids.back());
    InvalidateRect(client, nullptr, TRUE);
}

static void MdiCascade(HWND client) {
    auto it = g_mdiClients.find(client);
    if (it == g_mdiClients.end()) return;
    RECT rc; GetClientRect(client, &rc);
    int i = 0;
    for (HWND child : it->second.children) {
        if (IsIconic(child)) continue;
        MoveWindow(child, 8 + i * 28, 8 + i * 28,
                   std::max(160, (int)rc.right - 120),
                   std::max(120, (int)rc.bottom - 100), TRUE);
        SetWindowPos(child, HWND_TOP, 0, 0, 0, 0,
                     SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
        ++i;
    }
    if (it->second.active) MdiActivate(client, it->second.active);
}

static void MdiTile(HWND client, bool vertical) {
    auto it = g_mdiClients.find(client);
    if (it == g_mdiClients.end() || it->second.children.empty()) return;
    RECT rc; GetClientRect(client, &rc);
    int n = 0;
    for (HWND child : it->second.children)
        if (!IsIconic(child)) ++n;
    if (!n) return;
    int i = 0;
    for (HWND child : it->second.children) {
        if (IsIconic(child)) continue;
        if (vertical)
            MoveWindow(child, (int)rc.right * i / n, 0,
                       (int)rc.right / n, rc.bottom, TRUE);
        else
            MoveWindow(child, 0, (int)rc.bottom * i / n,
                       rc.right, (int)rc.bottom / n, TRUE);
        ++i;
    }
}

// hook：WH_KEYBOARD / WH_MOUSE 回呼 guest 程序
struct GuestHook {
    int type = 0;
    uint16_t procSel = 0, procOff = 0;
    HHOOK host = nullptr;
    uint16_t structSel = 0;  // WH_MOUSE 的 MOUSEHOOKSTRUCT16 guest 記憶體
};
static std::map<uint16_t, GuestHook> g_hooks;
static uint16_t g_nextHookId = 0x600;

static LRESULT CALLBACK GuestKeyboardHookProc(int code, WPARAM wp,
                                              LPARAM lp) {
    for (auto& kv : g_hooks) {
        if (kv.second.type != WH_KEYBOARD) continue;
        uint32_t ret = CallGuest(
            kv.second.procSel, kv.second.procOff,
            {(uint16_t)code, (uint16_t)wp, (uint16_t)((uint32_t)lp >> 16),
             (uint16_t)lp});
        if ((int16_t)(ret & 0xFFFF) != 0) return 1;
    }
    return CallNextHookEx(nullptr, code, wp, lp);
}
static LRESULT CALLBACK GuestMouseHookProc(int code, WPARAM wp, LPARAM lp) {
    const MOUSEHOOKSTRUCT* ms = (const MOUSEHOOKSTRUCT*)lp;
    for (auto& kv : g_hooks) {
        if (kv.second.type != WH_MOUSE || !ms) continue;
        if (!kv.second.structSel)
            kv.second.structSel = GuestGlobalAlloc(0, 16);
        uint16_t sel = kv.second.structSel;
        // MOUSEHOOKSTRUCT16: pt(4), hwnd, wHitTestCode, dwExtraInfo(4)
        g_mem.Write16(sel, 0, (uint16_t)ms->pt.x);
        g_mem.Write16(sel, 2, (uint16_t)ms->pt.y);
        g_mem.Write16(sel, 4, GuestHwnd(ms->hwnd));
        g_mem.Write16(sel, 6, (uint16_t)ms->wHitTestCode);
        g_mem.Write32(sel, 8, (uint32_t)ms->dwExtraInfo);
        uint32_t ret = CallGuest(kv.second.procSel, kv.second.procOff,
                                 {(uint16_t)code, (uint16_t)wp, sel, 0});
        if ((int16_t)(ret & 0xFFFF) != 0) return 1;
    }
    return CallNextHookEx(nullptr, code, wp, lp);
}

// 拖放：宿主 WM_DROPFILES 轉 guest handle + WM_DROPFILES 回呼
static std::map<uint16_t, std::vector<std::wstring>> g_dropFiles;
static std::map<HWND, bool> g_dragAccept;
static uint16_t g_nextDropId = 0x700;

// 音效：waveOut handle 對映與 MCI alias
static std::map<uint16_t, HWAVEOUT> g_waveOuts;
static std::map<std::string, MCIDEVICEID> g_mciAliases;
static std::vector<uint8_t> g_playSoundMem;  // SND_MEMORY 資料保留

// PlaySound/sndPlaySound 共用：flags 為 Win16 SND_*（與 Win32 同值）
static bool GuestPlaySound(uint16_t nameSel, uint16_t nameOff,
                           uint16_t moduleHandle, uint32_t flags) {
    const DWORD SND_ASYNC_V = 0x0001, SND_NODEFAULT_V = 0x0002,
                SND_MEMORY_V = 0x0004, SND_LOOP_V = 0x0008,
                SND_NOSTOP_V = 0x0010, SND_RESOURCE_V = 0x00040004,
                SND_ALIAS_V = 0x00010000,
                SND_PURGE_V = 0x0040;
    DWORD hostFlags = 0;
    if (flags & SND_ASYNC_V) hostFlags |= SND_ASYNC;
    if (flags & SND_NODEFAULT_V) hostFlags |= SND_NODEFAULT;
    if (flags & SND_LOOP_V) hostFlags |= SND_LOOP | SND_ASYNC;
    if (flags & SND_NOSTOP_V) hostFlags |= SND_NOSTOP;
    if (flags & SND_PURGE_V) {
        PlaySoundW(nullptr, nullptr, 0);
        return true;
    }
    if (!nameSel && !nameOff) {  // 停止播放
        PlaySoundW(nullptr, nullptr, 0);
        return true;
    }
    if (flags & SND_MEMORY_V) {
        // guest 記憶體中的 WAV：複製出來（async 時需保留）
        g_playSoundMem.clear();
        // RIFF 大小在 offset 4（+8）
        uint32_t riffSize = g_mem.Read32(nameSel, (uint16_t)(nameOff + 4));
        size_t total = std::min<size_t>(riffSize + 8, 0x10000);
        if (total < 44) total = 44;
        for (size_t i = 0; i < total; ++i)
            g_playSoundMem.push_back(
                g_mem.Read8(nameSel, (uint16_t)(nameOff + i)));
        return PlaySoundW((LPCWSTR)g_playSoundMem.data(), nullptr,
                          SND_MEMORY | hostFlags) != FALSE;
    }
    if ((flags & SND_RESOURCE_V) == SND_RESOURCE_V || moduleHandle) {
        // 資源：name 為 MAKEINTRESOURCE id 或資源名稱，找 WAVE 資源
        NeModule* owner = ModuleByHandle(moduleHandle);
        if (!owner) owner = &g_ne;
        const NeResource* res = nullptr;
        if (!nameSel) {
            for (auto& r : owner->resources)
                if ((r.type == 10 || UpperStr(r.typeName) == "WAVE") &&
                    r.id == nameOff)
                    res = &r;
        } else {
            std::string rname = UpperStr(g_mem.ReadStr(nameSel, nameOff));
            for (auto& r : owner->resources)
                if ((r.type == 10 || UpperStr(r.typeName) == "WAVE") &&
                    UpperStr(r.name) == rname)
                    res = &r;
        }
        if (!res) {
            Logf("[MM] PlaySound 找不到 WAVE 資源 id=%d\n", nameOff);
            return false;
        }
        g_playSoundMem = res->data;
        return PlaySoundW((LPCWSTR)g_playSoundMem.data(), nullptr,
                          SND_MEMORY | hostFlags) != FALSE;
    }
    std::wstring name = ToWide(g_mem.ReadStr(nameSel, nameOff));
    if (flags & SND_ALIAS_V)
        return PlaySoundW(name.c_str(), nullptr, SND_ALIAS | hostFlags) !=
               FALSE;
    // 檔名（SND_FILENAME 或預設）
    return PlaySoundW(name.c_str(), nullptr, SND_FILENAME | hostFlags) !=
           FALSE;
}

static void WriteGuestRect(uint16_t sel, uint16_t off, const RECT& rc) {
    g_mem.Write16(sel, off, (uint16_t)rc.left);
    g_mem.Write16(sel, (uint16_t)(off + 2), (uint16_t)rc.top);
    g_mem.Write16(sel, (uint16_t)(off + 4), (uint16_t)rc.right);
    g_mem.Write16(sel, (uint16_t)(off + 6), (uint16_t)rc.bottom);
}
static RECT ReadGuestRect(uint16_t sel, uint16_t off) {
    RECT rc;
    rc.left = (int16_t)g_mem.Read16(sel, off);
    rc.top = (int16_t)g_mem.Read16(sel, (uint16_t)(off + 2));
    rc.right = (int16_t)g_mem.Read16(sel, (uint16_t)(off + 4));
    rc.bottom = (int16_t)g_mem.Read16(sel, (uint16_t)(off + 6));
    return rc;
}

// guest 視窗程序：訊息回呼 guest WndProc / DlgProc
static LRESULT CALLBACK HostWndProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    uint16_t procSel = 0, procOff = 0;
    bool isDialog = false;
    auto dit = g_dialogs.find(hwnd);
    if (dit != g_dialogs.end()) {
        procSel = dit->second.procSel;
        procOff = dit->second.procOff;
        isDialog = true;
    } else {
        auto it = g_windowClass.find(hwnd);
        if (it != g_windowClass.end()) {
            procSel = it->second->wndProcSel;
            procOff = it->second->wndProcOff;
        }
    }
    auto oit = g_wndProcOverride.find(hwnd);
    if (oit != g_wndProcOverride.end() && !isDialog) {
        procSel = oit->second.first;
        procOff = oit->second.second;
    }
    // FindText/ReplaceText 通知：同步 host FINDREPLACE 回 guest 結構後回呼
    if (g_findMsg && msg == g_findMsg && g_frActive && procSel) {
        uint16_t sel = g_frGuestSel, off = g_frGuestOff;
        g_mem.Write32(sel, (uint16_t)(off + 8), g_hostFr.Flags);
        uint16_t fSel = g_mem.Read16(sel, (uint16_t)(off + 14));
        uint16_t fOff = g_mem.Read16(sel, (uint16_t)(off + 12));
        uint16_t rSel = g_mem.Read16(sel, (uint16_t)(off + 18));
        uint16_t rOff = g_mem.Read16(sel, (uint16_t)(off + 16));
        uint16_t fLen = g_mem.Read16(sel, (uint16_t)(off + 20));
        uint16_t rLen = g_mem.Read16(sel, (uint16_t)(off + 22));
        if (fSel) {
            std::string t;
            for (wchar_t ch : std::wstring(g_findBuf)) t += FromWide(std::wstring(1, ch));
            for (size_t i = 0; i < t.size() && i + 1 < fLen; ++i)
                g_mem.Write8(fSel, (uint16_t)(fOff + i), (uint8_t)t[i]);
            g_mem.Write8(fSel, (uint16_t)(fOff + std::min<size_t>(t.size(), fLen ? fLen - 1 : 0)), 0);
        }
        if (rSel) {
            std::string t;
            for (wchar_t ch : std::wstring(g_replaceBuf)) t += FromWide(std::wstring(1, ch));
            for (size_t i = 0; i < t.size() && i + 1 < rLen; ++i)
                g_mem.Write8(rSel, (uint16_t)(rOff + i), (uint8_t)t[i]);
            g_mem.Write8(rSel, (uint16_t)(rOff + std::min<size_t>(t.size(), rLen ? rLen - 1 : 0)), 0);
        }
        uint32_t guestLp = ((uint32_t)sel << 16) | off;
        uint32_t ret = CallGuest(procSel, procOff,
            {GuestHwnd(hwnd), (uint16_t)msg, 0,
             (uint16_t)(guestLp >> 16), (uint16_t)(guestLp & 0xFFFF)});
        return (LRESULT)(int16_t)(ret & 0xFFFF);
    }
    if (isDialog && msg == 0x0400) {  // DM_GETDEFID
        // IsDialogMessage 靠此找預設按鈕（Enter 觸發）；
        // 自訂 dialog class 無 DefDlgProc 須自行回
        // MAKELONG(id, DC_HASDEFID=0x534B)（第十九輪按鈕檢查）
        int defId = 1;
        EnumChildWindows(hwnd, [](HWND child, LPARAM lp) -> BOOL {
            wchar_t cls[64] = {};
            GetClassNameW(child, cls, 64);
            if (_wcsicmp(cls, L"Button") == 0 &&
                (GetWindowLongW(child, GWL_STYLE) & 0x0F) ==
                    BS_DEFPUSHBUTTON) {
                *(int*)lp = GetDlgCtrlID(child);
                return FALSE;
            }
            return TRUE;
        }, (LPARAM)&defId);
        return MAKELONG(defId, 0x534B);
    }
    if (isDialog && msg == WM_ERASEBKGND) {
        RECT rc; GetClientRect(hwnd, &rc);
        HBRUSH br = CreateSolidBrush(RGB(192, 192, 192));
        FillRect((HDC)wp, &rc, br);
        DeleteObject(br);
        return 1;
    }
    // WM_CREATE 前抑制 WM_SIZE/WM_MOVE：真實順序 WM_CREATE 後才
    // WM_SIZE，太早送 guest 用未初始化全域預繪（REVERSI 全黑棋）
    if (!isDialog && (msg == WM_SIZE || msg == WM_MOVE) &&
        g_windowClass.count(hwnd) && !g_createdWindows.count(hwnd))
        return DefWindowProcW(hwnd, msg, wp, lp);
    // WM_CTLCOLOR*：轉 Win16 WM_CTLCOLOR 給 guest，否則 dialog face 灰
    if (msg == WM_CTLCOLORBTN || msg == WM_CTLCOLORSTATIC ||
        msg == WM_CTLCOLOREDIT || msg == WM_CTLCOLORLISTBOX ||
        msg == WM_CTLCOLORMSGBOX || msg == WM_CTLCOLORSCROLLBAR ||
        msg == WM_CTLCOLORDLG) {
        int ctlType = msg == WM_CTLCOLORMSGBOX ? 0 :
                      msg == WM_CTLCOLOREDIT ? 1 :
                      msg == WM_CTLCOLORLISTBOX ? 2 :
                      msg == WM_CTLCOLORBTN ? 3 :
                      msg == WM_CTLCOLORDLG ? 4 :
                      msg == WM_CTLCOLORSCROLLBAR ? 5 : 6;
        // BS_GROUPBOX 內部以回傳 brush 填滿，guest 回傳誤認有效
        // brush 會黑底（Hangman）；強制 dialog face 灰
        bool isGroupBox = lp && msg == WM_CTLCOLORBTN &&
            (GetWindowLongW((HWND)lp, GWL_STYLE) & 0x0F) == BS_GROUPBOX;
        if (procSel && !isGroupBox) {
            uint16_t guestDc = GuestHdc((HDC)wp);
            uint32_t lp16 = MAKELONG(GuestHwnd((HWND)lp), ctlType);
            uint32_t ret = CallGuest(procSel, procOff,
                {GuestHwnd(hwnd), 0x0019, guestDc,
                 (uint16_t)(lp16 >> 16), (uint16_t)lp16});
            HGDIOBJ br = HostGdiObj((uint16_t)ret);
            if (br) return (LRESULT)br;
        }
        // Edit/ListBox 預設白底（第十九輪 NOTEPAD Edit 全灰）；
        // 其餘 dialog face 灰
        bool white = msg == WM_CTLCOLOREDIT ||
                     msg == WM_CTLCOLORLISTBOX;
        SetBkColor((HDC)wp, white ? RGB(255, 255, 255)
                                  : RGB(192, 192, 192));
        SetTextColor((HDC)wp, RGB(0, 0, 0));
        static HBRUSH faceBrush = CreateSolidBrush(RGB(192, 192, 192));
        static HBRUSH whiteBrush = CreateSolidBrush(RGB(255, 255, 255));
        return (LRESULT)(white ? whiteBrush : faceBrush);
    }
    // WM_DRAWITEM 等 owner-draw：填 DRAWITEMSTRUCT16 轉 guest
    if ((msg == WM_DRAWITEM || msg == WM_MEASUREITEM ||
         msg == WM_DELETEITEM || msg == WM_COMPAREITEM) && procSel) {
        HDC drawParentDc = nullptr;
        HWND drawParent = nullptr;
        HDC drawMemDc = nullptr;
        HBITMAP drawBmp = nullptr, drawOldBmp = nullptr;
        HDC drawBtnDc = nullptr;
        POINT drawBtnPt{0, 0};
        const uint16_t sel = 0xE610;
        if (!g_mem.Valid(sel)) g_mem.Set(sel, 0x1000);
        if (msg == WM_DRAWITEM) {
            DRAWITEMSTRUCT* dis = (DRAWITEMSTRUCT*)lp;
            Logf("[DRAWITEM] ctl=%u id=%u hwnd=%04X rc=%ld,%ld-%ld,%ld\n",
                 dis->CtlType, dis->CtlID, GuestHwnd(dis->hwndItem),
                 dis->rcItem.left, dis->rcItem.top,
                 dis->rcItem.right, dis->rcItem.bottom);
            g_mem.Write16(sel, 0, (uint16_t)dis->CtlType);
            g_mem.Write16(sel, 2, (uint16_t)dis->CtlID);
            g_mem.Write16(sel, 4, (uint16_t)dis->itemID);
            g_mem.Write16(sel, 6, (uint16_t)dis->itemAction);
            g_mem.Write16(sel, 8, (uint16_t)dis->itemState);
            g_mem.Write16(sel, 10, GuestHwnd(dis->hwndItem));
            HDC guestDrawDc = dis->hDC;
            if (dis->CtlType == ODT_BUTTON && GetParent(dis->hwndItem)) {
                // Win16 owner-draw button DC 未裁切至按鈕矩形，
                // guest 可把 71x96 牌面畫出 45x45 按鈕外（Casino
                // BlackJack 牌面裁切根因）；但直接畫父 DC 會被
                // 按鈕視窗本身蓋掉（WSIMON 四鈕全灰根因）。
                // 改離屏 DC：先複製父背景、guest 繪製、再回貼
                // 父視窗與按鈕 DC。
                drawParent = GetParent(dis->hwndItem);
                drawParentDc = GetDCEx(drawParent, nullptr,
                                       DCX_CACHE | DCX_CLIPSIBLINGS);
                drawBtnDc = dis->hDC;
                if (drawParentDc) {
                    RECT brc{}; GetWindowRect(dis->hwndItem, &brc);
                    drawBtnPt = {brc.left, brc.top};
                    ScreenToClient(drawParent, &drawBtnPt);
                    drawMemDc = CreateCompatibleDC(drawBtnDc);
                    drawBmp = CreateCompatibleBitmap(drawBtnDc, 640, 640);
                    if (drawMemDc && drawBmp) {
                        drawOldBmp = (HBITMAP)SelectObject(drawMemDc, drawBmp);
                        BitBlt(drawMemDc, 0, 0, 640, 640, drawParentDc,
                               drawBtnPt.x - 160, drawBtnPt.y - 160, SRCCOPY);
                        SetViewportOrgEx(drawMemDc, 160, 160, nullptr);
                        guestDrawDc = drawMemDc;
                    }
                }
            }
            g_mem.Write16(sel, 12, GuestHdc(guestDrawDc));
            g_mem.Write16(sel, 14, (uint16_t)dis->rcItem.left);
            g_mem.Write16(sel, 16, (uint16_t)dis->rcItem.top);
            g_mem.Write16(sel, 18, (uint16_t)dis->rcItem.right);
            g_mem.Write16(sel, 20, (uint16_t)dis->rcItem.bottom);
            g_mem.Write32(sel, 22, (uint32_t)dis->itemData);
        } else if (msg == WM_MEASUREITEM) {
            MEASUREITEMSTRUCT* mis = (MEASUREITEMSTRUCT*)lp;
            g_mem.Write16(sel, 0, (uint16_t)mis->CtlType);
            g_mem.Write16(sel, 2, (uint16_t)mis->CtlID);
            g_mem.Write16(sel, 4, (uint16_t)mis->itemID);
            g_mem.Write16(sel, 6, (uint16_t)mis->itemWidth);
            g_mem.Write16(sel, 8, (uint16_t)mis->itemHeight);
            g_mem.Write32(sel, 10, (uint32_t)mis->itemData);
        } else if (msg == WM_DELETEITEM) {
            DELETEITEMSTRUCT* dis = (DELETEITEMSTRUCT*)lp;
            g_mem.Write16(sel, 0, (uint16_t)dis->CtlType);
            g_mem.Write16(sel, 2, (uint16_t)dis->CtlID);
            g_mem.Write16(sel, 4, (uint16_t)dis->itemID);
            g_mem.Write16(sel, 6, GuestHwnd(dis->hwndItem));
            g_mem.Write32(sel, 8, (uint32_t)dis->itemData);
        } else {
            COMPAREITEMSTRUCT* cis = (COMPAREITEMSTRUCT*)lp;
            g_mem.Write16(sel, 0, (uint16_t)cis->CtlType);
            g_mem.Write16(sel, 2, (uint16_t)cis->CtlID);
            g_mem.Write16(sel, 4, GuestHwnd(cis->hwndItem));
            g_mem.Write16(sel, 6, (uint16_t)cis->itemID1);
            g_mem.Write32(sel, 8, (uint32_t)cis->itemData1);
            g_mem.Write16(sel, 12, (uint16_t)cis->itemID2);
            g_mem.Write32(sel, 14, (uint32_t)cis->itemData2);
        }
        uint32_t ret = CallGuest(procSel, procOff,
            {GuestHwnd(hwnd), (uint16_t)msg, (uint16_t)wp, sel, 0});
        if (drawMemDc) {
            SetViewportOrgEx(drawMemDc, 0, 0, nullptr);
            if (drawParentDc)
                BitBlt(drawParentDc, drawBtnPt.x - 160, drawBtnPt.y - 160,
                       640, 640, drawMemDc, 0, 0, SRCCOPY);
            if (drawBtnDc)
                BitBlt(drawBtnDc, -160, -160, 640, 640, drawMemDc, 0, 0,
                       SRCCOPY);
            SelectObject(drawMemDc, drawOldBmp);
            DeleteObject(drawBmp);
            DeleteDC(drawMemDc);
        }
        if (drawParentDc) ReleaseDC(drawParent, drawParentDc);
        if (msg == WM_MEASUREITEM) {
            MEASUREITEMSTRUCT* mis = (MEASUREITEMSTRUCT*)lp;
            mis->itemWidth = g_mem.Read16(sel, 6);
            mis->itemHeight = g_mem.Read16(sel, 8);
        }
        return (LRESULT)(int16_t)(ret & 0xFFFF);
    }
    if (procSel) {
        switch (msg) {
            case WM_PAINT: case WM_DESTROY: case WM_CLOSE:
            case WM_LBUTTONDOWN: case WM_LBUTTONUP: case WM_LBUTTONDBLCLK:
            case WM_RBUTTONDOWN: case WM_RBUTTONUP: case WM_RBUTTONDBLCLK:
            case WM_MBUTTONDOWN: case WM_MBUTTONUP: case WM_MBUTTONDBLCLK:
            case WM_MOUSEMOVE: case WM_SETCURSOR:
            case WM_KEYDOWN: case WM_KEYUP: case WM_CHAR:
            case WM_SYSKEYDOWN: case WM_SYSKEYUP: case WM_SYSCHAR:
            case WM_DEADCHAR: case WM_SYSDEADCHAR:
            case WM_TIMER: case WM_SETFOCUS: case WM_KILLFOCUS:
            case WM_SIZE: case WM_MOVE: case WM_INITDIALOG:
            case WM_ACTIVATE: case WM_ENABLE: case WM_SHOWWINDOW:
            case WM_SYSCOMMAND: case WM_PAINTICON:
            case WM_QUERYDRAGICON: case WM_ACTIVATEAPP:
            case WM_ERASEBKGND: case WM_QUERYOPEN:
            case WM_HSCROLL: case WM_VSCROLL:
            case WM_MDIACTIVATE: case WM_CHILDACTIVATE:
            case WM_PARENTNOTIFY: case WM_DROPFILES:
            case 0x03E0: case 0x03E1: case 0x03E2: case 0x03E3:
            case 0x03E4: case 0x03E5: case 0x03E6: case 0x03E7: case 0x03E8:
            case WM_COMMAND: {
                uint16_t guestWp = (uint16_t)wp;
                uint32_t guestLp = (uint32_t)lp;
                if (msg == WM_COMMAND && lp) {
                    // Win32: wParam=MAKELONG(id,code), lParam=control hwnd
                    // Win16: wParam=id, lParam=MAKELONG(guestHwnd,code)
                    guestWp = LOWORD(wp);
                    guestLp = MAKELONG(GuestHwnd((HWND)lp), HIWORD(wp));
                }
                if (msg == WM_HSCROLL || msg == WM_VSCROLL) {
                    // Win32: wParam=MAKELONG(code,pos), lParam=scrollbar
                    // Win16: wParam=code, lParam=MAKELONG(pos,guestHwnd)
                    guestWp = LOWORD(wp);
                    guestLp = MAKELONG(HIWORD(wp), GuestHwnd((HWND)lp));
                }
                if (msg == WM_DROPFILES) {
                    // 宿主 HDROP 轉 guest drop handle
                    HDROP drop = (HDROP)wp;
                    UINT count = DragQueryFileW(drop, 0xFFFFFFFF, nullptr, 0);
                    std::vector<std::wstring> files;
                    for (UINT i = 0; i < count; ++i) {
                        wchar_t buf[MAX_PATH] = {};
                        DragQueryFileW(drop, i, buf, MAX_PATH);
                        files.push_back(buf);
                    }
                    DragFinish(drop);
                    uint16_t id = g_nextDropId++;
                    g_dropFiles[id] = files;
                    guestWp = id;
                    guestLp = 0;
                    Logf("[SHELL] WM_DROPFILES %u 個檔案 -> guest handle %04X\n",
                         count, id);
                }
                if (msg == WM_LBUTTONDOWN || msg == WM_RBUTTONDOWN ||
                    msg == WM_MBUTTONDOWN)
                    SetFocus(hwnd);  // 點擊取得鍵盤焦點（WM_CHAR 進 guest）
                if (msg == WM_PAINT) g_paintValidated[hwnd] = false;
                if (msg == WM_COMMAND)
                    Logf("[DLG] WM_COMMAND id=%u code=%u dlg=%d\n",
                         LOWORD(wp), HIWORD(wp), (int)isDialog);
                if ((msg == WM_CHAR || msg == WM_SYSCHAR) && wp >= 0x80) {
                    // host WM_CHAR 為 Unicode；Win16 DBCS 逐 byte 送出（Big5）
                    std::string bytes = FromWide(std::wstring(1, (wchar_t)wp));
                    uint32_t r = 0;
                    for (unsigned char b : bytes)
                        r = CallGuest(procSel, procOff,
                            {GuestHwnd(hwnd), (uint16_t)msg, (uint16_t)b,
                             (uint16_t)(guestLp >> 16),
                             (uint16_t)(guestLp & 0xFFFF)});
                    return (LRESULT)(int16_t)(r & 0xFFFF);
                }
                bool nullClassBrush = false;
                if (msg == WM_ERASEBKGND && !isDialog) {
                    // wParam 是宿主 HDC，須映射 guest handle
                    // （舊碼截斷成 uint16，guest erase 繪圖全失效）
                    guestWp = GuestHdc((HDC)wp);
                    auto gcIt = g_windowClass.find(hwnd);
                    nullClassBrush = gcIt != g_windowClass.end() &&
                                     gcIt->second &&
                                     gcIt->second->hbrBackground == 0;
                    if (!nullClassBrush) {
                        // 第十六輪：以 guest class brush 填底
                        // （Casino LTGRAY/HEARTS 綠，舊碼固定
                        // BTNFACE 後又被 COLOR_WINDOW 蓋成近白）
                        RECT rc; GetClientRect(hwnd, &rc);
                        HBRUSH br = (HBRUSH)(COLOR_BTNFACE + 1);
                        if (gcIt != g_windowClass.end() && gcIt->second) {
                            uint16_t hb = gcIt->second->hbrBackground;
                            if (hb >= 1 && hb <= 30 && !HostGdiObj(hb))
                                br = (HBRUSH)(UINT_PTR)hb;
                            else if (HostGdiObj(hb))
                                br = (HBRUSH)HostGdiObj(hb);
                        }
                        FillRect((HDC)wp, &rc, br);
                    }
                }
                Logf("[CB] hwnd=%04X msg=%04X wp=%04X lp=%08X\n",
                     GuestHwnd(hwnd), (uint16_t)msg, guestWp, guestLp);
                uint32_t ret = CallGuest(
                    procSel, procOff,
                    {GuestHwnd(hwnd), (uint16_t)msg, guestWp,
                     (uint16_t)(guestLp >> 16), (uint16_t)(guestLp & 0xFFFF)});
                if (msg == WM_PAINT && g_iconicDefaultPaint.count(hwnd)) {
                    // guest WM_PAINT erase 蓋掉 PAINTICON 圖示後重繪
                    // （BailOut）；自繪圖示者不進此路徑（WINEYES）
                    g_iconicDefaultPaint.erase(hwnd);
                    PaintIconicDefault(hwnd, WM_PAINTICON);
                    g_iconicDefaultPaint.erase(hwnd);
                }
                if (msg == WM_PAINT && !g_paintValidated[hwnd]) {
                    // guest 未呼叫 BeginPaint：代為驗證 paint region，
                    // 否則 Wine 下子控制項可能不繪製
                    ValidateRect(hwnd, nullptr);
                }
                if (msg == WM_CLOSE && !isDialog) {
                    auto fit = g_childToFrame.find(hwnd);
                    if (fit != g_childToFrame.end())
                        PostMessageW(fit->second, WM_CLOSE, 0, 0);
                    else
                        DestroyWindow(hwnd);
                    return 0;
                }
                if (msg == WM_SETCURSOR && ret == 0)
                    return DefWindowProcW(hwnd, msg, wp, lp);
                if (msg == WM_ERASEBKGND && !isDialog) {
                    g_hdcMap.erase(guestWp);
                    if (ret == 0 && nullClassBrush) {
                        // erase 未處理：BeginPaint 報 fErase=TRUE
                        // 讓 guest 自填背景（WNEKO）
                        g_needErase.insert(hwnd);
                        return 0;
                    }
                    if (ret == 0) {
                        // class brush 已在呼叫 guest 前填底，
                        // 不再以 COLOR_WINDOW 覆蓋（第十六輪）
                        return 1;
                    }
                }
                return (LRESULT)(int16_t)(ret & 0xFFFF);
            }
        }
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}
// 處理宿主訊息佇列（Wine 建窗偶發 err=2 時讓 wineserver 跟上）
static void PumpHostMessages() {
    MSG msg;
    while (PeekMessageW(&msg, nullptr, 0, 0, PM_REMOVE)) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
}
// 宿主類別名加前綴，避免與 Wine/系統類別衝突（Delphi TApplication
// 宿主建立 err=2 實測）
static std::wstring HostClassName(const std::wstring& wcls) {
    return L"Win16G_" + wcls;
}
// 宿主類別確保已註冊（建立前檢查補註冊）
static void EnsureHostClass(const std::wstring& wcls) {
    std::wstring host = HostClassName(wcls);
    WNDCLASSW existing{};
    if (GetClassInfoW(g_inst, host.c_str(), &existing)) return;
    WNDCLASSW wc{};
    wc.style = CS_DBLCLKS;
    wc.lpfnWndProc = HostWndProc;
    wc.hInstance = g_inst;
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    wc.hbrBackground = (HBRUSH)GetStockObject(WHITE_BRUSH);
    wc.lpszClassName = host.c_str();
    ATOM atom = RegisterClassW(&wc);
    Logf("[API] EnsureHostClass %ls atom=%u err=%lu\n",
         host.c_str(), atom, GetLastError());
}
// ---------------------------------------------------------------------------
// API 分派（Pascal 慣例：參數左至右 push，callee 清 stack）
// ---------------------------------------------------------------------------
struct ApiArgs {
    // sizes: 每個參數 byte 數（2=word, 4=far ptr/dword）
    std::vector<int> sizes;
    int total = 0;
    ApiArgs(std::vector<int> s) : sizes(s) {
        for (int v : sizes) total += v;
    }
    uint16_t Word(int i) const {
        int prefix = 0;
        for (int j = 0; j < i; ++j) prefix += sizes[j];
        int off = 4 + (total - prefix - sizes[i]);
        return g_mem.Read16(g_cpu.SS(), (uint16_t)(g_cpu.SP() + off));
    }
    uint32_t Dword(int i) const {
        int prefix = 0;
        for (int j = 0; j < i; ++j) prefix += sizes[j];
        int off = 4 + (total - prefix - sizes[i]);
        return g_mem.Read32(g_cpu.SS(), (uint16_t)(g_cpu.SP() + off));
    }
    // far pointer：回傳 sel/off
    void FarPtr(int i, uint16_t& sel, uint16_t& off) const {
        uint32_t v = Dword(i);
        off = v & 0xFFFF;
        sel = v >> 16;
    }
    std::string Str(int i) const {
        uint16_t sel, off;
        FarPtr(i, sel, off);
        if (!sel) return "";
        return g_mem.ReadStr(sel, off);
    }
};

// ordinal 對照（第八輪校正）：以 Wine 公開 spec 的 resident names 表
// （krnl386/user/gdi/commdlg/shell/mmsystem/ddeml/ver/lzexpand/ole2/
// compobj/olecli/olesvr/storage/winsock/toolhelp/keyboard 匯出表）
// 逐筆核對，取代前七輪推定值（157 筆衝突已修正）。Win32 專有名稱
// （CharUpper/CreateAcceleratorTable/MaskBlt/Win32s 批次等）無 Win16
// ordinal，不登錄；by ordinal 呼叫未登錄者記錄未實作。
static std::string OrdinalName(const std::string& modIn, int ord) {
    // 模組名大小寫不敏感（第十三輪：win87em/kernel 小寫 import
    // 未命中大寫分派表，WINTREKJ InitTask 回 0 直接結束）
    std::string mod = UpperStr(modIn);
    if (mod == "KRNL386") mod = "KERNEL";
    struct OrdEntry { const char* mod; int ord; const char* name; };
    static const OrdEntry table[] = {
        {"COMMDLG", 1, "GetOpenFileName"}, {"COMMDLG", 2, "GetSaveFileName"}, {"COMMDLG", 5, "ChooseColor"}, 
        {"COMMDLG", 11, "FindText"}, {"COMMDLG", 12, "ReplaceText"}, {"COMMDLG", 15, "ChooseFont"}, 
        {"COMMDLG", 20, "PrintDlg"}, {"COMMDLG", 26, "CommDlgExtendedError"}, {"COMMDLG", 27, "GetFileTitle"}, 
        {"COMPOBJ", 1, "CoBuildVersion"}, {"COMPOBJ", 2, "CoInitialize"}, {"COMPOBJ", 3, "CoUninitialize"}, 
        {"COMPOBJ", 4, "CoGetMalloc"}, {"COMPOBJ", 5, "CoRegisterClassObject"}, {"COMPOBJ", 6, "CoRevokeClassObject"}, 
        {"COMPOBJ", 7, "CoGetClassObject"}, {"COMPOBJ", 8, "CoMarshalInterface"}, {"COMPOBJ", 9, "CoUnmarshalInterface"}, 
        {"COMPOBJ", 10, "CoLoadLibrary"}, {"COMPOBJ", 11, "CoFreeLibrary"}, {"COMPOBJ", 12, "CoFreeAllLibraries"}, 
        {"COMPOBJ", 13, "CoCreateInstance"}, {"COMPOBJ", 15, "CoDisconnectObject"}, {"COMPOBJ", 16, "CoReleaseMarshalData"}, 
        {"COMPOBJ", 17, "CoFreeUnusedLibraries"}, {"COMPOBJ", 18, "IsEqualGUID"}, {"COMPOBJ", 19, "StringFromCLSID"}, 
        {"COMPOBJ", 20, "CLSIDFromString"}, {"COMPOBJ", 21, "IsValidPtrIn"}, {"COMPOBJ", 22, "IsValidPtrOut"}, 
        {"COMPOBJ", 23, "IsValidInterface"}, {"COMPOBJ", 24, "IsValidIid"}, {"COMPOBJ", 25, "ResultFromScode"}, 
        {"COMPOBJ", 26, "GetScode"}, {"COMPOBJ", 27, "CoRegisterMessageFilter"}, {"COMPOBJ", 28, "CoIsHandlerConnected"}, 
        {"COMPOBJ", 30, "CoFileTimeToDosDateTime"}, {"COMPOBJ", 31, "CoDosDateTimeToFileTime"}, {"COMPOBJ", 34, "CoGetCurrentProcess"}, 
        {"COMPOBJ", 36, "CoIsOle1Class"}, {"COMPOBJ", 61, "CLSIDFromProgID"}, {"COMPOBJ", 62, "ProgIDFromCLSID"}, 
        {"COMPOBJ", 63, "CoLockObjectExternal"}, {"COMPOBJ", 65, "CoGetTreatAsClass"}, {"COMPOBJ", 66, "CoTreatAsClass"}, 
        {"COMPOBJ", 67, "CoGetStandardMarshal"}, {"COMPOBJ", 69, "IIDFromString"}, {"COMPOBJ", 71, "CoCreateStandardMalloc"}, 
        {"COMPOBJ", 73, "CoCreateGuid"}, {"COMPOBJ", 76, "StringFromGUID2"}, {"COMPOBJ", 81, "GUIDFromString"}, 
        {"COMPOBJ", 82, "CoFileTimeNow"}, {"DDEML", 2, "DdeInitialize"}, {"DDEML", 3, "DdeUninitialize"}, 
        {"DDEML", 7, "DdeConnect"}, {"DDEML", 8, "DdeDisconnect"}, {"DDEML", 11, "DdeClientTransaction"}, 
        {"DDEML", 16, "DdeGetData"}, {"DDEML", 17, "DdeAccessData"}, {"DDEML", 18, "DdeUnaccessData"}, 
        {"DDEML", 19, "DdeFreeDataHandle"}, {"DDEML", 20, "DdeGetLastError"}, {"DDEML", 21, "DdeCreateStringHandle"}, 
        {"DDEML", 22, "DdeFreeStringHandle"}, {"DDEML", 23, "DdeQueryString"}, {"DDEML", 27, "DdeNameService"}, 
        {"GDI", 1, "SetBkColor"}, {"GDI", 2, "SetBkMode"}, {"GDI", 3, "SetMapMode"}, 
        {"GDI", 4, "SetROP2"}, {"GDI", 6, "SetPolyFillMode"}, {"GDI", 7, "SetStretchBltMode"}, 
        {"GDI", 8, "SetTextCharacterExtra"}, {"GDI", 9, "SetTextColor"}, {"GDI", 10, "SetTextJustification"}, 
        {"GDI", 11, "SetWindowOrg"}, {"GDI", 12, "SetWindowExt"}, {"GDI", 13, "SetViewportOrg"}, 
        {"GDI", 14, "SetViewportExt"}, {"GDI", 15, "OffsetWindowOrg"}, {"GDI", 16, "ScaleWindowExt"}, 
        {"GDI", 17, "OffsetViewportOrg"}, {"GDI", 18, "ScaleViewportExt"}, {"GDI", 19, "LineTo"}, 
        {"GDI", 20, "MoveTo"}, {"GDI", 21, "ExcludeClipRect"}, {"GDI", 22, "IntersectClipRect"}, 
        {"GDI", 23, "Arc"}, {"GDI", 24, "Ellipse"}, {"GDI", 25, "FloodFill"}, 
        {"GDI", 26, "Pie"}, {"GDI", 27, "Rectangle"}, {"GDI", 28, "RoundRect"}, 
        {"GDI", 29, "PatBlt"}, {"GDI", 30, "SaveDC"}, {"GDI", 31, "SetPixel"}, 
        {"GDI", 32, "OffsetClipRgn"}, {"GDI", 33, "TextOut"}, {"GDI", 34, "BitBlt"}, 
        {"GDI", 35, "StretchBlt"}, {"GDI", 36, "Polygon"}, {"GDI", 37, "Polyline"}, 
        {"GDI", 38, "Escape"}, {"GDI", 39, "RestoreDC"}, {"GDI", 40, "FillRgn"}, 
        {"GDI", 41, "FrameRgn"}, {"GDI", 42, "InvertRgn"}, {"GDI", 43, "PaintRgn"}, 
        {"GDI", 44, "SelectClipRgn"}, {"GDI", 45, "SelectObject"}, {"GDI", 47, "CombineRgn"}, 
        {"GDI", 48, "CreateBitmap"}, {"GDI", 49, "CreateBitmapIndirect"}, {"GDI", 50, "CreateBrushIndirect"}, 
        {"GDI", 51, "CreateCompatibleBitmap"}, {"GDI", 52, "CreateCompatibleDC"}, {"GDI", 53, "CreateDC"}, 
        {"GDI", 54, "CreateEllipticRgn"}, {"GDI", 55, "CreateEllipticRgnIndirect"}, {"GDI", 56, "CreateFont"}, 
        {"GDI", 57, "CreateFontIndirect"}, {"GDI", 58, "CreateHatchBrush"}, {"GDI", 60, "CreatePatternBrush"}, 
        {"GDI", 61, "CreatePen"}, {"GDI", 62, "CreatePenIndirect"}, {"GDI", 63, "CreatePolygonRgn"}, 
        {"GDI", 64, "CreateRectRgn"}, {"GDI", 65, "CreateRectRgnIndirect"}, {"GDI", 66, "CreateSolidBrush"}, 
        {"GDI", 67, "DPtoLP"}, {"GDI", 68, "DeleteDC"}, {"GDI", 69, "DeleteObject"}, 
        {"GDI", 70, "EnumFonts"}, {"GDI", 71, "EnumObjects"}, {"GDI", 72, "EqualRgn"}, 
        {"GDI", 74, "GetBitmapBits"}, {"GDI", 75, "GetBkColor"}, {"GDI", 76, "GetBkMode"}, 
        {"GDI", 77, "GetClipBox"}, {"GDI", 78, "GetCurrentPosition"}, {"GDI", 79, "GetDCOrg"}, {"GDI", 80, "GetDeviceCaps"}, 
        {"GDI", 81, "GetMapMode"}, {"GDI", 82, "GetObject"}, {"GDI", 83, "GetPixel"}, 
        {"GDI", 84, "GetPolyFillMode"}, {"GDI", 85, "GetROP2"}, {"GDI", 87, "GetStockObject"}, 
        {"GDI", 88, "GetStretchBltMode"}, {"GDI", 89, "GetTextCharacterExtra"}, {"GDI", 90, "GetTextColor"}, 
        {"GDI", 91, "GetTextExtent"}, {"GDI", 92, "GetTextFace"}, {"GDI", 93, "GetTextMetrics"}, 
        {"GDI", 94, "GetViewportExt"}, {"GDI", 95, "GetViewportOrg"}, {"GDI", 96, "GetWindowExt"}, 
        {"GDI", 97, "GetWindowOrg"}, {"GDI", 99, "LPtoDP"}, {"GDI", 100, "LineDDA"}, 
        {"GDI", 101, "OffsetRgn"}, {"GDI", 103, "PtVisible"}, {"GDI", 104, "RectVisible"}, {"GDI", 106, "SetBitmapBits"}, 
        {"GDI", 119, "AddFontResource"}, {"GDI", 123, "PlayMetaFile"}, {"GDI", 124, "GetMetaFile"}, 
        {"GDI", 125, "CreateMetaFile"}, {"GDI", 126, "CloseMetaFile"}, {"GDI", 127, "DeleteMetaFile"}, 
        {"GDI", 134, "GetRgnBox"}, {"GDI", 136, "RemoveFontResource"}, {"GDI", 148, "SetBrushOrg"}, 
        {"GDI", 149, "GetBrushOrg"}, {"GDI", 150, "UnrealizeObject"}, {"GDI", 151, "CopyMetaFile"}, 
        {"GDI", 153, "CreateIC"}, {"GDI", 154, "GetNearestColor"}, {"GDI", 156, "CreateDiscardableBitmap"}, 
        {"GDI", 159, "GetMetaFileBits"}, {"GDI", 160, "SetMetaFileBits"}, {"GDI", 161, "PtInRegion"}, 
        {"GDI", 162, "GetBitmapDimension"}, {"GDI", 163, "SetBitmapDimension"}, {"GDI", 172, "SetRectRgn"}, 
        {"GDI", 173, "GetClipRgn"}, {"GDI", 307, "GetCharABCWidths"}, {"GDI", 308, "GetOutlineTextMetrics"}, 
        {"GDI", 309, "GetGlyphOutline"}, {"GDI", 310, "CreateScalableFontResource"}, {"GDI", 311, "GetFontData"}, 
        {"GDI", 330, "EnumFontFamilies"}, {"GDI", 332, "GetKerningPairs"}, {"GDI", 345, "GetTextAlign"}, 
        {"GDI", 346, "SetTextAlign"}, {"GDI", 348, "Chord"}, {"GDI", 349, "SetMapperFlags"}, 
        {"GDI", 350, "GetCharWidth"}, {"GDI", 351, "ExtTextOut"}, {"GDI", 353, "GetAspectRatioFilter"}, 
        {"GDI", 360, "CreatePalette"}, {"GDI", 363, "GetPaletteEntries"}, {"GDI", 364, "SetPaletteEntries"}, 
        {"GDI", 366, "UpdateColors"}, {"GDI", 367, "AnimatePalette"}, {"GDI", 368, "ResizePalette"}, 
        {"GDI", 370, "GetNearestPaletteIndex"}, {"GDI", 372, "ExtFloodFill"}, {"GDI", 373, "SetSystemPaletteUse"}, 
        {"GDI", 374, "GetSystemPaletteUse"}, {"GDI", 375, "GetSystemPaletteEntries"}, {"GDI", 376, "ResetDC"}, 
        {"GDI", 377, "StartDoc"}, {"GDI", 378, "EndDoc"}, {"GDI", 379, "StartPage"}, 
        {"GDI", 380, "EndPage"}, {"GDI", 381, "SetAbortProc"}, {"GDI", 382, "AbortDoc"}, 
        {"GDI", 439, "StretchDIBits"}, {"GDI", 440, "SetDIBits"}, {"GDI", 441, "GetDIBits"}, 
        {"GDI", 442, "CreateDIBitmap"}, {"GDI", 443, "SetDIBitsToDevice"}, {"GDI", 444, "CreateRoundRectRgn"}, 
        {"GDI", 445, "CreateDIBPatternBrush"}, {"GDI", 450, "PolyPolygon"}, {"GDI", 451, "CreatePolyPolygonRgn"}, 
        {"GDI", 465, "RectVisible"}, {"GDI", 466, "RectInRegion"}, {"GDI", 469, "GetBrushOrgEx"}, 
        {"GDI", 471, "GetTextExtentPoint"}, {"GDI", 489, "CreateDIBSection"}, {"GDI", 506, "SetMetaRgn"}, 
        {"GDI", 508, "ExtSelectClipRgn"}, {"GDI", 511, "AbortPath"}, {"GDI", 512, "BeginPath"}, 
        {"GDI", 513, "CloseFigure"}, {"GDI", 514, "EndPath"}, {"GDI", 515, "FillPath"}, 
        {"GDI", 516, "FlattenPath"}, {"GDI", 517, "GetPath"}, {"GDI", 518, "PathToRegion"}, 
        {"GDI", 519, "SelectClipPath"}, {"GDI", 520, "StrokeAndFillPath"}, {"GDI", 521, "StrokePath"}, 
        {"GDI", 522, "WidenPath"}, {"GDI", 523, "ExtCreatePen"}, {"GDI", 524, "GetArcDirection"}, 
        {"GDI", 525, "SetArcDirection"}, {"GDI", 526, "GetMiterLimit"}, {"GDI", 527, "SetMiterLimit"}, 
        {"GDI", 529, "CreateHalftonePalette"}, {"GDI", 602, "SetDIBColorTable"}, {"GDI", 603, "GetDIBColorTable"}, 
        {"GDI", 611, "GetRandomRgn"}, {"GDI", 612, "GetTextCharset"}, {"GDI", 615, "GetCharacterPlacement"}, 
        {"GDI", 616, "GetFontLanguageInfo"}, {"KERNEL", 1, "FatalExit"}, {"KERNEL", 3, "GetVersion"}, 
        {"KERNEL", 4, "LocalInit"}, {"KERNEL", 5, "LocalAlloc"}, {"KERNEL", 6, "LocalReAlloc"}, 
        {"KERNEL", 7, "LocalFree"}, {"KERNEL", 8, "LocalLock"}, {"KERNEL", 9, "LocalUnlock"}, 
        {"KERNEL", 10, "LocalSize"}, {"KERNEL", 11, "LocalHandle"}, {"KERNEL", 13, "LocalCompact"}, 
        {"KERNEL", 14, "LocalNotify"}, {"KERNEL", 15, "GlobalAlloc"}, {"KERNEL", 16, "GlobalReAlloc"}, 
        {"KERNEL", 17, "GlobalFree"}, {"KERNEL", 18, "GlobalLock"}, {"KERNEL", 19, "GlobalUnlock"}, 
        {"KERNEL", 20, "GlobalSize"}, {"KERNEL", 21, "GlobalHandle"}, {"KERNEL", 22, "GlobalFlags"}, 
        {"KERNEL", 23, "LockSegment"}, {"KERNEL", 24, "UnlockSegment"}, {"KERNEL", 25, "GlobalCompact"}, 
        {"KERNEL", 29, "Yield"}, {"KERNEL", 30, "WaitEvent"}, {"KERNEL", 36, "GetCurrentTask"}, 
        {"KERNEL", 37, "GetCurrentPDB"}, {"KERNEL", 45, "LoadModule"}, {"KERNEL", 46, "FreeModule"}, 
        {"KERNEL", 47, "GetModuleHandle"}, {"KERNEL", 48, "GetModuleUsage"}, {"KERNEL", 49, "GetModuleFileName"}, 
        {"KERNEL", 50, "GetProcAddress"}, {"KERNEL", 51, "MakeProcInstance"}, {"KERNEL", 52, "FreeProcInstance"}, 
        {"KERNEL", 54, "GetInstanceData"}, {"KERNEL", 55, "Catch"}, {"KERNEL", 56, "Throw"}, 
        {"KERNEL", 57, "GetProfileInt"}, {"KERNEL", 58, "GetProfileString"}, {"KERNEL", 59, "WriteProfileString"}, 
        {"KERNEL", 60, "FindResource"}, {"KERNEL", 61, "LoadResource"}, {"KERNEL", 62, "LockResource"}, 
        {"KERNEL", 63, "FreeResource"}, {"KERNEL", 64, "AccessResource"}, {"KERNEL", 65, "SizeofResource"}, 
        {"KERNEL", 66, "AllocResource"}, {"KERNEL", 67, "SetResourceHandler"}, {"KERNEL", 68, "InitAtomTable"}, 
        {"KERNEL", 69, "FindAtom"}, {"KERNEL", 70, "AddAtom"}, {"KERNEL", 71, "DeleteAtom"}, 
        {"KERNEL", 72, "GetAtomName"}, {"KERNEL", 74, "OpenFile"}, {"KERNEL", 81, "_lclose"}, 
        {"KERNEL", 82, "_lread"}, {"KERNEL", 83, "_lcreat"}, {"KERNEL", 84, "_llseek"}, 
        {"KERNEL", 85, "_lopen"}, {"KERNEL", 86, "_lwrite"}, {"KERNEL", 88, "lstrcpy"}, 
        {"KERNEL", 89, "lstrcat"}, {"KERNEL", 90, "lstrlen"}, {"KERNEL", 91, "InitTask"}, 
        {"KERNEL", 92, "GetTempDrive"}, {"KERNEL", 93, "GetCodeHandle"}, {"KERNEL", 94, "DefineHandleTable"}, 
        {"KERNEL", 95, "LoadLibrary"}, {"KERNEL", 96, "FreeLibrary"}, {"KERNEL", 97, "GetTempFileName"}, 
        {"KERNEL", 100, "ValidateCodeSegments"}, {"KERNEL", 102, "Dos3Call"}, {"KERNEL", 104, "GetCodeInfo"}, 
        {"KERNEL", 105, "GetExeVersion"}, {"KERNEL", 107, "SetErrorMode"}, {"KERNEL", 110, "PatchCodeHandle"}, {"KERNEL", 113, "__AHSHIFT"}, 
        {"KERNEL", 114, "__AHINCR"}, {"KERNEL", 115, "OutputDebugString"}, {"KERNEL", 127, "GetPrivateProfileInt"}, 
        {"KERNEL", 128, "GetPrivateProfileString"}, {"KERNEL", 129, "WritePrivateProfileString"}, {"KERNEL", 131, "GetDOSEnvironment"}, 
        {"KERNEL", 132, "GetWinFlags"}, {"KERNEL", 134, "GetWindowsDirectory"}, {"KERNEL", 135, "GetSystemDirectory"}, 
        {"KERNEL", 136, "GetDriveType"}, {"KERNEL", 144, "CreateDirectory"}, {"KERNEL", 145, "RemoveDirectory"}, 
        {"KERNEL", 146, "DeleteFile"}, {"KERNEL", 147, "SetLastError"}, {"KERNEL", 148, "GetLastError"}, 
        {"KERNEL", 149, "GetVersionEx"}, {"KERNEL", 150, "DirectedYield"}, {"KERNEL", 152, "GetNumTasks"}, 
        {"KERNEL", 154, "GlobalNotify"}, {"KERNEL", 163, "GlobalLRUOldest"}, {"KERNEL", 164, "GlobalLRUNewest"}, 
        {"KERNEL", 166, "WinExec"}, {"KERNEL", 169, "GetFreeSpace"}, {"KERNEL", 170, "AllocCSToDSAlias"}, 
        {"KERNEL", 171, "AllocDStoCSAlias"}, {"KERNEL", 175, "AllocSelector"}, {"KERNEL", 176, "FreeSelector"}, 
        {"KERNEL", 177, "PrestoChangoSelector"}, {"KERNEL", 178, "__WINFLAGS"}, {"KERNEL", 184, "GlobalDosAlloc"}, {"KERNEL", 185, "GlobalDosFree"}, 
        {"WINNLS", 16, "WINNLSEnableIME"}, {"WINNLS", 18, "WINNLSGetEnableStatus"},
        // BWCC 匯出表靜態查證（KLOKS 附 BWCC.DLL resident/
        // nonresident names，第十七輪）
        {"BWCC", 1, "BWCCSpecialLoadDialog"}, {"BWCC", 2, "BWCCDialogBox"},
        {"BWCC", 3, "BWCCDialogBoxParam"}, {"BWCC", 4, "BWCCCreateDialog"},
        {"BWCC", 5, "BWCCCreateDialogParam"}, {"BWCC", 6, "BWCCDefDlgProc"},
        {"BWCC", 9, "BWCCMessageBox"}, {"BWCC", 10, "BWCCGetPattern"},
        {"BWCC", 11, "BWCCGetVersion"}, {"BWCC", 12, "BWCCMangleDialog"},
        {"BWCC", 14, "BWCCDefWindowProc"}, {"BWCC", 15, "BWCCDefMDIChildProc"},
        {"GDI", 181, "RectInRegion"}, {"GDI", 196, "SetMetaFileBitsBetter"},
        {"GDI", 472, "GetViewportExtEx"}, {"GDI", 473, "GetViewportOrgEx"},
        {"GDI", 474, "GetWindowExtEx"}, {"GDI", 475, "GetWindowOrgEx"},
        {"GDI", 479, "SetViewportExtEx"}, {"USER", 235, "DefHookProc"},
        {"USER", 265, "ShowOwnedPopups"},
        {"KERNEL", 186, "GetSelectorBase"}, {"KERNEL", 187, "SetSelectorBase"}, {"KERNEL", 188, "GetSelectorLimit"}, 
        {"KERNEL", 189, "SetSelectorLimit"}, {"KERNEL", 191, "GlobalPageLock"}, {"KERNEL", 192, "GlobalPageUnlock"}, 
        {"KERNEL", 197, "GlobalFix"}, {"KERNEL", 198, "GlobalUnfix"}, {"KERNEL", 199, "SetHandleCount"}, 
        {"KERNEL", 200, "ValidateFreeSpaces"}, {"KERNEL", 203, "DebugBreak"}, {"KERNEL", 207, "IsDBCSLeadByte"}, 
        {"KERNEL", 216, "RegEnumKey"}, {"KERNEL", 217, "RegOpenKey"}, {"KERNEL", 218, "RegCreateKey"}, 
        {"KERNEL", 219, "RegDeleteKey"}, {"KERNEL", 220, "RegCloseKey"}, {"KERNEL", 221, "RegSetValue"}, 
        {"KERNEL", 224, "RegQueryValue"}, {"KERNEL", 274, "GetShortPathName"}, {"KERNEL", 316, "GetFreeMemInfo"}, 
        {"KERNEL", 334, "IsBadReadPtr"}, {"KERNEL", 335, "IsBadWritePtr"}, {"KERNEL", 336, "IsBadCodePtr"}, 
        {"KERNEL", 337, "IsBadStringPtr"}, {"KERNEL", 341, "ToolHelpHook"}, {"KERNEL", 349, "_hread"}, 
        {"KERNEL", 350, "_hwrite"}, {"KERNEL", 353, "lstrcpyn"}, {"KERNEL", 411, "GetCurrentDirectory"}, 
        {"KERNEL", 412, "SetCurrentDirectory"}, {"KERNEL", 413, "FindFirstFile"}, {"KERNEL", 414, "FindNextFile"}, 
        {"KERNEL", 415, "FindClose"}, {"KERNEL", 416, "WritePrivateProfileSection"}, {"KERNEL", 417, "WriteProfileSection"}, 
        {"KERNEL", 418, "GetPrivateProfileSection"}, {"KERNEL", 419, "GetProfileSection"}, {"KERNEL", 420, "GetFileAttributes"}, 
        {"KERNEL", 421, "SetFileAttributes"}, {"KERNEL", 422, "GetDiskFreeSpace"}, {"KERNEL", 460, "WaitForSingleObject"}, 
        {"KERNEL", 461, "WaitForMultipleObjects"}, {"KERNEL", 462, "GetCurrentThreadId"}, {"KERNEL", 466, "ExitProcess"}, 
        {"KERNEL", 471, "GetCurrentProcessId"}, {"KEYBOARD", 4, "ToAscii"}, {"KEYBOARD", 5, "AnsiToOem"}, 
        {"KEYBOARD", 6, "OemToAnsi"}, {"KEYBOARD", 128, "OemKeyScan"}, {"KEYBOARD", 129, "VkKeyScan"}, 
        {"KEYBOARD", 130, "GetKeyboardType"}, {"KEYBOARD", 131, "MapVirtualKey"}, {"KEYBOARD", 132, "GetKBCodePage"}, 
        {"KEYBOARD", 134, "AnsiToOemBuff"}, {"KEYBOARD", 135, "OemToAnsiBuff"}, {"LZEXPAND", 1, "LZCopy"}, 
        {"LZEXPAND", 2, "LZOpenFile"}, {"LZEXPAND", 3, "LZInit"}, {"LZEXPAND", 4, "LZSeek"}, 
        {"LZEXPAND", 5, "LZRead"}, {"LZEXPAND", 6, "LZClose"}, {"LZEXPAND", 7, "LZStart"}, 
        {"LZEXPAND", 9, "LZDone"}, {"LZEXPAND", 10, "GetExpandedName"}, {"MMSYSTEM", 2, "sndPlaySound"}, 
        {"MMSYSTEM", 3, "PlaySound"}, {"MMSYSTEM", 101, "joyGetNumDevs"}, {"MMSYSTEM", 102, "joyGetDevCaps"}, 
        {"MMSYSTEM", 103, "joyGetPos"}, {"MMSYSTEM", 104, "joyGetThreshold"}, {"MMSYSTEM", 105, "joyReleaseCapture"}, 
        {"MMSYSTEM", 106, "joySetCapture"}, {"MMSYSTEM", 107, "joySetThreshold"}, {"MMSYSTEM", 201, "midiOutGetNumDevs"}, 
        {"MMSYSTEM", 202, "midiOutGetDevCaps"}, {"MMSYSTEM", 204, "midiOutOpen"}, {"MMSYSTEM", 205, "midiOutClose"}, 
        {"MMSYSTEM", 206, "midiOutPrepareHeader"}, {"MMSYSTEM", 207, "midiOutUnprepareHeader"}, {"MMSYSTEM", 208, "midiOutShortMsg"}, 
        {"MMSYSTEM", 209, "midiOutLongMsg"}, {"MMSYSTEM", 210, "midiOutReset"}, {"MMSYSTEM", 211, "midiOutGetVolume"}, 
        {"MMSYSTEM", 212, "midiOutSetVolume"}, {"MMSYSTEM", 215, "midiOutGetID"}, {"MMSYSTEM", 216, "midiOutMessage"}, 
        {"MMSYSTEM", 301, "midiInGetNumDevs"}, {"MMSYSTEM", 302, "midiInGetDevCaps"}, {"MMSYSTEM", 304, "midiInOpen"}, 
        {"MMSYSTEM", 305, "midiInClose"}, {"MMSYSTEM", 306, "midiInPrepareHeader"}, {"MMSYSTEM", 307, "midiInUnprepareHeader"}, 
        {"MMSYSTEM", 308, "midiInAddBuffer"}, {"MMSYSTEM", 309, "midiInStart"}, {"MMSYSTEM", 310, "midiInStop"}, 
        {"MMSYSTEM", 311, "midiInReset"}, {"MMSYSTEM", 312, "midiInGetID"}, {"MMSYSTEM", 313, "midiInMessage"}, 
        {"MMSYSTEM", 350, "auxGetNumDevs"}, {"MMSYSTEM", 351, "auxGetDevCaps"}, {"MMSYSTEM", 352, "auxGetVolume"}, 
        {"MMSYSTEM", 353, "auxSetVolume"}, {"MMSYSTEM", 354, "auxOutMessage"}, {"MMSYSTEM", 401, "waveOutGetNumDevs"}, 
        {"MMSYSTEM", 402, "waveOutGetDevCaps"}, {"MMSYSTEM", 404, "waveOutOpen"}, {"MMSYSTEM", 405, "waveOutClose"}, 
        {"MMSYSTEM", 406, "waveOutPrepareHeader"}, {"MMSYSTEM", 407, "waveOutUnprepareHeader"}, {"MMSYSTEM", 408, "waveOutWrite"}, 
        {"MMSYSTEM", 409, "waveOutPause"}, {"MMSYSTEM", 410, "waveOutRestart"}, {"MMSYSTEM", 411, "waveOutReset"}, 
        {"MMSYSTEM", 412, "waveOutGetPosition"}, {"MMSYSTEM", 413, "waveOutGetPitch"}, {"MMSYSTEM", 414, "waveOutSetPitch"}, 
        {"MMSYSTEM", 415, "waveOutGetVolume"}, {"MMSYSTEM", 416, "waveOutSetVolume"}, {"MMSYSTEM", 417, "waveOutGetPlaybackRate"}, 
        {"MMSYSTEM", 418, "waveOutSetPlaybackRate"}, {"MMSYSTEM", 419, "waveOutBreakLoop"}, {"MMSYSTEM", 420, "waveOutGetID"}, 
        {"MMSYSTEM", 421, "waveOutMessage"}, {"MMSYSTEM", 501, "waveInGetNumDevs"}, {"MMSYSTEM", 502, "waveInGetDevCaps"}, 
        {"MMSYSTEM", 504, "waveInOpen"}, {"MMSYSTEM", 505, "waveInClose"}, {"MMSYSTEM", 506, "waveInPrepareHeader"}, 
        {"MMSYSTEM", 507, "waveInUnprepareHeader"}, {"MMSYSTEM", 508, "waveInAddBuffer"}, {"MMSYSTEM", 509, "waveInStart"}, 
        {"MMSYSTEM", 510, "waveInStop"}, {"MMSYSTEM", 511, "waveInReset"}, {"MMSYSTEM", 512, "waveInGetPosition"}, 
        {"MMSYSTEM", 513, "waveInGetID"}, {"MMSYSTEM", 514, "waveInMessage"}, {"MMSYSTEM", 601, "timeGetSystemTime"}, 
        {"MMSYSTEM", 602, "timeSetEvent"}, {"MMSYSTEM", 603, "timeKillEvent"}, {"MMSYSTEM", 604, "timeGetDevCaps"}, 
        {"MMSYSTEM", 605, "timeBeginPeriod"}, {"MMSYSTEM", 606, "timeEndPeriod"}, {"MMSYSTEM", 607, "timeGetTime"}, 
        {"MMSYSTEM", 701, "mciSendCommand"}, {"MMSYSTEM", 702, "mciSendString"}, {"MMSYSTEM", 703, "mciGetDeviceID"}, 
        {"MMSYSTEM", 706, "mciGetErrorString"}, {"MMSYSTEM", 712, "mciExecute"}, {"MMSYSTEM", 717, "mciGetCreatorTask"}, 
        {"MMSYSTEM", 1210, "mmioOpen"}, {"MMSYSTEM", 1211, "mmioClose"}, {"MMSYSTEM", 1212, "mmioRead"}, 
        {"MMSYSTEM", 1213, "mmioWrite"}, {"MMSYSTEM", 1214, "mmioSeek"}, {"MMSYSTEM", 1215, "mmioGetInfo"}, 
        {"MMSYSTEM", 1216, "mmioSetInfo"}, {"MMSYSTEM", 1217, "mmioSetBuffer"}, {"MMSYSTEM", 1218, "mmioFlush"}, 
        {"MMSYSTEM", 1219, "mmioAdvance"}, {"MMSYSTEM", 1220, "mmioStringToFOURCC"}, {"MMSYSTEM", 1221, "mmioInstallIOProc"}, 
        {"MMSYSTEM", 1223, "mmioDescend"}, {"MMSYSTEM", 1224, "mmioAscend"}, {"MMSYSTEM", 1225, "mmioCreateChunk"}, 
        {"MMSYSTEM", 1226, "mmioRename"}, {"OLE2", 1, "OleBuildVersion"}, {"OLE2", 2, "OleInitialize"}, 
        {"OLE2", 3, "OleUninitialize"}, {"OLE2", 6, "OleQueryLinkFromData"}, {"OLE2", 7, "OleQueryCreateFromData"}, 
        {"OLE2", 8, "OleCreateFromData"}, {"OLE2", 9, "OleCreateLinkFromData"}, {"OLE2", 10, "OleCreate"}, 
        {"OLE2", 11, "OleCreateLink"}, {"OLE2", 12, "OleLoad"}, {"OLE2", 13, "OleSave"}, 
        {"OLE2", 14, "OleRun"}, {"OLE2", 16, "OleIsRunning"}, {"OLE2", 17, "OleLockRunning"}, 
        {"OLE2", 18, "ReadClassStg"}, {"OLE2", 19, "WriteClassStg"}, {"OLE2", 20, "ReadClassStm"}, 
        {"OLE2", 21, "WriteClassStm"}, {"OLE2", 22, "BindMoniker"}, {"OLE2", 23, "MkParseDisplayName"}, 
        {"OLE2", 24, "OleSaveToStream"}, {"OLE2", 25, "OleLoadFromStream"}, {"OLE2", 26, "CreateBindCtx"}, 
        {"OLE2", 27, "CreateItemMoniker"}, {"OLE2", 28, "CreateFileMoniker"}, {"OLE2", 29, "CreateGenericComposite"}, 
        {"OLE2", 30, "GetRunningObjectTable"}, {"OLE2", 31, "OleGetMalloc"}, {"OLE2", 32, "ReleaseStgMedium"}, 
        {"OLE2", 33, "ReadStringStream"}, {"OLE2", 34, "WriteStringStream"}, {"OLE2", 35, "RegisterDragDrop"}, 
        {"OLE2", 36, "RevokeDragDrop"}, {"OLE2", 37, "DoDragDrop"}, {"OLE2", 38, "CreateOleAdviseHolder"}, 
        {"OLE2", 39, "CreateDataAdviseHolder"}, {"OLE2", 40, "OleCreateMenuDescriptor"}, {"OLE2", 41, "OleSetMenuDescriptor"}, 
        {"OLE2", 42, "OleDestroyMenuDescriptor"}, {"OLE2", 43, "OpenOrCreateStream"}, {"OLE2", 44, "CreateAntiMoniker"}, 
        {"OLE2", 45, "CreatePointerMoniker"}, {"OLE2", 46, "MonikerRelativePathTo"}, {"OLE2", 47, "MonikerCommonPrefixWith"}, 
        {"OLE2", 48, "IsAccelerator"}, {"OLE2", 49, "OleSetClipboard"}, {"OLE2", 50, "OleGetClipboard"}, 
        {"OLE2", 51, "OleDuplicateData"}, {"OLE2", 52, "OleGetIconOfFile"}, {"OLE2", 53, "OleGetIconOfClass"}, 
        {"OLE2", 54, "CreateILockBytesOnHGlobal"}, {"OLE2", 55, "GetHGlobalFromILockBytes"}, {"OLE2", 56, "OleMetafilePictFromIconAndLabel"}, 
        {"OLE2", 57, "GetClassFile"}, {"OLE2", 58, "OleDraw"}, {"OLE2", 59, "OleCreateDefaultHandler"}, 
        {"OLE2", 60, "OleCreateEmbeddingHelper"}, {"OLE2", 61, "OleConvertIStorageToOLESTREAMEx"}, {"OLE2", 62, "OleConvertOLESTREAMToIStorageEx"}, 
        {"OLE2", 63, "SetDocumentBitStg"}, {"OLE2", 64, "GetDocumentBitStg"}, {"OLE2", 65, "WriteOleStg"}, 
        {"OLE2", 66, "ReadOleStg"}, {"OLE2", 67, "OleCreateFromFile"}, {"OLE2", 68, "OleCreateLinkToFile"}, 
        {"OLE2", 69, "CreateDataCache"}, {"OLE2", 70, "OleConvertIStorageToOLESTREAM"}, {"OLE2", 71, "OleConvertOLESTREAMToIStorage"}, 
        {"OLE2", 74, "ReadFmtUserTypeStg"}, {"OLE2", 75, "WriteFmtUserTypeStg"}, {"OLE2", 76, "OleFlushClipboard"}, 
        {"OLE2", 77, "OleIsCurrentClipboard"}, {"OLE2", 78, "OleTranslateAccelerator"}, {"OLE2", 79, "OleDoAutoConvert"}, 
        {"OLE2", 80, "OleGetAutoConvert"}, {"OLE2", 81, "OleSetAutoConvert"}, {"OLE2", 82, "GetConvertStg"}, 
        {"OLE2", 83, "SetConvertStg"}, {"OLE2", 84, "CreateStreamOnHGlobal"}, {"OLE2", 85, "GetHGlobalFromStream"}, 
        {"OLE2", 86, "OleSetContainedObject"}, {"OLE2", 87, "OleNoteObjectVisible"}, {"OLE2", 88, "OleCreateStaticFromData"}, 
        {"OLE2", 89, "OleRegGetUserType"}, {"OLE2", 90, "OleRegGetMiscStatus"}, {"OLE2", 91, "OleRegEnumFormatEtc"}, 
        {"OLE2", 92, "OleRegEnumVerbs"}, {"OLE2", 93, "OleGetEnumFormatEtc"}, {"OLECLI", 2, "OleDelete"}, 
        {"OLECLI", 3, "OleSaveToStream"}, {"OLECLI", 4, "OleLoadFromStream"}, {"OLECLI", 6, "OleClone"}, 
        {"OLECLI", 7, "OleCopyFromLink"}, {"OLECLI", 8, "OleEqual"}, {"OLECLI", 9, "OleQueryLinkFromClip"}, 
        {"OLECLI", 10, "OleQueryCreateFromClip"}, {"OLECLI", 11, "OleCreateLinkFromClip"}, {"OLECLI", 12, "OleCreateFromClip"}, 
        {"OLECLI", 13, "OleCopyToClipboard"}, {"OLECLI", 14, "OleQueryType"}, {"OLECLI", 15, "OleSetHostNames"}, 
        {"OLECLI", 16, "OleSetTargetDevice"}, {"OLECLI", 17, "OleSetBounds"}, {"OLECLI", 18, "OleQueryBounds"}, 
        {"OLECLI", 19, "OleDraw"}, {"OLECLI", 20, "OleQueryOpen"}, {"OLECLI", 21, "OleActivate"}, 
        {"OLECLI", 22, "OleUpdate"}, {"OLECLI", 23, "OleReconnect"}, {"OLECLI", 24, "OleGetLinkUpdateOptions"}, 
        {"OLECLI", 25, "OleSetLinkUpdateOptions"}, {"OLECLI", 26, "OleEnumFormats"}, {"OLECLI", 27, "OleClose"}, 
        {"OLECLI", 28, "OleGetData"}, {"OLECLI", 29, "OleSetData"}, {"OLECLI", 30, "OleQueryProtocol"}, 
        {"OLECLI", 31, "OleQueryOutOfDate"}, {"OLECLI", 32, "OleObjectConvert"}, {"OLECLI", 33, "OleCreateFromTemplate"}, 
        {"OLECLI", 34, "OleCreate"}, {"OLECLI", 35, "OleQueryReleaseStatus"}, {"OLECLI", 36, "OleQueryReleaseError"}, 
        {"OLECLI", 37, "OleQueryReleaseMethod"}, {"OLECLI", 38, "OleCreateFromFile"}, {"OLECLI", 40, "OleRelease"}, 
        {"OLECLI", 41, "OleRegisterClientDoc"}, {"OLECLI", 42, "OleRevokeClientDoc"}, {"OLECLI", 43, "OleRenameClientDoc"}, 
        {"OLECLI", 44, "OleRevertClientDoc"}, {"OLECLI", 45, "OleSavedClientDoc"}, {"OLECLI", 46, "OleRename"}, 
        {"OLECLI", 47, "OleEnumObjects"}, {"OLECLI", 48, "OleQueryName"}, {"OLECLI", 49, "OleSetColorScheme"}, 
        {"OLECLI", 50, "OleRequestData"}, {"OLECLI", 54, "OleLockServer"}, {"OLECLI", 55, "OleUnlockServer"}, 
        {"OLECLI", 56, "OleQuerySize"}, {"OLECLI", 57, "OleExecute"}, {"OLECLI", 58, "OleCreateInvisible"}, 
        {"OLECLI", 59, "OleQueryClientVersion"}, {"OLECLI", 60, "OleIsDcMeta"}, {"OLESVR", 2, "OleRegisterServer"}, 
        {"OLESVR", 3, "OleRevokeServer"}, {"OLESVR", 4, "OleBlockServer"}, {"OLESVR", 5, "OleUnblockServer"}, 
        {"OLESVR", 6, "OleRegisterServerDoc"}, {"OLESVR", 7, "OleRevokeServerDoc"}, {"OLESVR", 8, "OleRenameServerDoc"}, 
        {"OLESVR", 9, "OleRevertServerDoc"}, {"OLESVR", 10, "OleSavedServerDoc"}, {"OLESVR", 11, "OleRevokeObject"}, 
        {"OLESVR", 12, "OleQueryServerVersion"}, {"SHELL", 1, "RegOpenKey"}, {"SHELL", 2, "RegCreateKey"}, 
        {"SHELL", 3, "RegCloseKey"}, {"SHELL", 4, "RegDeleteKey"}, {"SHELL", 5, "RegSetValue"}, 
        {"SHELL", 6, "RegQueryValue"}, {"SHELL", 7, "RegEnumKey"}, {"SHELL", 9, "DragAcceptFiles"}, 
        {"SHELL", 11, "DragQueryFile"}, {"SHELL", 12, "DragFinish"}, {"SHELL", 20, "ShellExecute"}, 
        {"SHELL", 21, "FindExecutable"}, {"SHELL", 22, "ShellAbout"}, {"SHELL", 34, "ExtractIcon"}, 
        {"SHELL", 36, "ExtractAssociatedIcon"}, {"STORAGE", 1, "StgCreateDocfile"}, {"STORAGE", 2, "StgCreateDocfileOnILockBytes"}, 
        {"STORAGE", 3, "StgOpenStorage"}, {"STORAGE", 4, "StgOpenStorageOnILockBytes"}, {"STORAGE", 5, "StgIsStorageFile"}, 
        {"STORAGE", 6, "StgIsStorageILockBytes"}, {"STORAGE", 7, "StgSetTimes"},
        {"WIN87EM", 1, "_fpMath"}, {"WIN87EM", 3, "__WinEm87Info"},
        {"WIN87EM", 4, "__WinEm87Restore"}, {"WIN87EM", 5, "__WinEm87Save"},
        {"USER", 266, "SetMessageQueue"}, {"GDI", 128, "MulDiv"},
        {"KERNEL", 137, "FatalAppExit"}, {"USER", 420, "_wsprintf"},
        {"KERNEL", 348, "hmemcpy"}, {"GDI", 480, "SetViewportOrgEx"}, {"GDI", 481, "SetWindowExtEx"}, {"GDI", 482, "SetWindowOrgEx"}, {"GDI", 483, "MoveToEx"},
        {"GDI", 470, "GetCurrentPositionEx"},
        {"SOUND", 1, "OpenSound"}, {"SOUND", 2, "CloseSound"},
        {"SOUND", 3, "SetVoiceQueueSize"}, {"SOUND", 4, "SetVoiceNote"},
        {"SOUND", 5, "SetVoiceAccent"}, {"SOUND", 6, "SetVoiceEnvelope"},
        {"SOUND", 7, "SetSoundNoise"}, {"SOUND", 8, "SetVoiceSound"},
        {"SOUND", 9, "StartSound"}, {"SOUND", 10, "StopSound"},
        {"SOUND", 11, "WaitSoundState"}, {"SOUND", 12, "SyncAllVoices"},
        {"SOUND", 13, "CountVoiceNotes"}, {"SOUND", 14, "GetThresholdEvent"},
        {"SOUND", 15, "GetThresholdStatus"}, {"SOUND", 16, "SetVoiceThreshold"},
        {"SOUND", 17, "DoBeep"},
        {"USER", 291, "SetWindowsHookEx"}, {"USER", 292, "UnhookWindowsHookEx"},
        {"USER", 293, "CallNextHookEx"},
        {"USER", 171, "WinHelp"},
        {"TOOLHELP", 50, "GlobalHandleToSel"}, 
        {"TOOLHELP", 51, "GlobalFirst"}, {"TOOLHELP", 52, "GlobalNext"}, {"TOOLHELP", 53, "GlobalInfo"}, 
        {"TOOLHELP", 54, "GlobalEntryHandle"}, {"TOOLHELP", 55, "GlobalEntryModule"}, {"TOOLHELP", 56, "LocalInfo"}, 
        {"TOOLHELP", 57, "LocalFirst"}, {"TOOLHELP", 58, "LocalNext"}, {"TOOLHELP", 59, "ModuleFirst"}, 
        {"TOOLHELP", 60, "ModuleNext"}, {"TOOLHELP", 61, "ModuleFindName"}, {"TOOLHELP", 62, "ModuleFindHandle"}, 
        {"TOOLHELP", 63, "TaskFirst"}, {"TOOLHELP", 64, "TaskNext"}, {"TOOLHELP", 65, "TaskFindHandle"}, 
        {"TOOLHELP", 66, "StackTraceFirst"}, {"TOOLHELP", 67, "StackTraceCSIPFirst"}, {"TOOLHELP", 68, "StackTraceNext"}, 
        {"TOOLHELP", 69, "ClassFirst"}, {"TOOLHELP", 70, "ClassNext"}, {"TOOLHELP", 71, "SystemHeapInfo"}, 
        {"TOOLHELP", 72, "MemManInfo"}, {"TOOLHELP", 73, "NotifyRegister"}, {"TOOLHELP", 74, "NotifyUnRegister"}, 
        {"TOOLHELP", 75, "InterruptRegister"}, {"TOOLHELP", 76, "InterruptUnRegister"}, {"TOOLHELP", 77, "TerminateApp"}, 
        {"TOOLHELP", 78, "MemoryRead"}, {"TOOLHELP", 79, "MemoryWrite"}, {"TOOLHELP", 80, "TimerCount"}, 
        {"TOOLHELP", 81, "TaskSetCSIP"}, {"TOOLHELP", 82, "TaskGetCSIP"}, {"TOOLHELP", 83, "TaskSwitch"}, 
        {"USER", 1, "MessageBox"}, {"USER", 5, "InitApp"}, {"USER", 6, "PostQuitMessage"}, {"USER", 7, "ExitWindows"}, 
        {"USER", 10, "SetTimer"}, {"USER", 12, "KillTimer"}, {"USER", 13, "GetTickCount"}, 
        {"USER", 15, "GetCurrentTime"}, {"USER", 16, "ClipCursor"}, {"USER", 17, "GetCursorPos"}, 
        {"USER", 18, "SetCapture"}, {"USER", 19, "ReleaseCapture"}, {"USER", 20, "SetDoubleClickTime"}, 
        {"USER", 21, "GetDoubleClickTime"}, {"USER", 22, "SetFocus"}, {"USER", 23, "GetFocus"}, 
        {"USER", 24, "RemoveProp"}, {"USER", 25, "GetProp"}, {"USER", 26, "SetProp"}, 
        {"USER", 27, "EnumProps"}, {"USER", 28, "ClientToScreen"}, {"USER", 29, "ScreenToClient"}, 
        {"USER", 30, "WindowFromPoint"}, {"USER", 31, "IsIconic"}, {"USER", 32, "GetWindowRect"}, 
        {"USER", 33, "GetClientRect"}, {"USER", 34, "EnableWindow"}, {"USER", 35, "IsWindowEnabled"}, 
        {"USER", 36, "GetWindowText"}, {"USER", 37, "SetWindowText"}, {"USER", 38, "GetWindowTextLength"}, 
        {"USER", 39, "BeginPaint"}, {"USER", 40, "EndPaint"}, {"USER", 41, "CreateWindow"}, 
        {"USER", 42, "ShowWindow"}, {"USER", 43, "CloseWindow"}, {"USER", 44, "OpenIcon"}, 
        {"USER", 45, "BringWindowToTop"}, {"USER", 46, "GetParent"}, {"USER", 47, "IsWindow"}, 
        {"USER", 48, "IsChild"}, {"USER", 49, "IsWindowVisible"}, {"USER", 50, "FindWindow"}, 
        {"USER", 52, "AnyPopup"}, {"USER", 53, "DestroyWindow"}, {"USER", 54, "EnumWindows"}, 
        {"USER", 55, "EnumChildWindows"}, {"USER", 56, "MoveWindow"}, {"USER", 57, "RegisterClass"}, 
        {"USER", 58, "GetClassName"}, {"USER", 59, "SetActiveWindow"}, {"USER", 60, "GetActiveWindow"}, 
        {"USER", 61, "ScrollWindow"}, {"USER", 62, "SetScrollPos"}, {"USER", 63, "GetScrollPos"}, 
        {"USER", 64, "SetScrollRange"}, {"USER", 65, "GetScrollRange"}, {"USER", 66, "GetDC"}, 
        {"USER", 67, "GetWindowDC"}, {"USER", 68, "ReleaseDC"}, {"USER", 69, "SetCursor"}, 
        {"USER", 70, "SetCursorPos"}, {"USER", 71, "ShowCursor"}, {"USER", 72, "SetRect"}, 
        {"USER", 73, "SetRectEmpty"}, {"USER", 74, "CopyRect"}, {"USER", 75, "IsRectEmpty"}, 
        {"USER", 76, "PtInRect"}, {"USER", 77, "OffsetRect"}, {"USER", 78, "InflateRect"}, 
        {"USER", 79, "IntersectRect"}, {"USER", 80, "UnionRect"}, {"USER", 81, "FillRect"}, 
        {"USER", 82, "InvertRect"}, {"USER", 83, "FrameRect"}, {"USER", 84, "DrawIcon"}, 
        {"USER", 85, "DrawText"}, {"USER", 87, "DialogBox"}, {"USER", 88, "EndDialog"}, 
        {"USER", 89, "CreateDialog"}, {"USER", 90, "IsDialogMessage"}, {"USER", 91, "GetDlgItem"}, 
        {"USER", 92, "SetDlgItemText"}, {"USER", 93, "GetDlgItemText"}, {"USER", 94, "SetDlgItemInt"}, 
        {"USER", 95, "GetDlgItemInt"}, {"USER", 96, "CheckRadioButton"}, {"USER", 97, "CheckDlgButton"}, 
        {"USER", 98, "IsDlgButtonChecked"}, {"USER", 99, "DlgDirSelect"}, {"USER", 100, "DlgDirList"}, 
        {"USER", 101, "SendDlgItemMessage"}, {"USER", 102, "AdjustWindowRect"}, {"USER", 103, "MapDialogRect"}, 
        {"USER", 104, "MessageBeep"}, {"USER", 105, "FlashWindow"}, {"USER", 106, "GetKeyState"}, 
        {"USER", 107, "DefWindowProc"}, {"USER", 108, "GetMessage"}, {"USER", 109, "PeekMessage"}, 
        {"USER", 110, "PostMessage"}, {"USER", 111, "SendMessage"}, {"USER", 112, "WaitMessage"}, 
        {"USER", 113, "TranslateMessage"}, {"USER", 114, "DispatchMessage"}, {"USER", 115, "ReplyMessage"}, 
        {"USER", 116, "PostAppMessage"}, {"USER", 117, "WindowFromDC"}, {"USER", 118, "RegisterWindowMessage"}, 
        {"USER", 119, "GetMessagePos"}, {"USER", 120, "GetMessageTime"}, {"USER", 121, "SetWindowsHook"}, 
        {"USER", 122, "CallWindowProc"}, {"USER", 124, "UpdateWindow"}, {"USER", 125, "InvalidateRect"}, 
        {"USER", 126, "InvalidateRgn"}, {"USER", 127, "ValidateRect"}, {"USER", 128, "ValidateRgn"}, 
        {"USER", 129, "GetClassWord"}, {"USER", 130, "SetClassWord"}, {"USER", 131, "GetClassLong"}, 
        {"USER", 132, "SetClassLong"}, {"USER", 133, "GetWindowWord"}, {"USER", 134, "SetWindowWord"}, 
        {"USER", 135, "GetWindowLong"}, {"USER", 136, "SetWindowLong"}, {"USER", 137, "OpenClipboard"}, 
        {"USER", 138, "CloseClipboard"}, {"USER", 139, "EmptyClipboard"}, {"USER", 140, "GetClipboardOwner"}, 
        {"USER", 141, "SetClipboardData"}, {"USER", 142, "GetClipboardData"}, {"USER", 143, "CountClipboardFormats"}, 
        {"USER", 144, "EnumClipboardFormats"}, {"USER", 145, "RegisterClipboardFormat"}, {"USER", 146, "GetClipboardFormatName"}, 
        {"USER", 147, "SetClipboardViewer"}, {"USER", 148, "GetClipboardViewer"}, {"USER", 149, "ChangeClipboardChain"}, 
        {"USER", 150, "LoadMenu"}, {"USER", 151, "CreateMenu"}, {"USER", 152, "DestroyMenu"}, 
        {"USER", 153, "ChangeMenu"}, {"USER", 154, "CheckMenuItem"}, {"USER", 155, "EnableMenuItem"}, {"USER", 156, "GetSystemMenu"}, 
        {"USER", 157, "GetMenu"}, {"USER", 158, "SetMenu"}, {"USER", 159, "GetSubMenu"}, 
        {"USER", 160, "DrawMenuBar"}, {"USER", 161, "GetMenuString"}, {"USER", 162, "HiliteMenuItem"}, 
        {"USER", 163, "CreateCaret"}, {"USER", 164, "DestroyCaret"}, {"USER", 165, "SetCaretPos"}, 
        {"USER", 166, "HideCaret"}, {"USER", 167, "ShowCaret"}, {"USER", 168, "SetCaretBlinkTime"}, 
        {"USER", 169, "GetCaretBlinkTime"}, {"USER", 170, "ArrangeIconicWindows"}, {"USER", 172, "SwitchToThisWindow"}, 
        {"USER", 173, "LoadCursor"}, {"USER", 174, "LoadIcon"}, {"USER", 175, "LoadBitmap"}, 
        {"USER", 176, "LoadString"}, {"USER", 177, "LoadAccelerators"}, {"USER", 178, "TranslateAccelerator"}, 
        {"USER", 179, "GetSystemMetrics"}, {"USER", 180, "GetSysColor"}, {"USER", 181, "SetSysColors"}, 
        {"USER", 183, "GetCaretPos"}, {"USER", 185, "GrayString"}, {"USER", 186, "SwapMouseButton"}, 
        {"USER", 187, "EndMenu"}, {"USER", 188, "SetSysModalWindow"}, {"USER", 189, "GetSysModalWindow"}, 
        {"USER", 190, "GetUpdateRect"}, {"USER", 191, "ChildWindowFromPoint"}, {"USER", 192, "InSendMessage"}, 
        {"USER", 193, "IsClipboardFormatAvailable"}, {"USER", 194, "DlgDirSelectComboBox"}, {"USER", 195, "DlgDirListComboBox"}, 
        {"USER", 196, "TabbedTextOut"}, {"USER", 197, "GetTabbedTextExtent"}, {"USER", 200, "OpenComm"}, 
        {"USER", 201, "SetCommState"}, {"USER", 202, "GetCommState"}, {"USER", 203, "GetCommError"}, 
        {"USER", 204, "ReadComm"}, {"USER", 205, "WriteComm"}, {"USER", 206, "TransmitCommChar"}, 
        {"USER", 207, "CloseComm"}, {"USER", 210, "SetCommBreak"}, {"USER", 211, "ClearCommBreak"}, 
        {"USER", 212, "UngetCommChar"}, {"USER", 213, "BuildCommDCB"}, {"USER", 214, "EscapeCommFunction"}, 
        {"USER", 215, "FlushComm"}, {"USER", 218, "DialogBoxIndirect"}, {"USER", 219, "CreateDialogIndirect"}, 
        {"USER", 220, "LoadMenuIndirect"}, {"USER", 221, "ScrollDC"}, {"USER", 222, "GetKeyboardState"}, 
        {"USER", 223, "SetKeyboardState"}, {"USER", 224, "GetWindowTask"}, {"USER", 225, "EnumTaskWindows"}, 
        {"USER", 227, "GetNextDlgGroupItem"}, {"USER", 228, "GetNextDlgTabItem"}, {"USER", 229, "GetTopWindow"}, 
        {"USER", 230, "GetNextWindow"}, {"USER", 232, "SetWindowPos"}, {"USER", 233, "SetParent"}, 
        {"USER", 234, "UnhookWindowsHook"}, {"USER", 236, "GetCapture"}, {"USER", 237, "GetUpdateRgn"}, 
        {"USER", 238, "ExcludeUpdateRgn"}, {"USER", 239, "DialogBoxParam"}, {"USER", 240, "DialogBoxIndirectParam"}, 
        {"USER", 241, "CreateDialogParam"}, {"USER", 242, "CreateDialogIndirectParam"}, {"USER", 243, "GetDialogBaseUnits"}, 
        {"USER", 244, "EqualRect"}, {"USER", 245, "EnableCommNotification"}, {"USER", 246, "ExitWindowsExec"}, 
        {"USER", 247, "GetCursor"}, {"USER", 248, "GetOpenClipboardWindow"}, {"USER", 249, "GetAsyncKeyState"}, 
        {"USER", 250, "GetMenuState"}, {"USER", 258, "MapWindowPoints"}, {"USER", 259, "BeginDeferWindowPos"}, 
        {"USER", 260, "DeferWindowPos"}, {"USER", 261, "EndDeferWindowPos"}, {"USER", 262, "GetWindow"}, 
        {"USER", 263, "GetMenuItemCount"}, {"USER", 264, "GetMenuItemID"}, {"USER", 267, "ShowScrollBar"}, 
        {"USER", 268, "GlobalAddAtom"}, {"USER", 269, "GlobalDeleteAtom"}, {"USER", 270, "GlobalFindAtom"}, 
        {"USER", 271, "GlobalGetAtomName"}, {"USER", 272, "IsZoomed"}, {"USER", 277, "GetDlgCtrlID"}, 
        {"USER", 282, "SelectPalette"}, {"USER", 283, "RealizePalette"}, {"USER", 284, "GetFreeSystemResources"}, 
        {"USER", 286, "GetDesktopWindow"}, {"USER", 287, "GetLastActivePopup"}, {"USER", 288, "GetMessageExtraInfo"}, 
        {"USER", 290, "RedrawWindow"}, {"USER", 294, "LockWindowUpdate"}, {"USER", 308, "DefDlgProc"}, 
        {"USER", 309, "GetClipCursor"}, {"USER", 331, "EnableHardwareInput"}, {"USER", 334, "GetQueueStatus"}, 
        {"USER", 335, "GetInputState"}, {"USER", 359, "GetDCEx"}, {"USER", 370, "GetWindowPlacement"}, 
        {"USER", 371, "SetWindowPlacement"}, {"USER", 373, "SubtractRect"}, {"USER", 382, "SetWindowContextHelpId"}, 
        {"USER", 383, "GetWindowContextHelpId"}, {"USER", 384, "SetMenuContextHelpId"}, {"USER", 385, "GetMenuContextHelpId"}, 
        {"USER", 394, "DrawIconEx"}, {"USER", 395, "GetIconInfo"}, {"USER", 399, "ChildWindowFromPointEx"}, 
        {"USER", 402, "GetPriorityClipboardFormat"}, {"USER", 403, "UnregisterClass"}, {"USER", 404, "GetClassInfo"}, 
        {"USER", 406, "CreateCursor"}, {"USER", 407, "CreateIcon"}, {"USER", 410, "InsertMenu"}, 
        {"USER", 411, "AppendMenu"}, {"USER", 412, "RemoveMenu"}, {"USER", 413, "DeleteMenu"}, 
        {"USER", 414, "ModifyMenu"}, {"USER", 415, "CreatePopupMenu"}, {"USER", 416, "TrackPopupMenu"}, 
        {"USER", 417, "GetMenuCheckMarkDimensions"}, {"USER", 418, "SetMenuItemBitmaps"}, {"USER", 421, "wvsprintf"}, 
        {"USER", 428, "TileWindows"}, {"USER", 429, "CascadeWindows"}, {"USER", 430, "lstrcmp"}, 
        {"USER", 431, "AnsiUpper"}, {"USER", 432, "AnsiLower"}, {"USER", 433, "IsCharAlpha"}, 
        {"USER", 434, "IsCharAlphaNumeric"}, {"USER", 435, "IsCharUpper"}, {"USER", 436, "IsCharLower"}, 
        {"USER", 437, "AnsiUpperBuff"}, {"USER", 438, "AnsiLowerBuff"}, {"USER", 441, "InsertMenuItem"}, 
        {"USER", 443, "GetMenuItemInfo"}, {"USER", 445, "DefFrameProc"}, {"USER", 446, "SetMenuItemInfo"}, 
        {"USER", 447, "DefMDIChildProc"}, {"USER", 448, "DrawAnimatedRects"}, {"USER", 451, "TranslateMDISysAccel"}, 
        {"USER", 452, "CreateWindowEx"}, {"USER", 457, "DestroyIcon"}, {"USER", 458, "DestroyCursor"}, 
        {"USER", 466, "DrawFocusRect"}, {"USER", 471, "lstrcmpi"}, {"USER", 472, "AnsiNext"}, 
        {"USER", 473, "AnsiPrev"}, {"USER", 475, "SetScrollInfo"}, {"USER", 476, "GetScrollInfo"}, 
        {"USER", 479, "MenuItemFromPoint"}, {"USER", 482, "EnableScrollBar"}, {"USER", 483, "SystemParametersInfo"}, 
        {"CTL3D", 1, "Ctl3dGetVer"}, {"CTL3D", 2, "Ctl3dRegister"},
        {"CTL3D", 3, "Ctl3dAutoSubclass"}, {"CTL3D", 4, "Ctl3dUnregister"},
        {"CTL3D", 5, "Ctl3dSubclassDlg"}, {"CTL3D", 6, "Ctl3dSubclassCtl"},
        {"CTL3D", 7, "Ctl3dCtlColor"}, {"CTL3D", 12, "Ctl3dSubclassDlgEx"},
        {"CTL3D", 16, "Ctl3dCtlColorEx"},
        {"USER", 499, "WNetErrorText"}, {"USER", 501, "WNetOpenJob"},
        {"USER", 502, "WNetCloseJob"}, {"USER", 503, "WNetAbortJob"},
        {"USER", 504, "WNetHoldJob"}, {"USER", 505, "WNetReleaseJob"},
        {"USER", 506, "WNetCancelJob"}, {"USER", 507, "WNetSetJobCopies"},
        {"USER", 508, "WNetWatchQueue"}, {"USER", 509, "WNetUnwatchQueue"},
        {"USER", 510, "WNetLockQueueData"},
        {"USER", 511, "WNetUnlockQueueData"},
        {"USER", 512, "WNetGetConnection"}, {"USER", 513, "WNetGetCaps"},
        {"USER", 514, "WNetDeviceMode"}, {"USER", 515, "WNetBrowseDialog"},
        {"USER", 516, "WNetGetUser"}, {"USER", 517, "WNetAddConnection"},
        {"USER", 518, "WNetCancelConnection"}, {"USER", 519, "WNetGetError"},
        {"USER", 524, "WNetWriteJob"},
        {"USER", 600, "GetShellWindow"}, {"USER", 606, "FormatMessage"}, {"USER", 608, "GetForegroundWindow"}, 
        {"USER", 609, "SetForegroundWindow"}, {"USER", 640, "MsgWaitForMultipleObjects"}, {"USER", 663, "GetMenuDefaultItem"}, 
        {"USER", 664, "SetMenuDefaultItem"}, {"USER", 666, "CheckMenuRadioItem"}, {"VER", 6, "GetFileVersionInfoSize"}, 
        {"VER", 7, "GetFileVersionInfo"}, {"VER", 8, "VerFindFile"}, {"VER", 9, "VerInstallFile"}, 
        {"VER", 10, "VerLanguageName"}, {"VER", 11, "VerQueryValue"}, {"WIN32S16", 3, "CreateProcess"}, 
        {"WIN32S16", 10, "GetLastError"}, {"WIN32S16", 11, "CloseHandle"}, {"WIN32S16", 14, "GetExitCodeProcess"}, 
        {"WIN32S16", 15, "OpenProcess"}, {"WINSOCK", 1, "accept"}, {"WINSOCK", 2, "bind"}, 
        {"WINSOCK", 3, "closesocket"}, {"WINSOCK", 4, "connect"}, {"WINSOCK", 5, "getpeername"}, 
        {"WINSOCK", 6, "getsockname"}, {"WINSOCK", 7, "getsockopt"}, {"WINSOCK", 8, "htonl"}, 
        {"WINSOCK", 9, "htons"}, {"WINSOCK", 10, "inet_addr"}, {"WINSOCK", 11, "inet_ntoa"}, 
        {"WINSOCK", 12, "ioctlsocket"}, {"WINSOCK", 13, "listen"}, {"WINSOCK", 14, "ntohl"}, 
        {"WINSOCK", 15, "ntohs"}, {"WINSOCK", 16, "recv"}, {"WINSOCK", 17, "recvfrom"}, 
        {"WINSOCK", 18, "select"}, {"WINSOCK", 19, "send"}, {"WINSOCK", 20, "sendto"}, 
        {"WINSOCK", 21, "setsockopt"}, {"WINSOCK", 22, "shutdown"}, {"WINSOCK", 23, "socket"}, 
        {"WINSOCK", 51, "gethostbyaddr"}, {"WINSOCK", 52, "gethostbyname"}, {"WINSOCK", 53, "getprotobyname"}, 
        {"WINSOCK", 54, "getprotobynumber"}, {"WINSOCK", 55, "getservbyname"}, {"WINSOCK", 56, "getservbyport"}, 
        {"WINSOCK", 57, "gethostname"}, {"WINSOCK", 101, "WSAAsyncSelect"}, {"WINSOCK", 102, "WSAAsyncGetHostByAddr"}, 
        {"WINSOCK", 103, "WSAAsyncGetHostByName"}, {"WINSOCK", 104, "WSAAsyncGetProtoByNumber"}, {"WINSOCK", 105, "WSAAsyncGetProtoByName"}, 
        {"WINSOCK", 106, "WSAAsyncGetServByPort"}, {"WINSOCK", 107, "WSAAsyncGetServByName"}, {"WINSOCK", 108, "WSACancelAsyncRequest"}, 
        {"WINSOCK", 109, "WSASetBlockingHook"}, {"WINSOCK", 110, "WSAUnhookBlockingHook"}, {"WINSOCK", 111, "WSAGetLastError"}, 
        {"WINSOCK", 112, "WSASetLastError"}, {"WINSOCK", 113, "WSACancelBlockingCall"}, {"WINSOCK", 114, "WSAIsBlocking"}, 
        {"WINSOCK", 115, "WSAStartup"}, {"WINSOCK", 116, "WSACleanup"}, {"WINSOCK", 151, "__WSAFDIsSet"}, 
    };
    for (const auto& e : table)
        if (e.ord == ord && mod == e.mod) return e.name;
    return "";
}

// ---------------------------------------------------------------------------
// 第二輪輔助：選單/對話框範本、控制項、訊息轉換
// ---------------------------------------------------------------------------
static std::wstring UpperWide(std::wstring s) {
    for (auto& ch : s) ch = towupper(ch);
    return s;
}
static bool IsControlClass(const std::wstring& cls) {
    std::wstring u = UpperWide(cls);
    return u == L"BUTTON" || u == L"EDIT" || u == L"STATIC" ||
           u == L"LISTBOX" || u == L"COMBOBOX" || u == L"SCROLLBAR" ||
           // BWCC（Borland 自訂控制項）攔截子集：類別對映宿主控制項，
           // 外觀為標準控制項非 Borland 立體樣式（明標降級）
           u == L"BORBTN" || u == L"BORRADIO" || u == L"BORCHECK" ||
           u == L"BORSTATIC" || u == L"BORSHADE" || u == L"BORPANEL";
}
// BWCC 類別 -> 宿主控制項類別
static std::wstring HostControlClass(const std::wstring& cls) {
    std::wstring u = UpperWide(cls);
    if (u == L"BORBTN" || u == L"BORRADIO" || u == L"BORCHECK")
        return L"BUTTON";
    if (u == L"BORSTATIC" || u == L"BORSHADE" || u == L"BORPANEL")
        return L"STATIC";
    return u;
}
static HFONT DefaultGuiFont() {
    // -11px：Win3.1 dialog base unit y*2=16px 高 STATIC，
    // -13px 以上字型行高超過 16px 裁切（Castle splash 根因）
    static HFONT font = CreateFontW(-11, 0, 0, 0, FW_NORMAL, FALSE, FALSE,
                                    FALSE, DEFAULT_CHARSET, OUT_DEFAULT_PRECIS,
                                    CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY,
                                    DEFAULT_PITCH | FF_DONTCARE,
                                    L"Microsoft JhengHei UI");
    return font;
}
// BS_GROUPBOX 自繪：Wine BUTTON groupbox 內部以黑底填滿
// （Hangman 實測），改宿主自繪類別灰底+框線+標題
static LRESULT CALLBACK GroupBoxProc(HWND hwnd, UINT msg, WPARAM wp,
                                     LPARAM lp) {
    if (msg == WM_PAINT) {
        PAINTSTRUCT ps;
        HDC dc = BeginPaint(hwnd, &ps);
        RECT rc; GetClientRect(hwnd, &rc);
        HBRUSH face = CreateSolidBrush(RGB(192, 192, 192));
        FillRect(dc, &rc, face);
        DeleteObject(face);
        wchar_t text[256] = {};
        GetWindowTextW(hwnd, text, 255);
        HFONT oldFont = (HFONT)SelectObject(dc, DefaultGuiFont());
        SIZE sz{};
        GetTextExtentPoint32W(dc, text, (int)wcslen(text), &sz);
        int top = sz.cy / 2;
        RECT fr = {0, top, rc.right - 1, rc.bottom - 1};
        HBRUSH gray = CreateSolidBrush(RGB(128, 128, 128));
        FrameRect(dc, &fr, gray);
        DeleteObject(gray);
        RECT wr = {1, top + 1, rc.right - 2, rc.bottom - 2};
        HBRUSH white = CreateSolidBrush(RGB(255, 255, 255));
        FrameRect(dc, &wr, white);
        DeleteObject(white);
        SetBkColor(dc, RGB(192, 192, 192));
        SetTextColor(dc, RGB(0, 0, 0));
        TextOutW(dc, 8, 0, text, (int)wcslen(text));
        SelectObject(dc, oldFont);
        EndPaint(hwnd, &ps);
        return 0;
    }
    if (msg == WM_ERASEBKGND) return 1;
    if (msg == WM_SETTEXT) {
        LRESULT r = DefWindowProcW(hwnd, msg, wp, lp);
        InvalidateRect(hwnd, nullptr, TRUE);
        return r;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}
// SS_BLACKFRAME 等 frame/rect static 自繪（第十六輪）：HEARTS
// PLAYERS 對話框 template 證實 id102-105 style=0x50000007
// （SS_BLACKFRAME 只畫框），Wine STATIC 卻整塊填黑蓋住玩家名
// 文字 static。frame 只畫框線+face 底，rect 才填滿。
static LRESULT CALLBACK StaticFrameProc(HWND hwnd, UINT msg, WPARAM wp,
                                        LPARAM lp) {
    if (msg == WM_PAINT) {
        PAINTSTRUCT ps;
        HDC dc = BeginPaint(hwnd, &ps);
        RECT rc; GetClientRect(hwnd, &rc);
        DWORD type = GetWindowLongW(hwnd, GWL_STYLE) & 0x1F;
        COLORREF col = (type == SS_BLACKRECT || type == SS_BLACKFRAME)
                           ? RGB(0, 0, 0)
                       : (type == SS_GRAYRECT || type == SS_GRAYFRAME)
                           ? RGB(128, 128, 128)
                           : RGB(255, 255, 255);
        bool isRect = type == SS_BLACKRECT || type == SS_GRAYRECT ||
                      type == SS_WHITERECT;
        {
            HBRUSH br = CreateSolidBrush(isRect ? col
                                                : RGB(192, 192, 192));
            FillRect(dc, &rc, br);
            DeleteObject(br);
        }
        if (!isRect) {
            HBRUSH fb = CreateSolidBrush(col);
            FrameRect(dc, &rc, fb);
            DeleteObject(fb);
        }
        EndPaint(hwnd, &ps);
        // frame 填底可能蓋住框內文字 static（重繪順序不利，
        // HEARTS 玩家名實測）：重繪重疊的兄弟 STATIC 文字
        if (!isRect && GetParent(hwnd)) {
            RECT fr; GetWindowRect(hwnd, &fr);
            for (HWND sib = GetWindow(GetParent(hwnd), GW_CHILD); sib;
                 sib = GetWindow(sib, GW_HWNDNEXT)) {
                if (sib == hwnd || !IsWindowVisible(sib)) continue;
                wchar_t cn[64] = {};
                GetClassNameW(sib, cn, 63);
                if (_wcsicmp(cn, L"Static") != 0) continue;
                RECT sr, inter;
                GetWindowRect(sib, &sr);
                if (IntersectRect(&inter, &fr, &sr)) {
                    InvalidateRect(sib, nullptr, TRUE);
                    UpdateWindow(sib);
                }
            }
        }
        return 0;
    }
    if (msg == WM_ERASEBKGND) return 1;
    return DefWindowProcW(hwnd, msg, wp, lp);
}
static HICON LoadGuestIcon(NeModule& mod, int id, const std::string& rname);
static HBITMAP BitmapFromResource(const std::vector<uint8_t>& data);
static HWND CreateGuestControl(const std::wstring& cls,
                               const std::wstring& title, DWORD style,
                               int x, int y, int w, int h, HWND parent,
                               int id) {
    std::wstring hostCls = HostControlClass(cls);
    std::wstring upperCls = UpperWide(cls);
    bool isGroupBox = hostCls == L"BUTTON" &&
                      (style & 0x0F) == BS_GROUPBOX;
    // BWCC 面板（第十八輪 Kloks）：BorShade/BorPanel 與面板型
    // BorBtn（style 0x1000）是背景面板，低位是 BWCC 型別不是
    // SS_*/BS_*；當灰框面板自繪並沉底，避免蓋住先建的文字
    bool isBorPanel = upperCls == L"BORSHADE" || upperCls == L"BORPANEL" ||
                      (upperCls == L"BORBTN" && (style & 0x1000));
    std::wstring ctlTitle = title;
    if (isBorPanel) {
        style = (style & ~0x1Fu) | SS_GRAYFRAME;
        if (upperCls == L"BORBTN") ctlTitle.clear();
    } else if (upperCls == L"BORBTN") {
        style &= ~0x9000u;  // 剝 BWCC bitmap/面板 bits
        // title="Button" 是 BWCC 佔位字，原版依 ID 換字
        // （1=OK/2=Cancel/998=Help 為推定，明標）
        if (ctlTitle == L"Button") {
            if (id == 1) ctlTitle = L"OK";
            else if (id == 2) ctlTitle = L"Cancel";
            else if (id == 998) ctlTitle = L"Help";
        }
    }
    DWORD ssType = style & 0x1F;
    bool isStaticFrame = isBorPanel || (hostCls == L"STATIC" &&
        (ssType == SS_BLACKRECT || ssType == SS_GRAYRECT ||
         ssType == SS_WHITERECT || ssType == SS_BLACKFRAME ||
         ssType == SS_GRAYFRAME || ssType == SS_WHITEFRAME));
    if (isStaticFrame) {
        static bool sfReg = false;
        if (!sfReg) {
            WNDCLASSW wc{};
            wc.lpfnWndProc = StaticFrameProc;
            wc.hInstance = g_inst;
            wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
            wc.hbrBackground = CreateSolidBrush(RGB(192, 192, 192));
            wc.lpszClassName = L"Win16StaticFrame";
            RegisterClassW(&wc);
            sfReg = true;
        }
        hostCls = L"Win16StaticFrame";
    }
    if (isGroupBox) {
        static bool gbReg = false;
        if (!gbReg) {
            WNDCLASSW wc{};
            wc.lpfnWndProc = GroupBoxProc;
            wc.hInstance = g_inst;
            wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
            wc.hbrBackground = CreateSolidBrush(RGB(192, 192, 192));
            wc.lpszClassName = L"Win16GroupBox";
            RegisterClassW(&wc);
            gbReg = true;
        }
        hostCls = L"Win16GroupBox";
    }
    // 尊重 guest WS_VISIBLE：強制顯示隱藏控制項會蓋住兄弟
    // （Casino owner-draw「Hand Over」無 WS_VISIBLE 被顯示重疊）
    HWND hwnd = CreateWindowExW(0, hostCls.c_str(), ctlTitle.c_str(),
                                (isGroupBox ? (style & ~0x0Fu) : style) |
                                    WS_CHILD | WS_CLIPSIBLINGS,
                                x, y, w, h,
                                parent, (HMENU)(UINT_PTR)id, g_inst, nullptr);
    if (hwnd) {
        SendMessageW(hwnd, WM_SETFONT, (WPARAM)DefaultGuiFont(), TRUE);
        g_controlId[hwnd] = id;
        g_controlParent[hwnd] = parent;
        GuestHwnd(hwnd);
        if (style & WS_VISIBLE) ShowWindow(hwnd, SW_SHOW);
        // BS_GROUPBOX/SS frame 降至 z-order 底層，避免蓋兄弟
        // 控制項（Hangman group box、HEARTS 玩家名文字）
        if (isGroupBox || isStaticFrame)
            SetWindowPos(hwnd, HWND_BOTTOM, 0, 0, 0, 0,
                         SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
        // SS_ICON/SS_BITMAP（第十八輪 TetWin）：title 是資源名稱/id，
        // 宿主 STATIC 無此資源故空白；從 guest 資源載入後 STM_SETICON
        if (hostCls == L"STATIC" && ssType == SS_ICON) {
            std::string name = FromWide(title);
            int iconId = -1;
            std::string rname;
            if (!name.empty() && name[0] == '#')
                iconId = atoi(name.c_str() + 1);
            else if (!name.empty() &&
                     name.find_first_not_of("0123456789") == std::string::npos)
                iconId = atoi(name.c_str());
            else
                rname = name;
            HICON icon = nullptr;
            if (iconId >= 32512)  // 系統圖示
                icon = LoadIconW(nullptr, MAKEINTRESOURCEW(iconId));
            else
                icon = LoadGuestIcon(g_ne, iconId, rname);
            if (icon) SendMessageW(hwnd, STM_SETICON, (WPARAM)icon, 0);
        } else if (hostCls == L"STATIC" && ssType == SS_BITMAP) {
            std::string name = FromWide(title);
            int bmpId = -1;
            std::string rname;
            if (!name.empty() && name[0] == '#')
                bmpId = atoi(name.c_str() + 1);
            else if (!name.empty() &&
                     name.find_first_not_of("0123456789") == std::string::npos)
                bmpId = atoi(name.c_str());
            else
                rname = name;
            const NeResource* r = FindResIn(g_ne, 2, bmpId, rname);
            if (r) {
                HBITMAP bmp = BitmapFromResource(r->data);
                if (bmp)
                    SendMessageW(hwnd, STM_SETIMAGE, IMAGE_BITMAP,
                                 (LPARAM)bmp);
            }
        }
        InvalidateRect(hwnd, nullptr, TRUE);
    }
    return hwnd;
}

// MENU template（Win16）：WORD version, WORD offset, items...
static uint16_t ParseMenuItems(const std::vector<uint8_t>& d, size_t& p) {
    uint16_t menu = NewGuestMenu();
    while (p + 2 <= d.size()) {
        uint16_t flags = d[p] | (d[p + 1] << 8);
        p += 2;
        GuestMenuItem item;
        item.flags = flags & ~MF_END;
        if (!(flags & MF_POPUP)) {
            if (p + 2 > d.size()) break;
            item.id = d[p] | (d[p + 1] << 8);
            p += 2;
        }
        std::string text;
        while (p < d.size() && d[p]) text.push_back((char)d[p++]);
        p++;  // NUL
        item.text = ToWide(text);
        if (flags & MF_POPUP)
            item.submenu = ParseMenuItems(d, p);
        g_menus[menu].items.push_back(item);
        if (flags & MF_END) break;
    }
    return menu;
}
// Borland 舊式選單 template（第十三輪，BACKGAMM/Checkers 實測）：
// 無 version header，item = BYTE flags（MF_POPUP 0x10 / MF_END 0x80 /
// MF_GRAYED 0x01），非 popup 再跟 WORD id，後接 NUL 結尾文字；
// separator 為 flags=0 id=0 空文字。文字開頭 \b 為右對齊標記。
static uint16_t ParseMenuItemsByte(const std::vector<uint8_t>& d, size_t& p) {
    uint16_t menu = NewGuestMenu();
    while (p < d.size()) {
        uint8_t flags = d[p++];
        GuestMenuItem item;
        item.flags = flags & ~MF_END;
        if (!(flags & MF_POPUP)) {
            if (p + 2 > d.size()) break;
            item.id = d[p] | (d[p + 1] << 8);
            p += 2;
        }
        std::string text;
        while (p < d.size() && d[p]) text.push_back((char)d[p++]);
        p++;  // NUL
        if (item.id == 0 && text.empty() && !(flags & MF_POPUP))
            item.flags |= MF_SEPARATOR;
        item.text = ToWide(text);
        if (flags & MF_POPUP)
            item.submenu = ParseMenuItemsByte(d, p);
        g_menus[menu].items.push_back(item);
        if (flags & MF_END) break;
    }
    return menu;
}
static uint16_t ParseMenuTemplate(const std::vector<uint8_t>& d) {
    if (d.size() < 4) return 0;
    uint16_t version = d[0] | (d[1] << 8);
    uint16_t offset = d[2] | (d[3] << 8);
    if (version != 0 || offset > d.size()) {
        size_t p = 0;
        return ParseMenuItemsByte(d, p);
    }
    size_t p = 4 + offset;
    return ParseMenuItems(d, p);
}

// 資源名稱參數：far ptr（sel=0 時 off=id）-> id 或 name
static void ResNameArg(uint16_t sel, uint16_t off, int& id, std::string& name) {
    if (!sel) { id = off; name.clear(); }
    else { id = -1; name = g_mem.ReadStr(sel, off); }
}

// 1bpp 資源建真 monochrome bitmap（第十八輪 Patuman）：烘成彩色
// 會失去 mono→color BitBlt 以 text/bk 色著色的 Win16 語意。
// DIB bits bottom-up/DWORD 對齊列，device bitmap top-down/WORD 對齊。
static HBITMAP MonoBitmapFromDib(int w, int h, const uint8_t* bits,
                                 size_t avail, bool topDown) {
    if (w <= 0 || h <= 0) return nullptr;
    int dibRow = ((w + 31) / 32) * 4;
    int devRow = ((w + 15) / 16) * 2;
    if (avail < (size_t)dibRow * h) return nullptr;
    std::vector<uint8_t> dev((size_t)devRow * h, 0);
    for (int y = 0; y < h; ++y) {
        int sy = topDown ? y : (h - 1 - y);
        memcpy(&dev[(size_t)y * devRow], bits + (size_t)sy * dibRow,
               std::min(dibRow, devRow));
    }
    return CreateBitmap(w, h, 1, 1, dev.data());
}
static HBITMAP BitmapFromResource(const std::vector<uint8_t>& data) {
    const uint8_t* p = data.data();
    size_t len = data.size();
    if (len > 14 && p[0] == 'B' && p[1] == 'M') { p += 14; len -= 14; }
    if (len < 12) return nullptr;
    uint32_t hdrSize = p[0] | (p[1] << 8) | (p[2] << 16) |
                       ((uint32_t)p[3] << 24);
    HDC dc = GetDC(nullptr);
    HBITMAP bmp = nullptr;
    if (hdrSize == 12) {
        // BITMAPCOREHEADER（Taipei 標題/Video Poker 黑牌實測）：
        // 轉 BITMAPINFOHEADER，RGBTRIPLE 色表轉 RGBQUAD，
        // bits 在 12+colors*3（舊版誤算偏移 22 bytes 畫面捲繞）
        int w = p[4] | (p[5] << 8);
        int h = p[6] | (p[7] << 8);
        int planes = p[8] | (p[9] << 8);
        int bpp = p[10] | (p[11] << 8);
        int colors = bpp <= 8 ? (1 << bpp) : 0;
        std::vector<uint8_t> buf(sizeof(BITMAPINFOHEADER) + colors * 4, 0);
        BITMAPINFO* bmi = (BITMAPINFO*)buf.data();
        bmi->bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
        bmi->bmiHeader.biWidth = w;
        bmi->bmiHeader.biHeight = h;
        bmi->bmiHeader.biPlanes = (WORD)planes;
        bmi->bmiHeader.biBitCount = (WORD)bpp;
        bmi->bmiHeader.biCompression = BI_RGB;
        for (int i = 0; i < colors; ++i) {
            const uint8_t* t = p + 12 + i * 3;
            if (t + 3 > p + len) break;
            bmi->bmiColors[i].rgbBlue = t[0];
            bmi->bmiColors[i].rgbGreen = t[1];
            bmi->bmiColors[i].rgbRed = t[2];
            bmi->bmiColors[i].rgbReserved = 0;
        }
        const void* bits = p + 12 + colors * 3;
        if (bpp == 1 && (const uint8_t*)bits < p + len)
            bmp = MonoBitmapFromDib(w, h, (const uint8_t*)bits,
                                    len - (12 + colors * 3), false);
        else if ((const uint8_t*)bits < p + len)
            bmp = CreateDIBitmap(dc, &bmi->bmiHeader, CBM_INIT, bits, bmi,
                                 DIB_RGB_COLORS);
    } else {
        if (len < sizeof(BITMAPINFOHEADER)) { ReleaseDC(nullptr, dc); return nullptr; }
        const BITMAPINFO* bmi = (const BITMAPINFO*)p;
        int colors = 0;
        if (bmi->bmiHeader.biBitCount <= 8)
            colors = bmi->bmiHeader.biClrUsed
                         ? bmi->bmiHeader.biClrUsed
                         : (1 << bmi->bmiHeader.biBitCount);
        const void* bits = p + sizeof(BITMAPINFOHEADER) + colors * 4;
        if (bmi->bmiHeader.biBitCount == 1 &&
            bmi->bmiHeader.biCompression == BI_RGB &&
            (const uint8_t*)bits < p + len)
            bmp = MonoBitmapFromDib(
                bmi->bmiHeader.biWidth, abs(bmi->bmiHeader.biHeight),
                (const uint8_t*)bits,
                len - (sizeof(BITMAPINFOHEADER) + colors * 4),
                bmi->bmiHeader.biHeight < 0);
        else if ((const uint8_t*)bits < p + len)
            bmp = CreateDIBitmap(dc, &bmi->bmiHeader, CBM_INIT, bits, bmi,
                                 DIB_RGB_COLORS);
    }
    ReleaseDC(nullptr, dc);
    return bmp;
}

// SendMessage 字串參數轉換（lParam 為 far ptr 的訊息）
static uint32_t GuestSendMessage(HWND hwnd, uint16_t msg, uint16_t wp,
                                 uint32_t lp) {
    if (!hwnd) return 0;
    // MDI 訊息（WM_MDICREATE..WM_MDIREFRESHMENU）送到 MDICLIENT 時攔截
    if (msg >= WM_MDICREATE && msg <= WM_MDIREFRESHMENU &&
        g_mdiClients.count(hwnd)) {
        uint16_t lpSel = lp >> 16, lpOff = lp & 0xFFFF;
        switch (msg) {
            case WM_MDICREATE: {
                // MDICREATESTRUCT16: szClass(4) szTitle(4) hOwner
                // x y cx cy style(dword) lParam(dword) = 28 bytes
                uint16_t cSel = g_mem.Read16(lpSel, (uint16_t)(lpOff + 2));
                uint16_t cOff = g_mem.Read16(lpSel, lpOff);
                uint16_t tSel = g_mem.Read16(lpSel, (uint16_t)(lpOff + 6));
                uint16_t tOff = g_mem.Read16(lpSel, (uint16_t)(lpOff + 4));
                std::wstring cls = ToWide(g_mem.ReadStr(cSel, cOff));
                std::wstring title = ToWide(g_mem.ReadStr(tSel, tOff));
                int x = (int16_t)g_mem.Read16(lpSel, (uint16_t)(lpOff + 10));
                int y = (int16_t)g_mem.Read16(lpSel, (uint16_t)(lpOff + 12));
                int w = (int16_t)g_mem.Read16(lpSel, (uint16_t)(lpOff + 14));
                int h = (int16_t)g_mem.Read16(lpSel, (uint16_t)(lpOff + 16));
                DWORD style = g_mem.Read32(lpSel, (uint16_t)(lpOff + 18));
                uint32_t param = g_mem.Read32(lpSel, (uint16_t)(lpOff + 22));
                HWND child = MdiCreateChild(hwnd, cls, title, style,
                                            x, y, w, h, param);
                Logf("[MDI] WM_MDICREATE class=%s title=%s -> %04X\n",
                     FromWide(cls).c_str(), FromWide(title).c_str(),
                     GuestHwnd(child));
                return GuestHwnd(child);
            }
            case WM_MDIDESTROY:
                MdiDestroyChild(hwnd, HostHwnd(wp));
                return 0;
            case WM_MDIACTIVATE:
                MdiActivate(hwnd, HostHwnd(wp));
                return 0;
            case WM_MDIRESTORE: {
                HWND child = HostHwnd(wp);
                if (child) ShowWindow(child, SW_RESTORE);
                return 0;
            }
            case WM_MDINEXT: {
                auto& info = g_mdiClients[hwnd];
                if (info.children.empty()) return 0;
                size_t idx = 0;
                for (size_t i = 0; i < info.children.size(); ++i)
                    if (info.children[i] == info.active) idx = i;
                idx = lp ? (idx + info.children.size() - 1) %
                               info.children.size()
                         : (idx + 1) % info.children.size();
                MdiActivate(hwnd, info.children[idx]);
                return 0;
            }
            case WM_MDIMAXIMIZE: {
                HWND child = HostHwnd(wp);
                if (child) ShowWindow(child, SW_MAXIMIZE);
                return 0;
            }
            case WM_MDITILE:
                MdiTile(hwnd, (wp & MDITILE_VERTICAL) != 0);
                return 1;
            case WM_MDICASCADE:
                MdiCascade(hwnd);
                return 1;
            case WM_MDIICONARRANGE:
                return 0;  // 基本：不排列圖示
            case WM_MDIGETACTIVE: {
                HWND active = g_mdiClients[hwnd].active;
                if (lpSel)
                    g_mem.Write16(lpSel, lpOff,
                                  active && IsZoomed(active) ? 1 : 0);
                return GuestHwnd(active);
            }
            case WM_MDISETMENU: {
                // 第七輪選單合併：wParam=frame menu, lParam=window menu
                // 合併後掛到 frame 的 Win3.1 選單列，並在 window menu
                // 末端附加子視窗清單（idFirstChild 起）
                auto& info = g_mdiClients[hwnd];
                uint16_t frameMenu = wp;
                uint16_t windowMenu = (uint16_t)lp;
                uint16_t merged = NewGuestMenu();
                if (g_menus.count(frameMenu))
                    for (auto& item : g_menus[frameMenu].items)
                        g_menus[merged].items.push_back(item);
                if (windowMenu && g_menus.count(windowMenu)) {
                    // 找 frame menu 中對應 window menu 的 popup 位置，
                    // 若不存在則附加；子視窗清單加進 window menu 副本
                    uint16_t winCopy = NewGuestMenu();
                    for (auto& item : g_menus[windowMenu].items)
                        g_menus[winCopy].items.push_back(item);
                    if (!info.children.empty()) {
                        GuestMenuItem sep;
                        sep.flags = MF_SEPARATOR;
                        g_menus[winCopy].items.push_back(sep);
                        for (size_t i = 0; i < info.children.size(); ++i) {
                            wchar_t title[128] = {};
                            GetWindowTextW(info.children[i], title, 128);
                            GuestMenuItem item;
                            item.flags = MF_STRING |
                                (info.children[i] == info.active
                                     ? MF_CHECKED : 0);
                            item.id = (uint16_t)(info.firstChildId + i);
                            item.text = std::to_wstring(i + 1) + L" " +
                                        title;
                            g_menus[winCopy].items.push_back(item);
                        }
                    }
                    bool replaced = false;
                    for (auto& item : g_menus[merged].items) {
                        if (item.submenu == windowMenu) {
                            item.submenu = winCopy;
                            replaced = true;
                        }
                    }
                    if (!replaced) {
                        GuestMenuItem item;
                        item.flags = MF_POPUP;
                        item.submenu = winCopy;
                        item.id = winCopy;
                        item.text = L"視窗(&W)";
                        g_menus[merged].items.push_back(item);
                    }
                }
                // 掛到 frame 視窗的 Win3.1 框選單列
                HWND frame = info.frame;
                auto fit = g_childToFrame.find(frame);
                if (fit != g_childToFrame.end()) {
                    g_frames[fit->second].menu = merged;
                    LayoutFrameChild(fit->second);
                    InvalidateRect(fit->second, nullptr, FALSE);
                } else if (frame) {
                    SetMenu(frame, BuildHostMenu(merged));
                }
                Logf("[MDI] WM_MDISETMENU frameMenu=%04X windowMenu=%04X "
                     "merged=%04X children=%d\n",
                     frameMenu, windowMenu, merged,
                     (int)info.children.size());
                return merged;
            }
            case WM_MDIREFRESHMENU: {
                // 以目前 frame 選單重新合併子視窗清單
                auto& info = g_mdiClients[hwnd];
                HWND frame = info.frame;
                auto fit = g_childToFrame.find(frame);
                if (fit != g_childToFrame.end())
                    InvalidateRect(fit->second, nullptr, FALSE);
                Logf("[MDI] WM_MDIREFRESHMENU children=%d\n",
                     (int)info.children.size());
                return 0;
            }
        }
    }
    // guest 對 guest 視窗 SendMessage：參數已是 Win16 格式
    // （lParam 常為 guest far pointer），直接回呼 guest proc，
    // 不可經宿主 SendMessageW 讓 HostWndProc 把 guest 指標
    // 當宿主結構解參照（第十九輪 CONTROL WM_DRAWITEM crash）。
    // WM_SETTEXT/GETTEXT 例外：宿主視窗文字需同步。
    if (msg != WM_SETTEXT && msg != WM_GETTEXT &&
        msg != WM_GETTEXTLENGTH) {
        uint16_t pSel = 0, pOff = 0;
        auto dit = g_dialogs.find(hwnd);
        if (dit != g_dialogs.end()) {
            pSel = dit->second.procSel; pOff = dit->second.procOff;
        } else {
            auto wit = g_windowClass.find(hwnd);
            if (wit != g_windowClass.end()) {
                pSel = wit->second->wndProcSel;
                pOff = wit->second->wndProcOff;
            }
            auto oit = g_wndProcOverride.find(hwnd);
            if (oit != g_wndProcOverride.end()) {
                pSel = oit->second.first; pOff = oit->second.second;
            }
        }
        if (pSel) {
            Logf("[SEND] guest->guest hwnd=%04X msg=%04X wp=%04X "
                 "lp=%08X proc=%04X:%04X\n", GuestHwnd(hwnd), msg,
                 wp, lp, pSel, pOff);
            return CallGuest(pSel, pOff,
                             {GuestHwnd(hwnd), msg, wp,
                              (uint16_t)(lp >> 16),
                              (uint16_t)(lp & 0xFFFF)});
        }
    }
    // Win16 控制項訊息（WM_USER 基準）轉 Win32 值
    if (msg >= 0x400 && msg < 0x500) {
        wchar_t clsName[64] = {};
        GetClassNameW(hwnd, clsName, 64);
        std::wstring cls = UpperWide(clsName);
        uint16_t orig = msg;
        if (cls == L"LISTBOX" && msg >= 0x401)
            // Win16 LB_* = WM_USER+1.. 連續（ADDSTRING=0401、
            // SELITEMRANGEEX=0404、RESETCONTENT=0405、
            // SETTABSTOPS=0413、SETTOPINDEX=0418），Win32
            // LB_* = 0x0180 起同序，線性對映（第十九輪查證）
            msg = 0x180 + (msg - 0x401);
        else if (cls == L"COMBOBOX") msg = 0x140 + (msg - 0x400);
        else if (cls == L"EDIT") msg = 0xB0 + (msg - 0x400);
        else if (cls == L"BUTTON") msg = 0xF0 + (msg - 0x400);
        if (msg != orig && g_logApi)
            Logf("[CTL] msg translate %04X -> %04X (%ls)\n", orig, msg,
                 cls.c_str());
    }
    uint16_t lpSel = lp >> 16, lpOff = lp & 0xFFFF;
    switch (msg) {
        case WM_SETTEXT: {
            std::wstring t = lpSel ? ToWide(g_mem.ReadStr(lpSel, lpOff)) : L"";
            Logf("[CTL] WM_SETTEXT guest=%04X text=%ls\n",
                 GuestHwnd(hwnd), t.c_str());
            return SendMessageW(hwnd, msg, wp, (LPARAM)t.c_str());
        }
        case WM_GETTEXT: {
            std::vector<wchar_t> buf(wp + 1, 0);
            LRESULT r = SendMessageW(hwnd, msg, wp + 1, (LPARAM)buf.data());
            std::string s = FromWide(buf.data());
            WriteGuestStr(lpSel, lpOff, s, wp);
            return (uint32_t)r;
        }
        case LB_ADDSTRING: case LB_INSERTSTRING:
        case CB_ADDSTRING: case CB_INSERTSTRING: {
            std::wstring t = lpSel ? ToWide(g_mem.ReadStr(lpSel, lpOff)) : L"";
            uint32_t r = (uint32_t)SendMessageW(hwnd, msg, wp,
                                                (LPARAM)t.c_str());
            Logf("[CTL] addstring msg=%04X text=%ls -> %u count=%lld\n",
                 msg, t.c_str(), r,
                 (long long)SendMessageW(hwnd, LB_GETCOUNT, 0, 0));
            InvalidateRect(hwnd, nullptr, TRUE);
            return r;
        }
        case LB_GETTEXT: case CB_GETLBTEXT: {
            wchar_t buf[512] = {};
            LRESULT r = SendMessageW(hwnd, msg, wp, (LPARAM)buf);
            if (r >= 0) WriteGuestStr(lpSel, lpOff, FromWide(buf), 512);
            return (uint32_t)r;
        }
        // 字串輸入訊息：lParam 為 guest far pointer，須封送
        // （第十九輪 CHARMAP CB_FINDSTRING 宿主 crash）
        case 0x018F: case 0x018C: case 0x01A2:   // LB_FIND/SELECT/FINDEXACT
        case 0x014C: case 0x014D: case 0x0158:   // CB_FIND/SELECT/FINDEXACT
        case 0x00C2: {                           // EM_REPLACESEL
            std::wstring t = lpSel ? ToWide(g_mem.ReadStr(lpSel, lpOff)) : L"";
            return (uint32_t)SendMessageW(hwnd, msg, wp, (LPARAM)t.c_str());
        }
        case 0x0198: {  // LB_GETITEMRECT：RECT16 回寫
            RECT rc = {};
            LRESULT r = SendMessageW(hwnd, msg, wp, (LPARAM)&rc);
            if (lpSel) {
                g_mem.Write16(lpSel, lpOff, (uint16_t)rc.left);
                g_mem.Write16(lpSel, (uint16_t)(lpOff + 2), (uint16_t)rc.top);
                g_mem.Write16(lpSel, (uint16_t)(lpOff + 4), (uint16_t)rc.right);
                g_mem.Write16(lpSel, (uint16_t)(lpOff + 6), (uint16_t)rc.bottom);
            }
            return (uint32_t)r;
        }
        case 0x0192: case 0x00CB: {  // LB/EM_SETTABSTOPS：WORD 陣列
            std::vector<int> tabs;
            if (lpSel)
                for (uint16_t i = 0; i < wp && i < 256; ++i)
                    tabs.push_back((int16_t)g_mem.Read16(
                        lpSel, (uint16_t)(lpOff + 2 * i)));
            return (uint32_t)SendMessageW(hwnd, msg, wp,
                                          (LPARAM)tabs.data());
        }
        case 0x0191: {  // LB_GETSELITEMS：wp=上限，lParam=WORD 陣列
            std::vector<int> buf(wp ? wp : 1, 0);
            LRESULT r = SendMessageW(hwnd, msg, wp, (LPARAM)buf.data());
            if (lpSel && r > 0)
                for (LRESULT i = 0; i < r; ++i)
                    g_mem.Write16(lpSel, (uint16_t)(lpOff + 2 * i),
                                  (uint16_t)buf[i]);
            return (uint32_t)r;
        }
        case 0x00BD: {  // EM_GETHANDLE：回 guest local handle（近似）
            // 以宿主文字同步進 guest local heap 新區塊
            int len = (int)SendMessageW(hwnd, WM_GETTEXTLENGTH, 0, 0);
            std::vector<wchar_t> buf(len + 1, 0);
            SendMessageW(hwnd, WM_GETTEXT, len + 1, (LPARAM)buf.data());
            std::string s = FromWide(buf.data());
            uint16_t h = GuestLocalAlloc(0x40, (uint16_t)(s.size() + 16));
            if (h) {
                uint16_t sel = LocalHeapSel();
                for (size_t i = 0; i <= s.size(); ++i)
                    g_mem.Write8(sel, (uint16_t)(h + i),
                                 i < s.size() ? (uint8_t)s[i] : 0);
            }
            return h;
        }
        case 0x00BC: {  // EM_SETHANDLE：wp=guest local handle
            // 第十九輪 SYSEDIT：guest handle 不可直接交宿主 Edit
            uint16_t sel = LocalHeapSel();
            std::string s = g_mem.ReadStr(sel, (uint16_t)wp);
            SendMessageW(hwnd, WM_SETTEXT, 0,
                         (LPARAM)ToWide(s).c_str());
            return 0;
        }
        case 0x00B0: {  // EM_GETSEL：Win16 lParam=DWORD*（start|end<<16）
            DWORD start = 0, end = 0;
            SendMessageW(hwnd, msg, (WPARAM)&start, (LPARAM)&end);
            if (lpSel)
                g_mem.Write32(lpSel, lpOff,
                              (start & 0xFFFF) | ((end & 0xFFFF) << 16));
            return (start & 0xFFFF) | ((end & 0xFFFF) << 16);
        }
        case 0x0152: {  // CB_GETDROPPEDCONTROLRECT：RECT16 回寫
            RECT rc = {};
            LRESULT r = SendMessageW(hwnd, msg, wp, (LPARAM)&rc);
            if (lpSel) {
                g_mem.Write16(lpSel, lpOff, (uint16_t)rc.left);
                g_mem.Write16(lpSel, (uint16_t)(lpOff + 2), (uint16_t)rc.top);
                g_mem.Write16(lpSel, (uint16_t)(lpOff + 4), (uint16_t)rc.right);
                g_mem.Write16(lpSel, (uint16_t)(lpOff + 6), (uint16_t)rc.bottom);
            }
            return (uint32_t)r;
        }
        case 0x00C4: {  // EM_GETLINE：lParam 首 WORD=緩衝上限
            uint16_t cap = lpSel ? g_mem.Read16(lpSel, lpOff) : 0;
            std::vector<wchar_t> buf(cap + 1, 0);
            buf[0] = cap;
            LRESULT r = SendMessageW(hwnd, msg, wp, (LPARAM)buf.data());
            if (lpSel && r > 0) {
                std::string s = FromWide(buf.data());
                for (size_t i = 0; i < s.size() && i < cap; ++i)
                    g_mem.Write8(lpSel, (uint16_t)(lpOff + i), (uint8_t)s[i]);
            }
            return (uint32_t)r;
        }
        case 0x00B2: {  // EM_GETRECT
            RECT rc = {};
            LRESULT r = SendMessageW(hwnd, msg, wp, (LPARAM)&rc);
            if (lpSel) {
                g_mem.Write16(lpSel, lpOff, (uint16_t)rc.left);
                g_mem.Write16(lpSel, (uint16_t)(lpOff + 2), (uint16_t)rc.top);
                g_mem.Write16(lpSel, (uint16_t)(lpOff + 4), (uint16_t)rc.right);
                g_mem.Write16(lpSel, (uint16_t)(lpOff + 6), (uint16_t)rc.bottom);
            }
            return (uint32_t)r;
        }
        case 0x00B3: case 0x00B4: {  // EM_SETRECT/SETRECTNP
            RECT rc = {};
            if (lpSel) {
                rc.left = (int16_t)g_mem.Read16(lpSel, lpOff);
                rc.top = (int16_t)g_mem.Read16(lpSel, (uint16_t)(lpOff + 2));
                rc.right = (int16_t)g_mem.Read16(lpSel, (uint16_t)(lpOff + 4));
                rc.bottom = (int16_t)g_mem.Read16(lpSel, (uint16_t)(lpOff + 6));
            }
            return (uint32_t)SendMessageW(hwnd, msg, wp, (LPARAM)&rc);
        }
        default:
            return (uint32_t)SendMessageW(hwnd, msg, wp, (LPARAM)lp);
    }
}

// DLGTEMPLATE（Win16）解析與建立
struct DlgItemTpl {
    int x, y, cx, cy, id;
    DWORD style;
    std::wstring cls, title;
};
static std::wstring ReadTplSz(const std::vector<uint8_t>& d, size_t& p) {
    if (p + 2 <= d.size() && d[p] == 0xFF && d[p + 1] == 0xFF) {
        p += 2;
        uint16_t id = (p + 2 <= d.size()) ? (d[p] | (d[p + 1] << 8)) : 0;
        p += 2;
        wchar_t buf[32];
        swprintf(buf, 32, L"#%u", id);
        return buf;
    }
    std::string s;
    while (p < d.size() && d[p]) s.push_back((char)d[p++]);
    p++;
    return ToWide(s);
}
static HWND CreateDialogFromTemplate(const std::vector<uint8_t>& d,
                                     HWND parent, uint16_t procSel,
                                     uint16_t procOff, uint32_t initParam,
                                     bool modal) {
    if (d.size() < 13) return nullptr;
    size_t p = 0;
    auto rd16 = [&]() {
        uint16_t v = (p + 2 <= d.size()) ? (d[p] | (d[p + 1] << 8)) : 0;
        p += 2;
        return v;
    };
    DWORD style = rd16() | ((uint32_t)rd16() << 16);
    int cdit = (p < d.size()) ? d[p++] : 0;
    int x = (int16_t)rd16(), y = (int16_t)rd16();
    int cx = (int16_t)rd16(), cy = (int16_t)rd16();
    ReadTplSz(d, p);  // menu
    std::wstring tplClass = ReadTplSz(d, p);  // class
    std::wstring caption = ReadTplSz(d, p);
    // 自訂 class 對話框：DlgProc 為該 class 的 WndProc
    // （Hangman CreateDialog proc=0、template class=Hangman，
    // 舊碼丟棄 class 故 INITDIALOG 從未送出、遊戲未開始）
    if (!procSel && !tplClass.empty()) {
        auto cit = g_classes.find(tplClass);
        if (cit != g_classes.end() && cit->second.wndProcSel) {
            procSel = cit->second.wndProcSel;
            procOff = cit->second.wndProcOff;
            Logf("[DLG] template class=%ls -> proc=%04X:%04X\n",
                 tplClass.c_str(), procSel, procOff);
        }
    }
    if (style & DS_SETFONT) {
        rd16();           // point size
        ReadTplSz(d, p);  // typeface
    }
    std::vector<DlgItemTpl> items;
    static const wchar_t* kAtoms[] = {L"BUTTON", L"EDIT", L"STATIC",
                                      L"LISTBOX", L"SCROLLBAR", L"COMBOBOX"};
    for (int i = 0; i < cdit && p + 11 <= d.size(); ++i) {
        DlgItemTpl item;
        item.x = (int16_t)rd16(); item.y = (int16_t)rd16();
        item.cx = (int16_t)rd16(); item.cy = (int16_t)rd16();
        item.id = (int16_t)rd16();
        item.style = rd16() | ((uint32_t)rd16() << 16);
        if (p < d.size() && d[p] >= 0x80 && d[p] <= 0x85) {
            // Win16 DLGITEMTEMPLATE 預定義 class 為單一 byte 0x80-0x85
            item.cls = kAtoms[d[p++] - 0x80];
        } else if (p + 2 <= d.size() && d[p] == 0xFF && d[p + 1] == 0xFF) {
            p += 2;
            uint16_t atom = rd16();
            item.cls = (atom >= 0x80 && atom <= 0x85) ? kAtoms[atom - 0x80]
                                                      : L"STATIC";
        } else {
            item.cls = ReadTplSz(d, p);
        }
        item.title = ReadTplSz(d, p);
        int extra = (p < d.size()) ? d[p++] : 0;
        p += extra;
        items.push_back(item);
    }
    // dialog unit -> pixel（近似：x*2, y*2）
    int px = x * 2, py = y * 2, pw = cx * 2, ph = cy * 2;
    // CW_USEDEFAULT（0x8000）座標正規化（SOUNDREC 主對話框
    // x=-32768 落到螢幕外，第二十輪）
    if (x == -32768 || x == 0x8000) px = 60;
    if (y == -32768 || y == 0x8000) py = 40;
    if (pw <= 0) pw = 400;
    if (ph <= 0) ph = 300;
    // WS_CHILD modeless dialog（BizWiz Untitled 計算機）：frame
    // 建為 parent 的子視窗，座標相對 parent client，
    // guest MoveWindow(0,0,...) 才不會跑到螢幕左上角分離
    bool childDlg = !modal && parent && (style & WS_CHILD);
    Logf("[DLG] template style=%08lX caption=%ls child=%d modal=%d\n",
         style, caption.c_str(), (int)childDlg, (int)modal);
    if (parent && !childDlg) {
        RECT pr; GetWindowRect(parent, &pr);
        if (x == 0 && y == 0) {
            px = pr.left + 60;
            py = pr.top + 60;
        }
    }
    // 對話框宿主視窗（Win3.1 框包住）
    static bool dlgClassReg = false;
    if (!dlgClassReg) {
        WNDCLASSW wc{};
        wc.style = CS_DBLCLKS | CS_SAVEBITS;
        wc.lpfnWndProc = HostWndProc;
        wc.hInstance = g_inst;
        wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
        wc.hbrBackground = CreateSolidBrush(RGB(192, 192, 192));
        wc.lpszClassName = L"Win16Dialog";
        ATOM atom = RegisterClassW(&wc);
        Logf("[DLG] Win16Dialog class atom=%u err=%lu\n", atom,
             GetLastError());
        dlgClassReg = true;
    }
    HWND hwnd = nullptr;
    HWND frame = nullptr;
    if (g_win31Frame) {
        static bool frameClassReg2 = false;
        if (!frameClassReg2) {
            WNDCLASSW fc{};
            fc.style = CS_DBLCLKS;
            fc.lpfnWndProc = FrameWndProc;
            fc.hInstance = g_inst;
            fc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
            fc.hbrBackground = CreateSolidBrush(RGB(192, 192, 192));
            fc.lpszClassName = L"Win31Frame";
            if (!RegisterClassW(&fc) &&
                GetLastError() != ERROR_CLASS_ALREADY_EXISTS)
                Logf("[DLG] frame class 註冊失敗\n");
            frameClassReg2 = true;
        }
        // modeless/child dialog 尊重 template WS_VISIBLE（第十八輪
        // OWL Game Suspended 遮板無 WS_VISIBLE 被強制顯示蓋棋盤）
        bool showDlg = modal || (style & WS_VISIBLE);
        frame = CreateWindowExW(0, L"Win31Frame", caption.c_str(),
                                childDlg ? (WS_CHILD |
                                            (showDlg ? WS_VISIBLE : 0) |
                                            WS_CLIPSIBLINGS)
                                         : (WS_POPUP |
                                            (showDlg ? WS_VISIBLE : 0)),
                                px, py,
                                pw + 2 * 3,
                                ph + 2 * 3 + FRAME_CAPTION,
                                parent, nullptr, g_inst, nullptr);
        if (!frame) {
            Logf("[DLG] frame 建立失敗 err=%lu，改原生框\n", GetLastError());
            hwnd = CreateWindowExW(0, L"Win16Dialog", caption.c_str(),
                                   WS_POPUP | WS_CAPTION | WS_SYSMENU |
                                       WS_VISIBLE,
                                   px, py, pw, ph, parent, nullptr, g_inst,
                                   nullptr);
        } else {
        hwnd = CreateWindowExW(0, L"Win16Dialog", caption.c_str(),
                               WS_CHILD | WS_VISIBLE | WS_CLIPCHILDREN,
                               3,
                               3 + FRAME_CAPTION, pw, ph, frame,
                               nullptr, g_inst, nullptr);
        FrameInfo fi;
        fi.child = hwnd;
        fi.guestStyle = WS_CAPTION | WS_SYSMENU | WS_DLGFRAME;
        g_frames[frame] = fi;
        g_childToFrame[hwnd] = frame;
        }
    } else {
        hwnd = CreateWindowExW(0, L"Win16Dialog", caption.c_str(),
                               WS_POPUP | WS_CAPTION | WS_SYSMENU | WS_VISIBLE,
                               px, py, pw, ph, parent, nullptr, g_inst,
                               nullptr);
    }
    if (!hwnd) {
        if (frame) DestroyWindow(frame);
        return nullptr;
    }
    SetClassLongPtrW(hwnd, GCLP_HBRBACKGROUND,
                     (LONG_PTR)CreateSolidBrush(RGB(192, 192, 192)));
    DlgInfo info;
    info.procSel = procSel;
    info.procOff = procOff;
    info.modal = modal;
    g_dialogs[hwnd] = info;
    uint16_t guest = GuestHwnd(hwnd);
    HWND firstFocus = nullptr;
    Logf("[DLG] template caption=%ls items=%d size=%dx%d\n",
         caption.c_str(), (int)items.size(), pw, ph);
    std::vector<HWND> groupBoxes;
    for (auto& item : items) {
        HWND ctl = CreateGuestControl(item.cls, item.title, item.style,
                                      item.x * 2, item.y * 2, item.cx * 2,
                                      item.cy * 2, hwnd, item.id);
        RECT cr{};
        if (ctl) GetWindowRect(ctl, &cr);
        Logf("[DLG] item cls=%ls id=%d pos=%d,%d size=%dx%d ctl=%p "
             "visible=%d rect=%ld,%ld-%ld,%ld parent=%p\n",
             item.cls.c_str(), item.id, item.x * 2, item.y * 2,
             item.cx * 2, item.cy * 2, (void*)ctl,
             ctl ? IsWindowVisible(ctl) : 0,
             cr.left, cr.top, cr.right, cr.bottom,
             ctl ? (void*)GetParent(ctl) : nullptr);
        if (ctl && !firstFocus && UpperWide(item.cls) != L"STATIC")
            firstFocus = ctl;
        if (ctl && UpperWide(item.cls) == L"BUTTON" &&
            (item.style & 0x0F) == BS_GROUPBOX)
            groupBoxes.push_back(ctl);
    }
    // group box 全部降至 z-order 底層（Hangman 字母按鈕在
    // group box 前後交錯建立，建立當下降底仍蓋住先建者）
    for (HWND gb : groupBoxes)
        SetWindowPos(gb, HWND_BOTTOM, 0, 0, 0, 0,
                     SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
    if (firstFocus) SetFocus(firstFocus);
    if (procSel) {
        // MFC 對話框：INITDIALOG 前必須先送 hook + WM_NCCREATE，
        // AfxDlgProc 靠此附著 CDialog* this，否則 vtable 空槽
        // 跳 0000:0000（TEXTMAN About 對話框實測）
        const uint16_t csSel = 0xE600;
        if (!g_mem.Valid(csSel)) g_mem.Set(csSel, 0x1000);
        g_mem.Write32(csSel, 0, initParam);  // lpCreateParams
        g_mem.Write16(csSel, 4, FAKE_HINSTANCE);
        g_mem.Write16(csSel, 6, 0);
        g_mem.Write16(csSel, 8, parent ? GuestHwnd(parent) : 0);
        g_mem.Write16(csSel, 10, (uint16_t)ph);
        g_mem.Write16(csSel, 12, (uint16_t)pw);
        g_mem.Write16(csSel, 14, (uint16_t)py);
        g_mem.Write16(csSel, 16, (uint16_t)px);
        g_mem.Write32(csSel, 18, style);
        g_mem.Write32(csSel, 22, 0);
        g_mem.Write32(csSel, 26, 0);
        g_mem.Write32(csSel, 30, 0);
        const uint16_t hookSel = 0xE620;
        if (!g_mem.Valid(hookSel)) g_mem.Set(hookSel, 0x100);
        if (g_cbtHooks[5].first) {
            g_mem.Write16(hookSel, 0, 0);
            g_mem.Write16(hookSel, 2, csSel);
            g_mem.Write16(hookSel, 4, 0);
            Logf("[HOOK] WH_CBT HCBT_CREATEWND guest=%04X (dlg)\n", guest);
            CallGuest(g_cbtHooks[5].first, g_cbtHooks[5].second,
                      {3, guest, hookSel, 0});
        }
        if (g_cbtHooks[4].first) {
            g_mem.Write16(hookSel, 0, 0);
            g_mem.Write16(hookSel, 2, csSel);
            g_mem.Write16(hookSel, 4, 0);
            g_mem.Write16(hookSel, 6, WM_NCCREATE);
            g_mem.Write16(hookSel, 8, guest);
            Logf("[HOOK] WH_CALLWNDPROC msg=%04X guest=%04X (dlg)\n",
                 WM_NCCREATE, guest);
            CallGuest(g_cbtHooks[4].first, g_cbtHooks[4].second,
                      {0, 1, hookSel, 0});
        }
        CallGuest(procSel, procOff, {guest, WM_NCCREATE, 0, csSel, 0});
        // 自訂 class 對話框的 WndProc 靠 WM_CREATE 初始化
        // （Hangman 遊戲狀態），一般 DlgProc 忽略即可
        CallGuest(procSel, procOff, {guest, WM_CREATE, 0, csSel, 0});
        Logf("[DLG] WM_INITDIALOG proc=%04X:%04X guest=%04X\n",
             procSel, procOff, guest);
        uint32_t initRet = CallGuest(procSel, procOff,
                  {guest, WM_INITDIALOG,
                   firstFocus ? GuestHwnd(firstFocus) : (uint16_t)0,
                   (uint16_t)(initParam >> 16),
                   (uint16_t)(initParam & 0xFFFF)});
        Logf("[DLG] WM_INITDIALOG 回傳 %u\n", initRet & 0xFFFF);
        // modal 對話框搶前景+焦點，否則 X11 輸入進主窗
        // （第十八輪 TetWin/Kloks 點擊無反應）
        if (modal) {
            HWND top = frame ? frame : hwnd;
            BringWindowToTop(top);
            SetForegroundWindow(top);
            SetActiveWindow(top);
            if (firstFocus) SetFocus(firstFocus);
        }
    }
    {
        HDC dc = GetDC(hwnd);
        RECT rc; GetClientRect(hwnd, &rc);
        HBRUSH br = CreateSolidBrush(RGB(192, 192, 192));
        FillRect(dc, &rc, br);
        DeleteObject(br);
        ReleaseDC(hwnd, dc);
        // z-order：frame/groupbox 沉底、其他控制項置頂
        // （WS_CLIPSIBLINGS 下 frame 在上會裁掉框內文字
        // static 的繪製區，HEARTS 玩家名實測）
        {
            std::vector<HWND> kids;
            EnumChildWindows(hwnd, [](HWND child, LPARAM lp) -> BOOL {
                ((std::vector<HWND>*)lp)->push_back(child);
                return TRUE;
            }, (LPARAM)&kids);
            for (HWND k : kids) {
                wchar_t cn[64] = {};
                GetClassNameW(k, cn, 63);
                bool bottom = wcscmp(cn, L"Win16StaticFrame") == 0 ||
                              wcscmp(cn, L"Win16GroupBox") == 0;
                SetWindowPos(k, bottom ? HWND_BOTTOM : HWND_TOP, 0, 0,
                             0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
            }
        }
        // 先畫 group box/static frame 再畫其他控制項，避免
        // 蓋住兄弟（HEARTS 玩家名文字 static 在 frame 內）
        EnumChildWindows(hwnd, [](HWND child, LPARAM) -> BOOL {
            wchar_t clsName[64] = {};
            GetClassNameW(child, clsName, 63);
            if (wcscmp(clsName, L"Win16StaticFrame") == 0) {
                InvalidateRect(child, nullptr, TRUE);
                UpdateWindow(child);
            }
            return TRUE;
        }, 0);
        for (HWND gb : groupBoxes) {
            InvalidateRect(gb, nullptr, TRUE);
            UpdateWindow(gb);
        }
        EnumChildWindows(hwnd, [](HWND child, LPARAM) -> BOOL {
            wchar_t clsName[64] = {};
            GetClassNameW(child, clsName, 63);
            if (wcscmp(clsName, L"Win16GroupBox") != 0 &&
                wcscmp(clsName, L"Win16StaticFrame") != 0) {
                InvalidateRect(child, nullptr, TRUE);
                UpdateWindow(child);
            }
            return TRUE;
        }, 0);
    }
    if (frame) InvalidateRect(frame, nullptr, FALSE);
    return hwnd;
}


// ---------------------------------------------------------------------------
// 第三輪輔助：模組 handle / 圖示游標 / atom / INI / 剪貼簿
// ---------------------------------------------------------------------------
static std::map<std::string, uint16_t> g_systemHandles;  // 系統模組名 -> handle
static uint16_t SystemModuleHandle(const std::string& raw) {
    std::string base = ModuleBaseName(raw);
    auto it = g_systemHandles.find(base);
    if (it != g_systemHandles.end()) return it->second;
    uint16_t h = g_nextModuleHandle++;
    g_systemHandles[base] = h;
    return h;
}
static std::string SystemModuleName(uint16_t h) {
    for (auto& kv : g_systemHandles)
        if (kv.second == h) return kv.first;
    return "";
}
static NeModule* ModuleByHandle(uint16_t h) {
    if (h == 0 || h == FAKE_HINSTANCE_FWD || h == g_ne.handle) return &g_ne;
    for (auto& dll : g_dlls)
        if (dll->handle == h) return dll.get();
    return nullptr;
}
// GetProcAddress 系統模組：建立 thunk import，回傳 far ptr
static uint32_t SystemProcThunk(const std::string& moduleIn,
                                const std::string& name, int ordinal) {
    std::string module = UpperStr(moduleIn);  // 模組名正規化（第十三輪）
    for (auto& im : g_ne.imports)
        if (im.module == module && im.name == name && im.ordinal == ordinal)
            return ((uint32_t)SEL_THUNK << 16) | im.thunkOff;
    Import im;
    im.module = module; im.name = name; im.ordinal = ordinal;
    im.thunkOff = g_nextThunkOff;
    g_nextThunkOff = (uint16_t)(g_nextThunkOff + 16);
    g_thunkMap[im.thunkOff] = {-1, (int)g_ne.imports.size()};
    g_ne.imports.push_back(im);
    return ((uint32_t)SEL_THUNK << 16) | im.thunkOff;
}

// 圖示/游標：guest handle -> HICON/HCURSOR
static std::map<uint16_t, HCURSOR> g_cursors;
static uint16_t g_currentCursor = 0;

// RT_ICON/RT_CURSOR 資料（DIB：BITMAPINFOHEADER + XOR + AND mask）建立 HICON
static HICON IconFromDib(const std::vector<uint8_t>& data, bool isCursor,
                         int hotX, int hotY) {
    if (data.size() < sizeof(BITMAPINFOHEADER)) return nullptr;
    const BITMAPINFOHEADER* bih = (const BITMAPINFOHEADER*)data.data();
    int w = bih->biWidth;
    int h = bih->biHeight / 2;  // XOR+AND 合併高度
    if (w <= 0 || h <= 0 || w > 256 || h > 256) return nullptr;
    int colors = 0;
    if (bih->biBitCount <= 8)
        colors = bih->biClrUsed ? bih->biClrUsed : (1 << bih->biBitCount);
    size_t xorOff = sizeof(BITMAPINFOHEADER) + colors * 4;
    int xorRow = ((w * bih->biBitCount + 31) / 32) * 4;
    size_t maskOff = xorOff + (size_t)xorRow * h;
    if (maskOff >= data.size()) return nullptr;
    // XOR 點陣圖
    BITMAPINFO bmi{};
    bmi.bmiHeader = *bih;
    bmi.bmiHeader.biHeight = h;
    std::vector<uint8_t> bmiBuf(sizeof(BITMAPINFOHEADER) + colors * 4);
    memcpy(bmiBuf.data(), data.data(), bmiBuf.size());
    ((BITMAPINFOHEADER*)bmiBuf.data())->biHeight = h;
    HDC dc = GetDC(nullptr);
    HBITMAP color = CreateDIBitmap(dc, &bmi.bmiHeader, CBM_INIT,
                                   data.data() + xorOff,
                                   (const BITMAPINFO*)bmiBuf.data(),
                                   DIB_RGB_COLORS);
    ReleaseDC(nullptr, dc);
    if (!color) return nullptr;
    // AND mask（1bpp，DIB 為 bottom-up，CreateBitmap 需 top-down，逐列翻轉）
    int maskRow = ((w + 31) / 32) * 4;
    std::vector<uint8_t> mask((size_t)maskRow * h, 0xFF);
    for (int y = 0; y < h; ++y) {
        size_t src = maskOff + (size_t)(h - 1 - y) * maskRow;
        if (src + maskRow <= data.size())
            memcpy(&mask[(size_t)y * maskRow], data.data() + src, maskRow);
    }
    HBITMAP maskBmp = CreateBitmap(w, h, 1, 1, mask.data());
    ICONINFO ii{};
    ii.fIcon = isCursor ? FALSE : TRUE;
    ii.xHotspot = hotX;
    ii.yHotspot = hotY;
    ii.hbmMask = maskBmp;
    ii.hbmColor = color;
    HICON icon = CreateIconIndirect(&ii);
    DeleteObject(color);
    DeleteObject(maskBmp);
    return icon;
}

// 從模組資源載入圖示（RT_GROUP_ICON 找第一個/32x32，否則 RT_ICON 直接）
static HICON LoadGuestIcon(NeModule& mod, int id, const std::string& rname) {
    const NeResource* group = FindResIn(mod, 14, id, rname);
    int iconId = id;
    if (group && group->data.size() >= 6) {
        const uint8_t* d = group->data.data();
        int count = d[4] | (d[5] << 8);
        int best = -1, bestScore = -1;
        for (int i = 0; i < count; ++i) {
            size_t e = 6 + (size_t)i * 14;
            if (e + 14 > group->data.size()) break;
            int iw = d[e] ? d[e] : 256;
            int score = (iw == 32) ? 2 : (iw > 32 ? 1 : 0);
            if (score > bestScore) {
                bestScore = score;
                best = d[e + 12] | (d[e + 13] << 8);
            }
        }
        if (best >= 0) iconId = best;
    }
    const NeResource* r = FindResIn(mod, 3, iconId, group ? "" : rname);
    if (!r) return nullptr;
    return IconFromDib(r->data, false, 0, 0);
}
static HCURSOR LoadGuestCursor(NeModule& mod, int id, const std::string& rname) {
    // RT_GROUP_CURSOR（type 12，具名如 WRITE 的 mwhires、
    // PBRUSH 的 FLOOD 等）：先查 group 取 entry id 再查
    // type 1（第十九輪：只查 type 1 全回 0，guest 誤判
    // 記憶體不足跳訊息框）
    const NeResource* group = FindResIn(mod, 12, id, rname);
    int curId = id;
    if (group && group->data.size() >= 6) {
        const uint8_t* d = group->data.data();
        int count = d[4] | (d[5] << 8);
        if (count > 0 && group->data.size() >= 6 + 14)
            curId = d[6 + 12] | (d[6 + 13] << 8);
    }
    const NeResource* r = FindResIn(mod, 1, curId, group ? "" : rname);
    if (!r || r->data.size() < 4) return nullptr;
    int hotX = r->data[0] | (r->data[1] << 8);
    int hotY = r->data[2] | (r->data[3] << 8);
    std::vector<uint8_t> dib(r->data.begin() + 4, r->data.end());
    return (HCURSOR)IconFromDib(dib, true, hotX, hotY);
}

// atom 表（local + global 共用一張，值由 0xC000 起）
struct AtomEntry { std::string name; int ref = 0; };
static std::map<uint16_t, AtomEntry> g_atoms;
static uint16_t g_nextAtom = 0xC000;
static uint16_t GuestAddAtom(const std::string& name) {
    if (name.empty()) return 0;
    // 整數 atom（#123 或 MAKEINTRESOURCE 形式由呼叫端處理）
    for (auto& kv : g_atoms)
        if (UpperStr(kv.second.name) == UpperStr(name)) {
            kv.second.ref++;
            return kv.first;
        }
    uint16_t a = g_nextAtom++;
    g_atoms[a] = {name, 1};
    return a;
}
static uint16_t GuestFindAtom(const std::string& name) {
    for (auto& kv : g_atoms)
        if (UpperStr(kv.second.name) == UpperStr(name)) return kv.first;
    return 0;
}


// INI 讀寫自行實作：Win16 INI 是 ANSI（Big5）檔案，直接保留位元組，
// 不經宿主 GetPrivateProfileStringW（Wine/Win11 會以系統 ANSI 轉換遺失繁中）
static std::string TrimIni(const std::string& v);
static std::vector<std::string> ReadIniLines(const std::string& path);
static std::string IniPathStr(const std::string& file) {
    std::string f = file.empty() ? "WIN.INI" : file;
    if (f.find('\\') == std::string::npos &&
        f.find('/') == std::string::npos &&
        !(f.size() > 1 && f[1] == ':')) {
        // 裸檔名：exe 目錄優先，其次逐層往上找 WINDOWS 目錄
        // （Win16 裸 profile 名解析到 Windows 目錄；SB16 程式
        // 在 WINAPPL 讀不到 WINDOWS/SYSTEM.INI，第二十輪）
        size_t slash = g_ne.path.find_last_of("\\/");
        std::string dir = slash == std::string::npos
                              ? "" : g_ne.path.substr(0, slash + 1);
        std::string cand = dir + f;
        FILE* fp = fopen(cand.c_str(), "rb");
        if (fp) { fclose(fp); return cand; }
        std::string d = dir;
        for (int up = 0; up < 4 && !d.empty(); ++up) {
            for (const char* sub : {"WINDOWS/", "windows/", ""}) {
                std::string c2 = d + sub + f;
                fp = fopen(c2.c_str(), "rb");
                if (fp) { fclose(fp); return c2; }
            }
            size_t s2 = d.find_last_of("\\/", d.size() - 2);
            if (s2 == std::string::npos) break;
            d = d.substr(0, s2 + 1);
        }
        return cand;
    }
    return f;
}
// INI 列舉（第二十輪）：section=NULL 列段名、key=NULL 列 key 名
static std::vector<std::string> IniEnum(const std::string& file,
                                        const std::string* section) {
    std::vector<std::string> out;
    std::string cur;
    for (auto& line : ReadIniLines(IniPathStr(file))) {
        std::string t = TrimIni(line);
        if (t.empty() || t[0] == ';') continue;
        if (t[0] == '[') {
            size_t close = t.find(']');
            cur = close == std::string::npos ? "" : TrimIni(t.substr(1, close - 1));
            if (!section && !cur.empty()) out.push_back(cur);
            continue;
        }
        if (section && UpperStr(cur) == UpperStr(*section)) {
            size_t eq = t.find('=');
            std::string k = TrimIni(eq == std::string::npos ? t : t.substr(0, eq));
            if (!k.empty()) out.push_back(k);
        }
    }
    return out;
}
static std::string TrimIni(const std::string& v) {
    size_t b = v.find_first_not_of(" \t\r\n");
    if (b == std::string::npos) return "";
    size_t e = v.find_last_not_of(" \t\r\n");
    return v.substr(b, e - b + 1);
}
static std::vector<std::string> ReadIniLines(const std::string& path) {
    std::vector<std::string> lines;
    FILE* f = fopen(path.c_str(), "rb");
    if (!f) return lines;
    std::string content;
    char buf[4096];
    size_t n;
    while ((n = fread(buf, 1, sizeof(buf), f)) > 0)
        content.append(buf, n);
    fclose(f);
    size_t pos = 0;
    while (pos < content.size()) {
        size_t eol = content.find('\n', pos);
        if (eol == std::string::npos) {
            lines.push_back(content.substr(pos));
            break;
        }
        lines.push_back(content.substr(pos, eol - pos));
        pos = eol + 1;
    }
    return lines;
}
static bool IniGetString(const std::string& file, const std::string& section,
                         const std::string& key, const std::string& def,
                         std::string& out) {
    out = def;
    std::string curSection;
    for (auto& line : ReadIniLines(IniPathStr(file))) {
        std::string t = TrimIni(line);
        if (t.empty() || t[0] == ';') continue;
        if (t[0] == '[') {
            size_t close = t.find(']');
            curSection = close == std::string::npos
                             ? "" : TrimIni(t.substr(1, close - 1));
            continue;
        }
        if (UpperStr(curSection) != UpperStr(section)) continue;
        size_t eq = t.find('=');
        if (eq == std::string::npos) continue;
        if (UpperStr(TrimIni(t.substr(0, eq))) == UpperStr(key)) {
            out = TrimIni(t.substr(eq + 1));
            return true;
        }
    }
    return false;
}
static bool IniSetString(const std::string& file, const std::string& section,
                         const std::string& key, const std::string& value,
                         bool deleteKey) {
    std::string path = IniPathStr(file);
    auto lines = ReadIniLines(path);
    std::string curSection;
    int sectionLine = -1, keyLine = -1, insertAt = -1;
    for (int i = 0; i < (int)lines.size(); ++i) {
        std::string t = TrimIni(lines[i]);
        if (t.size() >= 2 && t[0] == '[') {
            if (sectionLine >= 0 && insertAt < 0) insertAt = i;
            size_t close = t.find(']');
            curSection = close == std::string::npos
                             ? "" : TrimIni(t.substr(1, close - 1));
            if (UpperStr(curSection) == UpperStr(section)) sectionLine = i;
            continue;
        }
        if (sectionLine >= 0 && UpperStr(curSection) == UpperStr(section)) {
            size_t eq = t.find('=');
            if (eq != std::string::npos &&
                UpperStr(TrimIni(t.substr(0, eq))) == UpperStr(key))
                keyLine = i;
        }
    }
    if (deleteKey) {
        if (keyLine >= 0) lines.erase(lines.begin() + keyLine);
    } else if (keyLine >= 0) {
        lines[keyLine] = key + "=" + value;
    } else if (sectionLine >= 0) {
        int at = insertAt >= 0 ? insertAt : (int)lines.size();
        lines.insert(lines.begin() + at, key + "=" + value);
    } else {
        lines.push_back("[" + section + "]");
        lines.push_back(key + "=" + value);
    }
    FILE* f = fopen(path.c_str(), "wb");
    if (!f) return false;
    for (auto& line : lines) {
        std::string t = TrimIni(line);
        if (t.empty()) continue;
        fwrite(t.data(), 1, t.size(), f);
        fwrite("\r\n", 1, 2, f);
    }
    fclose(f);
    return true;
}

// 剪貼簿：GetClipboardData 回傳的 guest handle 快取（同一次開啟期間）
static uint16_t g_clipGuestHandle = 0;
static uint16_t g_clipOwner = 0;

// LOGFONT16（50 bytes）-> LOGFONTW
// 常見西文字型在 Wine 無 CJK 字形會變豆腐框（Win11 有 font linking 沒事）；
// 對映到微軟正黑體 UI 保留高度/粗細/斜體，繁中顯示正確
static std::wstring MapFontFace(const std::wstring& face) {
    // 第十五輪：西文字型不再全換正黑體（字寬變大，PC Mag
    // Checkers 右面板文字裁切）。Arial/Times/Courier New 保留
    // 原名（Win11 有字、Wine 有 Liberation 度量相容替代）；
    // Win3.1 點陣字型名對映到度量接近的現代西文字型；
    // System/Fixedsys 保留正黑體確保繁中顯示。
    if (face.empty()) return L"Microsoft JhengHei UI";
    if (_wcsicmp(face.c_str(), L"MS Sans Serif") == 0 ||
        _wcsicmp(face.c_str(), L"Helv") == 0 ||
        _wcsicmp(face.c_str(), L"Small Fonts") == 0)
        return L"Microsoft Sans Serif";
    if (_wcsicmp(face.c_str(), L"MS Serif") == 0 ||
        _wcsicmp(face.c_str(), L"Tms Rmn") == 0 ||
        _wcsicmp(face.c_str(), L"Roman") == 0)
        return L"Times New Roman";
    if (_wcsicmp(face.c_str(), L"Courier") == 0 ||
        _wcsicmp(face.c_str(), L"Modern") == 0)
        return L"Courier New";
    if (_wcsicmp(face.c_str(), L"System") == 0 ||
        _wcsicmp(face.c_str(), L"Fixedsys") == 0 ||
        _wcsicmp(face.c_str(), L"Script") == 0)
        return L"Microsoft JhengHei UI";
    return face;
}
static void LogFont16ToWide(uint16_t sel, uint16_t off, LOGFONTW& lf) {
    memset(&lf, 0, sizeof(lf));
    lf.lfHeight = (int16_t)g_mem.Read16(sel, off);
    lf.lfWidth = (int16_t)g_mem.Read16(sel, off + 2);
    lf.lfEscapement = (int16_t)g_mem.Read16(sel, off + 4);
    lf.lfOrientation = (int16_t)g_mem.Read16(sel, off + 6);
    lf.lfWeight = (int16_t)g_mem.Read16(sel, off + 8);
    lf.lfItalic = g_mem.Read8(sel, off + 10);
    lf.lfUnderline = g_mem.Read8(sel, off + 11);
    lf.lfStrikeOut = g_mem.Read8(sel, off + 12);
    lf.lfCharSet = g_mem.Read8(sel, off + 13);
    lf.lfOutPrecision = g_mem.Read8(sel, off + 14);
    lf.lfClipPrecision = g_mem.Read8(sel, off + 15);
    lf.lfQuality = g_mem.Read8(sel, off + 16);
    lf.lfPitchAndFamily = g_mem.Read8(sel, off + 17);
    std::string face;
    for (int i = 0; i < 32; ++i) {
        uint8_t ch = g_mem.Read8(sel, (uint16_t)(off + 18 + i));
        if (!ch) break;
        face.push_back((char)ch);
    }
    std::wstring wface = MapFontFace(ToWide(face));
    wcsncpy(lf.lfFaceName, wface.c_str(), LF_FACESIZE - 1);
}
static void WideToLogFont16(const LOGFONTW& lf, uint16_t sel, uint16_t off) {
    g_mem.Write16(sel, off, (uint16_t)lf.lfHeight);
    g_mem.Write16(sel, off + 2, (uint16_t)lf.lfWidth);
    g_mem.Write16(sel, off + 4, (uint16_t)lf.lfEscapement);
    g_mem.Write16(sel, off + 6, (uint16_t)lf.lfOrientation);
    g_mem.Write16(sel, off + 8, (uint16_t)lf.lfWeight);
    g_mem.Write8(sel, off + 10, lf.lfItalic);
    g_mem.Write8(sel, off + 11, lf.lfUnderline);
    g_mem.Write8(sel, off + 12, lf.lfStrikeOut);
    g_mem.Write8(sel, off + 13, lf.lfCharSet);
    g_mem.Write8(sel, off + 14, lf.lfOutPrecision);
    g_mem.Write8(sel, off + 15, lf.lfClipPrecision);
    g_mem.Write8(sel, off + 16, lf.lfQuality);
    g_mem.Write8(sel, off + 17, lf.lfPitchAndFamily);
    std::string face = FromWide(lf.lfFaceName);
    for (int i = 0; i < 32; ++i)
        g_mem.Write8(sel, (uint16_t)(off + 18 + i),
                     i < (int)face.size() ? (uint8_t)face[i] : 0);
}


// ---------------------------------------------------------------------------
// 第四輪輔助：DDEML 最小路徑 / FindReplace 結構 / 列印呼叫鏈
// ---------------------------------------------------------------------------
struct DdeConv {
    std::string service, topic;
    HWND server = nullptr;
    std::string lastData;
};
static std::map<uint32_t, DdeConv> g_ddeConvs;
static uint32_t g_nextDdeConv = 0xDDE100;
static std::map<std::string, bool> g_ddeServices;
static uint16_t g_ddeCallbackSel = 0, g_ddeCallbackOff = 0;
static uint32_t g_ddeInstance = 0;
static int g_ddeLastError = 0;

static std::string AtomNameOf(uint16_t atom) {
    auto it = g_atoms.find(atom);
    return it == g_atoms.end() ? "" : it->second.name;
}
// DDE 連線：先找標題含 service 的 guest 視窗送 WM_DDE_INITIATE（傳統路徑），
// 找不到但 service 已用 DdeNameService 註冊時走 loopback 最小路徑。
static uint32_t GuestDdeConnect(const std::string& service,
                                const std::string& topic) {
    HWND server = nullptr;
    std::wstring wsvc = ToWide(service);
    for (auto& kv : g_hwndMap) {
        HWND h = kv.second;
        if (!IsWindow(h) || GetParent(h)) continue;
        wchar_t title[256] = {};
        GetWindowTextW(h, title, 256);
        if (!wsvc.empty() && std::wstring(title).find(wsvc) != std::wstring::npos) {
            server = h;
            break;
        }
    }
    bool registered = g_ddeServices.count(UpperStr(service)) > 0;
    if (!server && !registered) {
        g_ddeLastError = 0x400A;  // DMLERR_NO_CONV_ESTABLISHED（近似）
        Logf("[DDE] Connect %s|%s 失敗（無 server）\n",
             service.c_str(), topic.c_str());
        return 0;
    }
    uint32_t conv = g_nextDdeConv++;
    g_ddeConvs[conv] = {service, topic, server, "DDE-OK"};
    if (server) {
        uint16_t svcAtom = GuestAddAtom(service);
        uint16_t topicAtom = GuestAddAtom(topic);
        PostMessageW(server, 0x03E0 /*WM_DDE_INITIATE*/, 0,
                     MAKELONG(svcAtom, topicAtom));
    }
    Logf("[DDE] Connect %s|%s -> conv %08X (%s)\n", service.c_str(),
         topic.c_str(), conv, server ? "WM_DDE_INITIATE" : "loopback");
    return conv;
}

// FINDREPLACE16 解析（回傳 owner/flags/find/replace 字串）
static bool ParseFindReplace16(uint16_t sel, uint16_t off, HWND& owner,
                               DWORD& flags, std::string& find,
                               std::string& replace) {
    if (!sel) return false;
    owner = HostHwnd(g_mem.Read16(sel, (uint16_t)(off + 4)));
    flags = g_mem.Read32(sel, (uint16_t)(off + 8));
    uint16_t fSel = g_mem.Read16(sel, (uint16_t)(off + 14));
    uint16_t fOff = g_mem.Read16(sel, (uint16_t)(off + 12));
    uint16_t rSel = g_mem.Read16(sel, (uint16_t)(off + 18));
    uint16_t rOff = g_mem.Read16(sel, (uint16_t)(off + 16));
    find = fSel ? g_mem.ReadStr(fSel, fOff) : "";
    replace = rSel ? g_mem.ReadStr(rSel, rOff) : "";
    return true;
}

// 列印呼叫鏈：真印表機 DC 走 host，模擬 DC 記錄並回成功（未真印）
static int GuestStartDoc(uint16_t guestDc, const std::string& docName) {
    HDC dc = HostHdc(guestDc);
    if (!dc) return 0;
    if (g_dcPrinterSim.count(guestDc) && g_dcPrinterSim[guestDc]) {
        Logf("[PRINT] StartDoc(模擬) %s\n", docName.c_str());
        return 1;
    }
    DOCINFOW di{};
    di.cbSize = sizeof(di);
    std::wstring wname = ToWide(docName);
    di.lpszDocName = wname.c_str();
    int job = StartDocW(dc, &di);
    Logf("[PRINT] StartDoc %s -> job %d\n", docName.c_str(), job);
    return job;
}
static int GuestPrintPageOp(uint16_t guestDc, const char* op) {
    HDC dc = HostHdc(guestDc);
    if (!dc) return 0;
    if (g_dcPrinterSim.count(guestDc) && g_dcPrinterSim[guestDc]) {
        Logf("[PRINT] %s(模擬)\n", op);
        return 1;
    }
    if (!strcmp(op, "StartPage")) return StartPage(dc);
    if (!strcmp(op, "EndPage")) return EndPage(dc);
    if (!strcmp(op, "EndDoc")) return EndDoc(dc);
    if (!strcmp(op, "AbortDoc")) return AbortDoc(dc);
    return 0;
}


// ---------------------------------------------------------------------------
// 第六輪狀態：快捷鍵表 / 中繼檔 / DIBSection 同步 / 訊息快照
// ---------------------------------------------------------------------------
struct AccelEntry {
    uint8_t flags = 0;   // FVIRTKEY/FNOINVERT/FSHIFT/FCONTROL/FALT
    uint16_t key = 0;
    uint16_t cmd = 0;
};
static std::map<uint16_t, std::vector<AccelEntry>> g_accels;
// RT_ACCELERATOR / ACCEL16 陣列：每筆 5 bytes（fVirt, key, cmd），
// 最後一筆 fVirt 帶 0x80（FLAST）
static std::vector<AccelEntry> ParseAccelerators(const uint8_t* data,
                                                 size_t len, int maxCount) {
    std::vector<AccelEntry> out;
    for (size_t p = 0; p + 5 <= len; p += 5) {
        AccelEntry e;
        e.flags = data[p];
        e.key = data[p + 1] | (data[p + 2] << 8);
        e.cmd = data[p + 3] | (data[p + 4] << 8);
        out.push_back(e);
        if (e.flags & 0x80) break;
        if (maxCount > 0 && (int)out.size() >= maxCount) break;
    }
    return out;
}
static bool AccelMatch(const std::vector<AccelEntry>& entries, UINT msg,
                       uint16_t wParam, bool shift, bool ctrl, bool alt,
                       uint16_t& cmdOut) {
    for (const auto& e : entries) {
        bool virt = (e.flags & 0x01) != 0;       // FVIRTKEY
        bool needShift = (e.flags & 0x04) != 0;  // FSHIFT
        bool needCtrl = (e.flags & 0x08) != 0;   // FCONTROL
        bool needAlt = (e.flags & 0x10) != 0;    // FALT
        if (virt) {
            if (msg != WM_KEYDOWN && msg != WM_SYSKEYDOWN) continue;
            if (e.key != wParam) continue;
            if (needShift != shift || needCtrl != ctrl || needAlt != alt)
                continue;
        } else {
            if (msg != WM_CHAR && msg != WM_SYSCHAR) continue;
            if (toupper((unsigned char)e.key) !=
                toupper((unsigned char)wParam))
                continue;
            if (needAlt != (msg == WM_SYSCHAR)) continue;
        }
        cmdOut = e.cmd;
        return true;
    }
    return false;
}
// GetMessage/PeekMessage 取訊息當下的修飾鍵快照（供 TranslateAccelerator）
static bool g_lastMsgShift = false, g_lastMsgCtrl = false,
            g_lastMsgAlt = false;
static void SnapshotModifiers() {
    g_lastMsgShift = (GetKeyState(VK_SHIFT) & 0x8000) != 0;
    g_lastMsgCtrl = (GetKeyState(VK_CONTROL) & 0x8000) != 0;
    g_lastMsgAlt = (GetKeyState(VK_MENU) & 0x8000) != 0;
}
static void WriteGuestMsg(uint16_t sel, uint16_t off, const MSG& msg) {
    // MSG16: hwnd, message, wParam, lParam(4), time(4), pt(4)
    g_mem.Write16(sel, off, GuestHwnd(msg.hwnd));
    g_mem.Write16(sel, (uint16_t)(off + 2), (uint16_t)msg.message);
    g_mem.Write16(sel, (uint16_t)(off + 4), (uint16_t)msg.wParam);
    g_mem.Write32(sel, (uint16_t)(off + 6), (uint32_t)msg.lParam);
    g_mem.Write32(sel, (uint16_t)(off + 10), msg.time);
    g_mem.Write16(sel, (uint16_t)(off + 14), (uint16_t)msg.pt.x);
    g_mem.Write16(sel, (uint16_t)(off + 16), (uint16_t)msg.pt.y);
}
// 中繼檔：guest handle -> 宿主 HMETAFILE（宿主 GDI 記錄/重播真 WMF）
static std::map<uint16_t, HMETAFILE> g_metafiles;
// CreateDIBSection：guest bits 段與宿主 DIB bits 在 BitBlt 等時同步
struct DibSectionInfo {
    HBITMAP hostBmp = nullptr;
    uint16_t guestSel = 0;   // guest bits 所在 selector（GlobalAlloc）
    uint32_t size = 0;
    void* hostBits = nullptr;
};
static std::map<uint16_t, DibSectionInfo> g_dibSections;  // guest bitmap -> info
static void DibSectionSyncToHost(uint16_t guestBmp) {
    auto it = g_dibSections.find(guestBmp);
    if (it == g_dibSections.end() || !it->second.hostBits) return;
    uint8_t* dst = (uint8_t*)it->second.hostBits;
    for (uint32_t i = 0; i < it->second.size; ++i)
        dst[i] = g_mem.Read8(it->second.guestSel, (uint16_t)i);
}
static void DibSectionSyncToGuest(uint16_t guestBmp) {
    auto it = g_dibSections.find(guestBmp);
    if (it == g_dibSections.end() || !it->second.hostBits) return;
    const uint8_t* src = (const uint8_t*)it->second.hostBits;
    for (uint32_t i = 0; i < it->second.size; ++i)
        g_mem.Write8(it->second.guestSel, (uint16_t)i, src[i]);
}
static uint16_t SelectedGuestBitmap(HDC dc) {
    auto it = g_selectedGdi.find(dc);
    if (it == g_selectedGdi.end()) return 0;
    auto b = it->second.find(OBJ_BITMAP);
    return b == it->second.end() ? 0 : b->second;
}
// 讀 guest BITMAPINFO（header + 色表）組宿主 BITMAPINFO 緩衝；
// 回傳 bits 每列 stride 與影像大小（lines 參數給定時）
static std::vector<uint8_t> ReadGuestBitmapInfo(uint16_t sel, uint16_t off,
                                                int& width, int& height,
                                                int& bitCount,
                                                int& clrUsed) {
    std::vector<uint8_t> buf(40, 0);
    for (int i = 0; i < 40; ++i)
        buf[i] = g_mem.Read8(sel, (uint16_t)(off + i));
    width = (int32_t)(buf[4] | (buf[5] << 8) | (buf[6] << 16) |
                      ((uint32_t)buf[7] << 24));
    height = (int32_t)(buf[8] | (buf[9] << 8) | (buf[10] << 16) |
                       ((uint32_t)buf[11] << 24));
    bitCount = buf[14] | (buf[15] << 8);
    clrUsed = (int32_t)(buf[32] | (buf[33] << 8) | (buf[34] << 16) |
                        ((uint32_t)buf[35] << 24));
    int colors = clrUsed;
    if (colors == 0 && bitCount > 0 && bitCount <= 8)
        colors = 1 << bitCount;
    if (bitCount == 16 || bitCount == 32) {
        uint32_t compression = buf[16] | (buf[17] << 8) | (buf[18] << 16) |
                               ((uint32_t)buf[19] << 24);
        if (compression == BI_BITFIELDS && colors < 3) colors = 3;
    }
    buf.resize(40 + colors * 4, 0);
    for (size_t i = 40; i < buf.size(); ++i)
        buf[i] = g_mem.Read8(sel, (uint16_t)(off + i));
    return buf;
}
static int DibStride(int width, int bitCount) {
    return ((width * bitCount + 31) / 32) * 4;
}

// ---------------------------------------------------------------------------
// 第七輪 API 分派（大輪次）：KERNEL / USER / GDI / MMSYSTEM / SHELL / VER /
// LZEXPAND 批次補強。DispatchApi 先呼叫本函式，handled=true 時採用 out。
// 參數大小同步登錄於 ApiParamBytes 第七輪區段（清 stack 用，必須一致）。
// ---------------------------------------------------------------------------
static std::map<uint16_t, uint32_t> g_selBase, g_selLimit;
static std::map<std::string, std::pair<uint16_t, uint16_t>> g_resHandlers;
static int g_handleCount = 20;
static std::map<HWND, std::map<std::string, uint16_t>> g_props;
static std::map<HWND, std::map<int, uint32_t>> g_classWords;
static HWND g_clipViewer = nullptr, g_clipViewerNext = nullptr;
static HWND g_sysModal = nullptr;
static int g_cursorShowCount = 0;
static bool g_hardwareInput = true;
static uint32_t g_msgExtraInfo = 0;
struct DeferItem { HWND hwnd, after; int x, y, cx, cy; UINT flags; };
static std::map<uint16_t, std::vector<DeferItem>> g_deferPos;
static std::map<uint16_t, FILE*> g_commFiles;
static std::string GuestPath(const std::string& p) {
    std::string r = p;
    for (auto& ch : r) if (ch == '\\') ch = '/';
    return r;
}
static HWND HostInsertAfter(uint16_t g) {
    if (g == 0) return HWND_TOP;
    if (g == 1) return HWND_BOTTOM;
    if (g == 0xFFFF) return HWND_TOPMOST;
    if (g == 0xFFFE) return HWND_NOTOPMOST;
    return HostHwnd(g);
}
static void WriteGuestPoint(uint16_t sel, uint16_t off, int x, int y) {
    if (!sel) return;
    g_mem.Write16(sel, off, (uint16_t)x);
    g_mem.Write16(sel, (uint16_t)(off + 2), (uint16_t)y);
}
static bool DispatchApi7(const std::string& name, const Import& im,
                         uint32_t& out);
static bool DispatchApi7GdiMm(const std::string& name, const Import& im,
                              uint32_t& out);
static bool DispatchApi7(const std::string& name, const Import& im,
                         uint32_t& out) {
    (void)im;
    // ================= KERNEL =================
    if (name == "GetCurrentPDB") { out = 0x0ABC; return true; }
    if (name == "SetHandleCount") {
        ApiArgs a({2});
        int prev = g_handleCount;
        g_handleCount = std::max(20, (int)a.Word(0));
        out = prev;
        return true;
    }
    if (name == "AllocSelector" || name == "CreateSelector") {
        ApiArgs a({2});
        out = g_mem.Alias(a.Word(0));
        if (!out) out = g_mem.Alloc(0x10000);
        return true;
    }
    if (name == "FreeSelector") {
        ApiArgs a({2});
        g_mem.Free(a.Word(0));
        g_selBase.erase(a.Word(0));
        g_selLimit.erase(a.Word(0));
        out = 0;
        return true;
    }
    if (name == "PrestoChangoSelector") {
        ApiArgs a({2, 2});
        auto it = g_mem.segs.find(a.Word(0));
        if (it == g_mem.segs.end()) { out = 0; return true; }
        g_mem.segs[a.Word(1)] = it->second;
        out = a.Word(1);
        return true;
    }
    if (name == "GetSelectorBase") {
        ApiArgs a({2});
        auto it = g_selBase.find(a.Word(0));
        out = it == g_selBase.end() ? ((uint32_t)a.Word(0) << 4) : it->second;
        return true;
    }
    if (name == "SetSelectorBase") {
        ApiArgs a({2, 4});
        g_selBase[a.Word(0)] = a.Dword(1);
        out = a.Word(0);
        return true;
    }
    if (name == "GetSelectorLimit") {
        ApiArgs a({2});
        auto it = g_selLimit.find(a.Word(0));
        out = it == g_selLimit.end()
                  ? (uint32_t)std::max<size_t>(g_mem.Size(a.Word(0)), 1) - 1
                  : it->second;
        return true;
    }
    if (name == "SetSelectorLimit") {
        ApiArgs a({2, 4});
        g_selLimit[a.Word(0)] = a.Dword(1);
        if (a.Dword(1) + 1 > g_mem.Size(a.Word(0)) && a.Dword(1) < 0x10000)
            g_mem.Resize(a.Word(0), a.Dword(1) + 1);
        out = a.Word(0);
        return true;
    }
    if (name == "_hread" || name == "_hwrite") {
        ApiArgs a({2, 4, 4});
        auto it = g_files.find(a.Word(0));
        if (it == g_files.end()) { out = 0xFFFFFFFF; return true; }
        uint16_t sel, off; a.FarPtr(1, sel, off);
        uint32_t count = a.Dword(2);
        uint32_t done = 0;
        for (; done < count; ++done) {
            // huge pointer：跨 64K selector += __AHINCR(8)
            uint16_t s2 = (uint16_t)(sel + ((off + done) >> 16) * 8);
            uint16_t o2 = (uint16_t)(off + done);
            if (name == "_hread") {
                int ch = fgetc(it->second);
                if (ch == EOF) break;
                g_mem.Write8(s2, o2, (uint8_t)ch);
            } else if (fputc(g_mem.Read8(s2, o2),
                             it->second) == EOF) break;
        }
        out = done;
        return true;
    }
    if (name == "GetFileAttributes") {
        ApiArgs a({4});
        DWORD attr = GetFileAttributesW(ToWide(GuestPath(a.Str(0))).c_str());
        out = attr == INVALID_FILE_ATTRIBUTES ? 0xFFFFFFFF : attr;
        return true;
    }
    if (name == "SetFileAttributes") {
        ApiArgs a({4, 2});
        out = SetFileAttributesW(ToWide(GuestPath(a.Str(0))).c_str(),
                                 a.Word(1));
        return true;
    }
    if (name == "AnsiUpper" || name == "AnsiLower") {
        ApiArgs a({4});
        uint16_t sel, off; a.FarPtr(0, sel, off);
        if (sel && off) {  // 字串形式（高字組非 0 時為指標）
            std::string s = g_mem.ReadStr(sel, off);
            for (auto& ch : s)
                ch = (char)(name == "AnsiUpper"
                                ? toupper((unsigned char)ch)
                                : tolower((unsigned char)ch));
            WriteGuestStr(sel, off, s, (int)s.size() + 1);
            out = a.Dword(0);
        } else {            // 單一字元形式
            uint16_t ch = off;
            out = name == "AnsiUpper" ? toupper(ch) : tolower(ch);
        }
        return true;
    }
    if (name == "AnsiUpperBuff" || name == "AnsiLowerBuff") {
        ApiArgs a({4, 2});
        uint16_t sel, off; a.FarPtr(0, sel, off);
        for (int i = 0; i < a.Word(1); ++i) {
            uint8_t ch = g_mem.Read8(sel, (uint16_t)(off + i));
            g_mem.Write8(sel, (uint16_t)(off + i),
                         (uint8_t)(name == "AnsiUpperBuff"
                                       ? toupper(ch) : tolower(ch)));
        }
        out = a.Word(1);
        return true;
    }
    if (name == "AnsiNext") {
        ApiArgs a({4});
        uint16_t sel, off; a.FarPtr(0, sel, off);
        uint8_t ch = g_mem.Read8(sel, off);
        int step = (ch >= 0x81 && ch <= 0xFE &&
                    g_mem.Read8(sel, (uint16_t)(off + 1)) >= 0x40) ? 2 : 1;
        if (!ch) step = 0;
        out = ((uint32_t)sel << 16) | (uint16_t)(off + step);
        return true;
    }
    if (name == "AnsiPrev") {
        ApiArgs a({4, 4});
        uint16_t bSel, bOff, cSel, cOff;
        a.FarPtr(0, bSel, bOff);
        a.FarPtr(1, cSel, cOff);
        int step = 1;
        if (cOff >= bOff + 2) {
            uint8_t prev2 = g_mem.Read8(cSel, (uint16_t)(cOff - 2));
            uint8_t prev1 = g_mem.Read8(cSel, (uint16_t)(cOff - 1));
            if (prev2 >= 0x81 && prev2 <= 0xFE && prev1 >= 0x40) step = 2;
        }
        out = ((uint32_t)cSel << 16) |
              (uint16_t)std::max<int>(bOff, (int)cOff - step);
        return true;
    }
    if (name == "AccessResource") {
        ApiArgs a({2, 2});
        auto it = g_resHandles.find(a.Word(1));
        if (it == g_resHandles.end()) { out = 0xFFFF; return true; }
        // 以暫存檔方式回傳檔案 handle（guest 可 _lread 資源內容）
        FILE* f = tmpfile();
        if (!f) { out = 0xFFFF; return true; }
        fwrite(it->second->data.data(), 1, it->second->data.size(), f);
        rewind(f);
        out = GuestFile(f);
        return true;
    }
    if (name == "AllocResource") {
        ApiArgs a({2, 2, 4});
        auto it = g_resHandles.find(a.Word(1));
        uint32_t size = a.Dword(2);
        if (!size && it != g_resHandles.end())
            size = (uint32_t)it->second->data.size();
        uint16_t h = GuestGlobalAlloc(0, size ? size : 1);
        if (it != g_resHandles.end())
            for (size_t i = 0; i < it->second->data.size() && i < size; ++i)
                g_mem.Write8(h, (uint16_t)i, it->second->data[i]);
        out = h;
        return true;
    }
    if (name == "SetResourceHandler") {
        ApiArgs a({2, 4, 4});
        uint16_t tSel, tOff, pSel, pOff;
        a.FarPtr(1, tSel, tOff);
        a.FarPtr(2, pSel, pOff);
        std::string type = tSel ? g_mem.ReadStr(tSel, tOff)
                                : std::to_string(tOff);
        auto prev = g_resHandlers[type];
        g_resHandlers[type] = {pSel, pOff};
        out = ((uint32_t)prev.first << 16) | prev.second;
        return true;
    }
    if (name == "LoadModule") {
        ApiArgs a({4, 4});
        std::string path = a.Str(0);
        Logf("[KERNEL] LoadModule %s\n", path.c_str());
        if (IsSystemModule(path)) {
            out = SystemModuleHandle(path);
            return true;
        }
        std::string err;
        NeModule* dll = LoadGuestDll(path, err);
        out = dll ? dll->handle : 0;
        if (!dll) Logf("[KERNEL] LoadModule 失敗: %s\n", err.c_str());
        return true;
    }
    if (name == "FreeModule") {
        ApiArgs a({2});
        for (auto& dll : g_dlls)
            if (dll->handle == a.Word(0) && dll->refCount > 0)
                --dll->refCount;
        out = 1;
        return true;
    }
    if (name == "DefineHandleTable") {
        ApiArgs a({2});
        out = 1;
        return true;
    }
    if (name == "LockSegment" || name == "UnlockSegment") {
        ApiArgs a({2});
        uint16_t sel = a.Word(0) == 0xFFFF ? LocalHeapSel() : a.Word(0);
        out = g_mem.Valid(sel) ? sel : 0;
        return true;
    }
    if (name == "GlobalDosAlloc") {
        ApiArgs a({4});
        uint16_t sel = GuestGlobalAlloc(0, a.Dword(0) ? a.Dword(0) : 1);
        // 回傳 DX=selector, AX=paragraph（近似：selector>>3 對映段址）
        out = ((uint32_t)sel << 16) | (sel >> 3);
        return true;
    }
    if (name == "GlobalDosFree") {
        ApiArgs a({2});
        g_globalBlocks.erase(a.Word(0));
        g_mem.Free(a.Word(0));
        out = 0;
        return true;
    }
    if (name == "Dos3Call") {
        // INT 21h 子集轉宿主（部分實作，明標）：AH=功能號
        Cpu& c = g_cpu;
        uint8_t ah = (c.AX() >> 8) & 0xFF;
        Logf("[KERNEL] Dos3Call AH=%02X BX=%04X CX=%04X DS:DX=%04X:%04X（子集）\n", ah, c.BX(), c.CX(), c.DS(), c.DX());
        auto setCarry = [&](bool on) {
            c.cf = on;
        };
        switch (ah) {
            case 0x30:  // 取 DOS 版本
                c.AX() = 0x0006; c.BX() = 0; c.CX() = 0;
                setCarry(false);
                break;
            case 0x25: case 0x35:  // 設定/取中斷向量（記錄）
                setCarry(false);
                break;
            case 0x40: case 0x3F: {  // 寫/讀檔案 BX=handle CX=count DS:DX
                auto it = g_files.find(c.BX());
                if (it == g_files.end()) { setCarry(true); c.AX() = 6; break; }
                uint32_t done = 0;
                for (; done < c.CX(); ++done) {
                    if (ah == 0x40) {
                        if (fputc(g_mem.Read8(c.DS(),
                                              (uint16_t)(c.DX() + done)),
                                  it->second) == EOF) break;
                    } else {
                        int ch = fgetc(it->second);
                        if (ch == EOF) break;
                        g_mem.Write8(c.DS(), (uint16_t)(c.DX() + done),
                                     (uint8_t)ch);
                    }
                }
                c.AX() = (uint16_t)done;
                setCarry(false);
                break;
            }
            case 0x3E: {  // 關檔
                auto it = g_files.find(c.BX());
                if (it != g_files.end()) {
                    fclose(it->second);
                    g_files.erase(it);
                }
                setCarry(false);
                break;
            }
            case 0x42: {  // seek
                auto it = g_files.find(c.BX());
                if (it == g_files.end()) { setCarry(true); c.AX() = 6; break; }
                long off = (long)(((uint32_t)c.CX() << 16) | c.DX());
                fseek(it->second, off, c.AX() & 0xFF);
                long pos = ftell(it->second);
                c.AX() = pos & 0xFFFF;
                c.DX() = (pos >> 16) & 0xFFFF;
                setCarry(false);
                break;
            }
            case 0x44: {  // IOCTL：AL=0 取裝置資訊，DX bit7=1 字元裝置
                // VB runtime 載 VBX 前檢查，檔案回 bit7=0
                // （Chinese Solitaire MHFS200.VBX 實測）
                if ((c.AX() & 0xFF) == 0) {
                    c.DX() = 0x0000;  // 一般檔案
                    setCarry(false);
                } else if ((c.AX() & 0xFF) == 1) {
                    setCarry(false);
                } else {
                    setCarry(true); c.AX() = 1;
                }
                break;
            }
            case 0x2A: {  // 取日期
                SYSTEMTIME st; GetLocalTime(&st);
                c.CX() = st.wYear;
                c.DX() = (st.wMonth << 8) | st.wDay;
                c.AX() = (c.AX() & 0xFF00) | st.wDayOfWeek;
                setCarry(false);
                break;
            }
            case 0x2C: {  // 取時間
                SYSTEMTIME st; GetLocalTime(&st);
                c.CX() = (st.wHour << 8) | st.wMinute;
                c.DX() = (st.wSecond << 8) | (st.wMilliseconds / 10);
                setCarry(false);
                break;
            }
            case 0x3D: case 0x3C: {  // 開啟/建立 DS:DX（Leonard 實測）
                std::string name = g_mem.ReadStr(c.DS(), c.DX());
                std::string path = name;
                FILE* probe = fopen(path.c_str(), "rb");
                if (probe) fclose(probe);
                else if (!g_dosBaseDir.empty()) {
                    size_t sl = path.find_last_of("\\/");
                    std::string alt = g_dosBaseDir +
                        (sl == std::string::npos ? path
                                                 : path.substr(sl + 1));
                    FILE* p2 = fopen(alt.c_str(), "rb");
                    if (p2) { fclose(p2); path = alt; }
                    else if (name.find(':') == std::string::npos)
                        path = g_dosBaseDir + name;
                }
                int al = c.AX() & 0xFF;
                const char* mode = ah == 0x3C ? "wb+" :
                    (al & 3) == 1 ? "ab" : (al & 3) == 2 ? "rb+" : "rb";
                FILE* f = fopen(path.c_str(), mode);
                if (!f && (al & 3) == 2) f = fopen(path.c_str(), "rb");
                Logf("[KERNEL] Dos3Call AH=%02X %s -> %s\n", ah,
                     name.c_str(), f ? "OK" : "失敗");
                if (!f) { setCarry(true); c.AX() = 2; break; }
                c.AX() = GuestFile(f);
                setCarry(false);
                break;
            }
            case 0x45: case 0x46: {  // dup handle（Leonardo swap，第二十輪）
                auto fit = g_dosFiles.find(c.BX());
                if (fit == g_dosFiles.end()) { c.cf = true; c.AX() = 6; break; }
                int h = ah == 0x46 ? c.CX() : g_dosNextHandle++;
                g_dosFiles[h] = fit->second;
                c.AX() = (uint16_t)h; c.cf = false; break; }
            case 0x41: {  // 刪除 DS:DX
                std::string name = g_mem.ReadStr(c.DS(), c.DX());
                std::string path = name.find(':') == std::string::npos
                    ? g_dosBaseDir + name : name;
                bool ok = remove(path.c_str()) == 0;
                setCarry(!ok);
                if (!ok) c.AX() = 2;
                break;
            }
            case 0x4C: case 0x00: {  // 結束程式：乾淨停機
                char buf[64];
                snprintf(buf, sizeof(buf),
                         "guest Dos3Call AH=%02X 結束 AL=%u",
                         ah, c.AX() & 0xFF);
                c.halted = true; c.fault = buf;
                Logf("[KERNEL] %s\n", buf);
                break;
            }
            default:
                setCarry(true);
                c.AX() = 1;  // invalid function
                Logf("[KERNEL] Dos3Call AH=%02X 未支援\n", ah);
                break;
        }
        out = ((uint32_t)c.DX() << 16) | c.AX();
        return true;
    }
    if (name == "GetCodeHandle") {
        ApiArgs a({4});
        uint16_t sel, off; a.FarPtr(0, sel, off);
        out = sel;
        return true;
    }
    if (name == "GetCodeInfo") {
        ApiArgs a({4, 4});
        uint16_t pSel, pOff, sSel, sOff;
        a.FarPtr(0, pSel, pOff);
        a.FarPtr(1, sSel, sOff);
        if (sSel) {  // SEGINFO16 近似欄位
            g_mem.Write16(sSel, sOff, 0);                    // offSegment
            g_mem.Write16(sSel, (uint16_t)(sOff + 2), pSel);
            g_mem.Write16(sSel, (uint16_t)(sOff + 4), 0);    // cbytes
            g_mem.Write16(sSel, (uint16_t)(sOff + 6), 0);    // flags
            g_mem.Write16(sSel, (uint16_t)(sOff + 8), 0xFFFF);
        }
        out = 1;
        return true;
    }
    if (name == "GetInstanceData") {
        ApiArgs a({2, 2, 2});
        NeModule* owner = ModuleByHandle(a.Word(0));
        uint16_t srcSel = owner ? owner->DataSel() : LocalHeapSel();
        uint16_t dstSel = LocalHeapSel();
        int count = a.Word(2);
        for (int i = 0; i < count; ++i)
            g_mem.Write8(dstSel, (uint16_t)(a.Word(1) + i),
                         g_mem.Read8(srcSel, (uint16_t)(a.Word(1) + i)));
        out = count;
        return true;
    }
    if (name == "Catch") {
        ApiArgs a({4});
        uint16_t sel, off; a.FarPtr(0, sel, off);
        Cpu& c = g_cpu;
        // CATCHBUF: SP, SS, IP, CS, BP, DI, SI, DS, ES（近似佈局）
        uint16_t retIp = g_mem.Read16(c.SS(), c.SP());
        uint16_t retCs = g_mem.Read16(c.SS(), (uint16_t)(c.SP() + 2));
        uint16_t vals[9] = {(uint16_t)(c.SP() + 8), c.SS(), retIp, retCs,
                            c.BP(), c.DI(), c.SI(), c.DS(), c.ES()};
        for (int i = 0; i < 9; ++i)
            g_mem.Write16(sel, (uint16_t)(off + i * 2), vals[i]);
        out = 0;
        return true;
    }
    if (name == "Throw") {
        ApiArgs a({4, 2});
        uint16_t sel, off; a.FarPtr(0, sel, off);
        uint16_t throwValue = a.Word(1);
        Cpu& c = g_cpu;
        uint16_t sp = g_mem.Read16(sel, off);
        uint16_t ss = g_mem.Read16(sel, (uint16_t)(off + 2));
        uint16_t ip = g_mem.Read16(sel, (uint16_t)(off + 4));
        uint16_t cs = g_mem.Read16(sel, (uint16_t)(off + 6));
        c.BP() = g_mem.Read16(sel, (uint16_t)(off + 8));
        c.DI() = g_mem.Read16(sel, (uint16_t)(off + 10));
        c.SI() = g_mem.Read16(sel, (uint16_t)(off + 12));
        c.DS() = g_mem.Read16(sel, (uint16_t)(off + 14));
        c.ES() = g_mem.Read16(sel, (uint16_t)(off + 16));
        // 改寫 stack 上的 return 位址，StepWithThunk 會跳到 Catch 點；
        // SP 調整：把目前 stack 頂改為目標 SS:SP-4 並寫入 cs/ip
        c.SS() = ss;
        c.SP() = (uint16_t)(sp - 4);
        g_mem.Write16(c.SS(), c.SP(), ip);
        g_mem.Write16(c.SS(), (uint16_t)(c.SP() + 2), cs);
        // Throw 的回傳值經 AX 傳給 Catch 呼叫端（StepWithThunk 設定 AX）
        out = throwValue ? throwValue : 1;
        Logf("[KERNEL] Throw -> %04X:%04X value=%u\n", cs, ip, out);
        return true;
    }
    if (name == "GetPrivateProfileSection" || name == "GetProfileSection") {
        bool priv = name == "GetPrivateProfileSection";
        ApiArgs a(priv ? std::vector<int>{4, 4, 2, 4}
                       : std::vector<int>{4, 4, 2});
        std::string section = a.Str(0);
        uint16_t sel, off; a.FarPtr(1, sel, off);
        int bufSize = a.Word(2);
        std::string file = priv ? a.Str(3) : "WIN.INI";
        auto lines = ReadIniLines(IniPathStr(file));
        std::string result;
        bool inSection = false;
        for (auto& line : lines) {
            std::string t = TrimIni(line);
            if (!t.empty() && t[0] == '[') {
                inSection = UpperStr(t) == "[" + UpperStr(section) + "]";
                continue;
            }
            if (inSection && !t.empty() && t[0] != ';') {
                result += t;
                result.push_back('\0');
            }
        }
        int n = std::min<int>((int)result.size(), bufSize - 2);
        if (n < 0) n = 0;
        for (int i = 0; i < n; ++i)
            g_mem.Write8(sel, (uint16_t)(off + i), (uint8_t)result[i]);
        if (sel && bufSize >= 2) {
            g_mem.Write8(sel, (uint16_t)(off + n), 0);
            g_mem.Write8(sel, (uint16_t)(off + n + 1), 0);
        }
        out = n;
        return true;
    }
    if (name == "WritePrivateProfileSection" ||
        name == "WriteProfileSection") {
        bool priv = name == "WritePrivateProfileSection";
        ApiArgs a(priv ? std::vector<int>{4, 4, 4}
                       : std::vector<int>{4, 4});
        std::string section = a.Str(0);
        uint16_t sel, off; a.FarPtr(1, sel, off);
        std::string file = priv ? a.Str(2) : "WIN.INI";
        // 雙 null 結尾的 key=value 串逐筆寫入
        int p = 0;
        while (sel) {
            std::string entry = g_mem.ReadStr(sel, (uint16_t)(off + p));
            if (entry.empty()) break;
            size_t eq = entry.find('=');
            if (eq != std::string::npos)
                IniSetString(file, section, entry.substr(0, eq),
                             entry.substr(eq + 1), false);
            p += (int)entry.size() + 1;
            if (p > 8192) break;
        }
        out = 1;
        return true;
    }
    if (name == "GetFreeMemInfo") {
        ApiArgs a({4});
        uint16_t sel, off; a.FarPtr(0, sel, off);
        if (sel) {  // MEMMANINFO 近似
            g_mem.Write32(sel, off, 64);                 // dwSize
            g_mem.Write32(sel, (uint16_t)(off + 4), 0x800000);
            g_mem.Write32(sel, (uint16_t)(off + 8), 0x100000);
            g_mem.Write32(sel, (uint16_t)(off + 12), 0x400000);
        }
        out = 1;
        return true;
    }
    if (name == "ValidateCodeSegments" || name == "ValidateFreeSpaces") {
        out = 1;
        return true;
    }
    if (name == "DirectedYield") {
        ApiArgs a({2});
        Sleep(0);
        out = 0;
        return true;
    }
    // --- KERNEL 通訊（COMM）基本組 ---
    if (name == "OpenComm") {
        ApiArgs a({4, 2, 2});
        std::string dev = a.Str(0);
        Logf("[COMM] OpenComm %s\n", dev.c_str());
        // 無真串列裝置時回傳錯誤碼（IE_OPEN=-2 的 Win16 形式 0xFFFE）
        HANDLE h = CreateFileW(ToWide("\\\\.\\" + dev).c_str(),
                               GENERIC_READ | GENERIC_WRITE, 0, nullptr,
                               OPEN_EXISTING, 0, nullptr);
        if (h == INVALID_HANDLE_VALUE) { out = 0xFFFE; return true; }
        CloseHandle(h);
        FILE* f = tmpfile();
        uint16_t g = GuestFile(f);
        g_commFiles[g] = f;
        out = g;
        return true;
    }
    if (name == "CloseComm" || name == "FlushComm" ||
        name == "SetCommBreak" || name == "ClearCommBreak") {
        ApiArgs a(name == "FlushComm" ? std::vector<int>{2, 2}
                                      : std::vector<int>{2});
        if (name == "CloseComm") {
            auto it = g_commFiles.find(a.Word(0));
            if (it != g_commFiles.end()) {
                fclose(it->second);
                g_files.erase(a.Word(0));
                g_commFiles.erase(it);
            }
        }
        out = 0;
        return true;
    }
    if (name == "ReadComm" || name == "WriteComm") {
        ApiArgs a({2, 4, 2});
        auto it = g_commFiles.find(a.Word(0));
        if (it == g_commFiles.end()) { out = 0xFFFF; return true; }
        uint16_t sel, off; a.FarPtr(1, sel, off);
        int done = 0;
        for (; done < a.Word(2); ++done) {
            if (name == "ReadComm") {
                int ch = fgetc(it->second);
                if (ch == EOF) break;
                g_mem.Write8(sel, (uint16_t)(off + done), (uint8_t)ch);
            } else if (fputc(g_mem.Read8(sel, (uint16_t)(off + done)),
                             it->second) == EOF) break;
        }
        out = done;
        return true;
    }
    if (name == "GetCommError") {
        ApiArgs a({2, 4});
        uint16_t sel, off; a.FarPtr(1, sel, off);
        if (sel) for (int i = 0; i < 10; ++i)
            g_mem.Write8(sel, (uint16_t)(off + i), 0);  // COMSTAT 清零
        out = 0;
        return true;
    }
    if (name == "SetCommState" || name == "GetCommState") {
        ApiArgs a({4});
        uint16_t sel, off; a.FarPtr(0, sel, off);
        if (name == "GetCommState" && sel) {
            // DCB16 近似預設：9600,8,N,1
            g_mem.Write8(sel, off, 0);                       // Id
            g_mem.Write16(sel, (uint16_t)(off + 1), 9600);   // BaudRate
            g_mem.Write8(sel, (uint16_t)(off + 3), 8);       // ByteSize
            g_mem.Write8(sel, (uint16_t)(off + 4), 0);       // Parity
            g_mem.Write8(sel, (uint16_t)(off + 5), 0);       // StopBits
        }
        out = 0;
        return true;
    }
    if (name == "BuildCommDCB") {
        ApiArgs a({4, 4});
        std::string def = UpperStr(a.Str(0));
        uint16_t sel, off; a.FarPtr(1, sel, off);
        // 解析 "COM1:9600,N,8,1" 形式
        int baud = 9600, byteSize = 8, parity = 0, stop = 0;
        size_t colon = def.find(':');
        std::string rest = colon == std::string::npos ? def
                                                      : def.substr(colon + 1);
        int vals[4] = {0, 0, 0, 0};
        int vi = 0;
        std::string tok;
        auto flushTok = [&]() {
            if (tok.empty() || vi >= 4) { tok.clear(); return; }
            if (tok == "N") parity = 0;
            else if (tok == "O") parity = 1;
            else if (tok == "E") parity = 2;
            else vals[vi++] = atoi(tok.c_str());
            tok.clear();
        };
        for (char ch : rest) {
            if (ch == ',' || ch == ' ') flushTok();
            else tok.push_back(ch);
        }
        flushTok();
        if (vals[0]) baud = vals[0];
        if (vals[1]) byteSize = vals[1];
        if (vals[2]) stop = vals[2] == 2 ? 2 : 0;
        if (sel) {
            g_mem.Write8(sel, off, 0);
            g_mem.Write16(sel, (uint16_t)(off + 1), (uint16_t)baud);
            g_mem.Write8(sel, (uint16_t)(off + 3), (uint8_t)byteSize);
            g_mem.Write8(sel, (uint16_t)(off + 4), (uint8_t)parity);
            g_mem.Write8(sel, (uint16_t)(off + 5), (uint8_t)stop);
        }
        out = 0;
        return true;
    }
    if (name == "EscapeCommFunction" || name == "TransmitCommChar" ||
        name == "UngetCommChar" || name == "EnableCommNotification") {
        ApiArgs a(name == "EnableCommNotification"
                      ? std::vector<int>{2, 2, 2, 2}
                      : std::vector<int>{2, 2});
        out = name == "EnableCommNotification" ? 1 : 0;
        return true;
    }
    // ================= USER =================
    if (name == "SetWindowPos") {
        ApiArgs a({2, 2, 2, 2, 2, 2, 2});
        HWND h = HostHwnd(a.Word(0));
        if (!h) { out = 0; return true; }
        HWND target = h;
        auto fit = g_childToFrame.find(h);
        // 有移動或改尺寸或顯示/隱藏都轉 frame（第十八輪 OWL：
        // 只改尺寸 NOMOVE 時舊碼改 child、frame 不長大裁掉面板）
        if (fit != g_childToFrame.end() &&
            (!(a.Word(6) & SWP_NOMOVE) || !(a.Word(6) & SWP_NOSIZE) ||
             (a.Word(6) & (SWP_SHOWWINDOW | SWP_HIDEWINDOW))))
            target = fit->second;
        Logf("[API] SetWindowPos guest=%04X x=%d y=%d cx=%d cy=%d flags=%04X\n",
             a.Word(0), (int16_t)a.Word(2), (int16_t)a.Word(3),
             (int16_t)a.Word(4), (int16_t)a.Word(5), a.Word(6));
        int px = (int16_t)a.Word(2), py = (int16_t)a.Word(3);
        if (!GetParent(target) && !(a.Word(6) & SWP_NOMOVE)) {
            // 頂層視窗位置夾回螢幕內（guest INI 位置垃圾值時
            // 視窗開到畫面外，Fractint 實測 2466,2498）
            int sw = GetSystemMetrics(SM_CXSCREEN);
            int sh = GetSystemMetrics(SM_CYSCREEN);
            if (px > sw - 50 || px < -50) px = 60;
            if (py > sh - 50 || py < -50) py = 40;
        }
        out = SetWindowPos(target, HostInsertAfter(a.Word(1)),
                           px, py,
                           (int16_t)a.Word(4), (int16_t)a.Word(5),
                           a.Word(6));
        if (fit != g_childToFrame.end()) LayoutFrameChild(fit->second);
        return true;
    }
    if (name == "BeginDeferWindowPos") {
        ApiArgs a({2});
        uint16_t g = g_nextHandle++;
        g_deferPos[g] = {};
        g_deferPos[g].reserve(a.Word(0));
        out = g;
        return true;
    }
    if (name == "DeferWindowPos") {
        ApiArgs a({2, 2, 2, 2, 2, 2, 2, 2});
        auto it = g_deferPos.find(a.Word(0));
        if (it == g_deferPos.end()) { out = 0; return true; }
        HWND deferTarget = HostHwnd(a.Word(1));
        auto dfit = g_childToFrame.find(deferTarget);
        if (dfit != g_childToFrame.end() &&
            (!(a.Word(7) & SWP_NOMOVE) || !(a.Word(7) & SWP_NOSIZE) ||
             (a.Word(7) & (SWP_SHOWWINDOW | SWP_HIDEWINDOW))))
            deferTarget = dfit->second;
        it->second.push_back({deferTarget,
                              HostInsertAfter(a.Word(2)),
                              (int16_t)a.Word(3), (int16_t)a.Word(4),
                              (int16_t)a.Word(5), (int16_t)a.Word(6),
                              a.Word(7)});
        out = a.Word(0);
        return true;
    }
    if (name == "EndDeferWindowPos") {
        ApiArgs a({2});
        auto it = g_deferPos.find(a.Word(0));
        if (it == g_deferPos.end()) { out = 0; return true; }
        HDWP hdwp = BeginDeferWindowPos((int)it->second.size());
        for (auto& d : it->second)
            if (d.hwnd && hdwp)
                hdwp = DeferWindowPos(hdwp, d.hwnd, d.after, d.x, d.y,
                                      d.cx, d.cy, d.flags);
        out = hdwp ? EndDeferWindowPos(hdwp) : 0;
        for (auto& d : it->second)
            if (g_frames.count(d.hwnd)) LayoutFrameChild(d.hwnd);
        g_deferPos.erase(it);
        return true;
    }
    if (name == "GetNextWindow") {
        ApiArgs a({2, 2});
        HWND h = HostHwnd(a.Word(0));
        out = GuestHwnd(h ? GetWindow(h, a.Word(1) == 2 ? GW_HWNDPREV
                                                        : GW_HWNDNEXT)
                          : nullptr);
        return true;
    }
    if (name == "CascadeWindows" || name == "TileWindows") {
        ApiArgs a({2, 2, 4, 2, 4});
        HWND parent = HostHwnd(a.Word(0));
        uint16_t rSel, rOff; a.FarPtr(2, rSel, rOff);
        RECT rc{};
        const RECT* prc = nullptr;
        if (rSel) { rc = ReadGuestRect(rSel, rOff); prc = &rc; }
        std::vector<HWND> kids;
        uint16_t kSel, kOff; a.FarPtr(4, kSel, kOff);
        if (kSel && a.Word(3))
            for (int i = 0; i < a.Word(3); ++i)
                kids.push_back(HostHwnd(
                    g_mem.Read16(kSel, (uint16_t)(kOff + i * 2))));
        if (name == "CascadeWindows")
            out = CascadeWindows(parent, a.Word(1), prc,
                                 (UINT)kids.size(),
                                 kids.empty() ? nullptr : kids.data());
        else
            out = TileWindows(parent, a.Word(1), prc, (UINT)kids.size(),
                              kids.empty() ? nullptr : kids.data());
        return true;
    }
    if (name == "ArrangeIconicWindows") {
        ApiArgs a({2});
        HWND h = HostHwnd(a.Word(0));
        out = h ? ArrangeIconicWindows(h) : 0;
        return true;
    }
    if (name == "GetSystemMenu") {
        ApiArgs a({2, 2});
        HWND h = HostHwnd(a.Word(0));
        if (!h) { out = 0; return true; }
        // 建立 guest 系統選單（還原/移動/大小/最小化/最大化/關閉）
        uint16_t menu = NewGuestMenu();
        auto add = [&](uint16_t id, const wchar_t* text, uint16_t flags) {
            GuestMenuItem item;
            item.id = id; item.text = text; item.flags = flags;
            g_menus[menu].items.push_back(item);
        };
        add(0xF120, L"還原(&R)", MF_STRING);
        add(0xF010, L"移動(&M)", MF_STRING);
        add(0xF000, L"大小(&S)", MF_STRING);
        add(0xF020, L"最小化(&N)", MF_STRING);
        add(0xF030, L"最大化(&X)", MF_STRING);
        GuestMenuItem sep; sep.flags = MF_SEPARATOR;
        g_menus[menu].items.push_back(sep);
        add(0xF060, L"關閉(&C)\tAlt+F4", MF_STRING);
        g_sysMenus[menu] = h;
        out = menu;
        return true;
    }
    if (name == "HiliteMenuItem") {
        ApiArgs a({2, 2, 2, 2});
        HWND h = HostHwnd(a.Word(0));
        GuestMenuItem* item = FindMenuItemRec(a.Word(1), a.Word(2));
        if (item) {
            if (a.Word(3) & MF_HILITE) item->flags |= MF_HILITE;
            else item->flags &= ~MF_HILITE;
        }
        auto fit = g_childToFrame.find(h);
        if (fit != g_childToFrame.end())
            InvalidateRect(fit->second, nullptr, FALSE);
        out = item ? 1 : 0;
        return true;
    }
    if (name == "PostAppMessage") {
        ApiArgs a({2, 2, 2, 4});
        out = PostThreadMessageW(GetCurrentThreadId(), a.Word(1),
                                 a.Word(2), (LPARAM)a.Dword(3));
        return true;
    }
    if (name == "GetMessagePos") {
        DWORD pos = GetMessagePos();
        POINT pt{(short)LOWORD(pos), (short)HIWORD(pos)};
        out = MAKELONG((uint16_t)pt.x, (uint16_t)pt.y);
        return true;
    }
    if (name == "GetMessageTime") {
        out = GetMessageTime();
        return true;
    }
    if (name == "GetMessageExtraInfo") {
        out = g_msgExtraInfo;
        return true;
    }
    if (name == "EnableHardwareInput") {
        ApiArgs a({2});
        bool prev = g_hardwareInput;
        g_hardwareInput = a.Word(0) != 0;
        out = prev ? 1 : 0;
        return true;
    }
    if (name == "GetKBCodePage") { out = 950; return true; }
    if (name == "VkKeyScan") {
        ApiArgs a({2});
        out = VkKeyScanW((wchar_t)(a.Word(0) & 0xFF));
        return true;
    }
    if (name == "MapVirtualKey") {
        ApiArgs a({2, 2});
        out = MapVirtualKeyW(a.Word(0), a.Word(1));
        return true;
    }
    if (name == "ToAscii") {
        ApiArgs a({2, 2, 4, 4, 2});
        uint16_t kSel, kOff, cSel, cOff;
        a.FarPtr(2, kSel, kOff);
        a.FarPtr(3, cSel, cOff);
        BYTE state[256] = {};
        if (kSel)
            for (int i = 0; i < 256; ++i)
                state[i] = g_mem.Read8(kSel, (uint16_t)(kOff + i));
        WORD ch = 0;
        int r = ToAscii(a.Word(0), a.Word(1), state, &ch, a.Word(4));
        if (cSel && r > 0) g_mem.Write16(cSel, cOff, ch);
        out = r;
        return true;
    }
    if (name == "GetKeyboardType") {
        ApiArgs a({2});
        out = GetKeyboardType(a.Word(0));
        return true;
    }
    if (name == "OemKeyScan") {
        ApiArgs a({2});
        out = OemKeyScan(a.Word(0));
        return true;
    }
    if (name == "OemToAnsi" || name == "AnsiToOem") {
        ApiArgs a({4, 4});
        uint16_t sSel, sOff, dSel, dOff;
        a.FarPtr(0, sSel, sOff);
        a.FarPtr(1, dSel, dOff);
        std::string s = g_mem.ReadStr(sSel, sOff);
        std::vector<char> buf(s.size() + 1, 0);
        if (name == "OemToAnsi")
            OemToCharBuffA(s.c_str(), buf.data(), (DWORD)s.size());
        else
            CharToOemBuffA(s.c_str(), buf.data(), (DWORD)s.size());
        WriteGuestStr(dSel, dOff, std::string(buf.data(), s.size()),
                      (int)s.size() + 1);
        out = 1;
        return true;
    }
    if (name == "OemToAnsiBuff" || name == "AnsiToOemBuff") {
        ApiArgs a({4, 4, 2});
        uint16_t sSel, sOff, dSel, dOff;
        a.FarPtr(0, sSel, sOff);
        a.FarPtr(1, dSel, dOff);
        int n = a.Word(2);
        std::string s;
        for (int i = 0; i < n; ++i)
            s.push_back((char)g_mem.Read8(sSel, (uint16_t)(sOff + i)));
        std::vector<char> buf(n + 1, 0);
        if (name == "OemToAnsiBuff")
            OemToCharBuffA(s.c_str(), buf.data(), n);
        else
            CharToOemBuffA(s.c_str(), buf.data(), n);
        for (int i = 0; i < n; ++i)
            g_mem.Write8(dSel, (uint16_t)(dOff + i), (uint8_t)buf[i]);
        out = 1;
        return true;
    }
    if (name == "SetClipboardViewer") {
        ApiArgs a({2});
        HWND prev = g_clipViewer;
        g_clipViewer = HostHwnd(a.Word(0));
        g_clipViewerNext = prev;
        out = GuestHwnd(prev);
        return true;
    }
    if (name == "ChangeClipboardChain") {
        ApiArgs a({2, 2});
        if (g_clipViewer == HostHwnd(a.Word(0)))
            g_clipViewer = HostHwnd(a.Word(1));
        if (g_clipViewerNext == HostHwnd(a.Word(0)))
            g_clipViewerNext = HostHwnd(a.Word(1));
        out = 1;
        return true;
    }
    if (name == "GetClipboardViewer") {
        out = GuestHwnd(g_clipViewer);
        return true;
    }
    if (name == "GetOpenClipboardWindow") {
        out = GuestHwnd(GetOpenClipboardWindow());
        return true;
    }
    if (name == "GetPriorityClipboardFormat") {
        ApiArgs a({4, 2});
        uint16_t sel, off; a.FarPtr(0, sel, off);
        std::vector<UINT> fmts;
        for (int i = 0; i < a.Word(1); ++i)
            fmts.push_back(g_mem.Read16(sel, (uint16_t)(off + i * 2)));
        out = GetPriorityClipboardFormat(fmts.data(), (int)fmts.size());
        return true;
    }
    if (name == "GetClipboardFormatName") {
        ApiArgs a({2, 4, 2});
        uint16_t sel, off; a.FarPtr(1, sel, off);
        wchar_t buf[128] = {};
        int n = GetClipboardFormatNameW(a.Word(0), buf, 128);
        if (!n) {
            const char* known = a.Word(0) == CF_TEXT ? "CF_TEXT" : "";
            WriteGuestStr(sel, off, known, a.Word(2));
            out = (uint32_t)strlen(known);
            return true;
        }
        out = WriteGuestStr(sel, off, FromWide(buf), a.Word(2));
        return true;
    }
    if (name == "ExcludeUpdateRgn") {
        ApiArgs a({2, 2});
        HDC dc = HostHdc(a.Word(0));
        HWND h = HostHwnd(a.Word(1));
        out = (dc && h) ? ExcludeUpdateRgn(dc, h) : 0;
        return true;
    }
    if (name == "InvalidateRgn" || name == "ValidateRgn") {
        ApiArgs a(name == "InvalidateRgn" ? std::vector<int>{2, 2, 2}
                                          : std::vector<int>{2, 2});
        HWND h = HostHwnd(a.Word(0));
        HRGN rgn = (HRGN)HostGdiObj(a.Word(1));
        if (!h) { out = 0; return true; }
        if (name == "InvalidateRgn")
            InvalidateRgn(h, rgn, a.Word(2));
        else
            ValidateRgn(h, rgn);
        out = 1;
        return true;
    }
    if (name == "GetWindowDC") {
        ApiArgs a({2});
        HWND h = HostHwnd(a.Word(0));
        out = GuestHdc(h ? GetWindowDC(h) : nullptr);
        return true;
    }
    if (name == "WindowFromDC") {
        ApiArgs a({2});
        HDC dc = HostHdc(a.Word(0));
        out = GuestHwnd(dc ? WindowFromDC(dc) : nullptr);
        return true;
    }
    if (name == "GetNextDlgTabItem" || name == "GetNextDlgGroupItem") {
        ApiArgs a({2, 2, 2});
        HWND dlg = HostHwnd(a.Word(0));
        HWND ctl = HostHwnd(a.Word(1));
        HWND r = name == "GetNextDlgTabItem"
                     ? GetNextDlgTabItem(dlg, ctl, a.Word(2))
                     : GetNextDlgGroupItem(dlg, ctl, a.Word(2));
        out = GuestHwnd(r);
        return true;
    }
    if (name == "MapDialogRect") {
        ApiArgs a({2, 4});
        HWND dlg = HostHwnd(a.Word(0));
        uint16_t sel, off; a.FarPtr(1, sel, off);
        RECT rc = ReadGuestRect(sel, off);
        // Win16 dialog unit 近似（與範本建立一致：x*2, y*2）
        if (!dlg || !MapDialogRect(dlg, &rc)) {
            rc.left *= 2; rc.right *= 2; rc.top *= 2; rc.bottom *= 2;
        }
        WriteGuestRect(sel, off, rc);
        out = 1;
        return true;
    }
    if (name == "GetDialogBaseUnits") {
        out = MAKELONG(8, 16);  // 近似（與 x*2/y*2 換算一致量級）
        return true;
    }
    if (name == "CreateDialogIndirect" || name == "DialogBoxIndirect" ||
        name == "CreateDialogIndirectParam" ||
        name == "DialogBoxIndirectParam") {
        bool param = name.find("Param") != std::string::npos;
        bool modal = name.rfind("DialogBox", 0) == 0;
        ApiArgs a(param ? std::vector<int>{2, 4, 2, 4, 4}
                        : std::vector<int>{2, 4, 2, 4});
        uint16_t tSel, tOff, pSel, pOff;
        a.FarPtr(1, tSel, tOff);
        a.FarPtr(3, pSel, pOff);
        // 從 guest 記憶體複製範本（長度未知，複製至 segment 尾或 8K）
        size_t avail = g_mem.Size(tSel) > tOff ? g_mem.Size(tSel) - tOff : 0;
        size_t len = std::min<size_t>(avail, 8192);
        std::vector<uint8_t> tpl(len);
        for (size_t i = 0; i < len; ++i)
            tpl[i] = g_mem.Read8(tSel, (uint16_t)(tOff + i));
        HWND parent = HostHwnd(a.Word(2));
        uint32_t init = param ? a.Dword(4) : 0;
        HWND dlg = CreateDialogFromTemplate(tpl, parent, pSel, pOff,
                                            init, modal);
        if (!dlg) { out = modal ? 0xFFFF : 0; return true; }
        if (!modal) { out = GuestHwnd(dlg); return true; }
        // modal 迴圈（與 DialogBox 相同作法）
        // 不 disable parent：Wine 會連帶禁用 owned 對話框，
        // 按鈕點不動（第十八輪 TetWin/Kloks）；modal 迴圈已阻擋 guest
        MSG msg{};
        while (!g_dialogs[dlg].ended && GetMessageW(&msg, nullptr, 0, 0)) {
            // 對話框鍵盤導覽：Enter 預設按鈕/Esc 取消/Tab
            // （第十九輪按鈕檢查 WINVER Enter 無反應）
            if ((msg.message == WM_KEYDOWN || msg.message == WM_SYSKEYDOWN) &&
                msg.hwnd != dlg && !IsChild(dlg, msg.hwnd)) {
                // X11 焦點在 frame 上時鍵盤訊息 hwnd=frame，
                // IsDialogMessage 會略過；改掛 dialog 本體
                Logf("[DLG] modal key redirect wp=%04X hwnd=%p\n",
                     (unsigned)msg.wParam, (void*)msg.hwnd);
                msg.hwnd = dlg;
            }
            // modal 期間暫緩 owner paint（TetWin nag 巢狀重入，
            // 第二十輪）：真 Win3.1 modal disable owner 且
            // CS_SAVEBITS 不失效 update region
            if (msg.message == WM_PAINT && msg.hwnd != dlg &&
                !IsChild(dlg, msg.hwnd)) {
                auto fit2 = g_childToFrame.find(dlg);
                HWND dlgFrame = fit2 == g_childToFrame.end()
                                    ? nullptr : fit2->second;
                if (msg.hwnd != dlgFrame) {
                    ValidateRect(msg.hwnd, nullptr);
                    continue;
                }
            }
            if (IsDialogMessageW(dlg, &msg)) continue;
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        int result = g_dialogs[dlg].result;
        if (parent) { EnableWindow(parent, TRUE); InvalidateRect(parent, nullptr, FALSE); }
        auto fit = g_childToFrame.find(dlg);
        if (fit != g_childToFrame.end()) DestroyWindow(fit->second);
        DestroyWindow(dlg);
        out = result;
        return true;
    }
    if (name.rfind("WNet", 0) == 0) {
        // 無網路驅動程式：WNetGetCaps 回 0（無能力），其餘回
        // WN_NOT_SUPPORTED=1（第十九輪 CONTROL 實測 USER.513
        // 未實作不清 stack 跳 0000:0000）
        Logf("[USER] %s 無網路驅動程式 stub arg=%04X\n",
             name.c_str(),
             g_mem.Read16(g_cpu.SS(), (uint16_t)(g_cpu.SP() + 4)));
        out = (name == "WNetGetCaps") ? 0 : 1;
        return true;
    }
    if (name == "SystemParametersInfo") {
        ApiArgs a({2, 2, 4, 2});
        uint16_t sel, off; a.FarPtr(2, sel, off);
        UINT action = a.Word(0);
        // 數值型參數多經 lpvParam 指標或 uiParam；常見查詢轉宿主
        UINT value = 0;
        BOOL r = SystemParametersInfoW(action, a.Word(1),
                                       sel ? (PVOID)&value : nullptr, 0);
        if (r && sel) {
            // RECT 型（SPI_GETWORKAREA=0x30）特殊處理
            if (action == 0x0030) {
                RECT rc{};
                SystemParametersInfoW(action, 0, &rc, 0);
                WriteGuestRect(sel, off, rc);
            } else {
                g_mem.Write16(sel, off, (uint16_t)value);
            }
        }
        Logf("[USER] SystemParametersInfo action=%u -> %d\n", action, r);
        out = r;
        return true;
    }
    if (name == "ExitWindows" || name == "ExitWindowsExec") {
        // 記錄不真關機（明標）：guest 要求結束 Windows 時只記錄
        Logf("[USER] %s 被呼叫：記錄不真關機，回傳 0\n", name.c_str());
        out = 0;
        return true;
    }
    if (name == "SetSysModalWindow") {
        ApiArgs a({2});
        HWND prev = g_sysModal;
        g_sysModal = HostHwnd(a.Word(0));
        out = GuestHwnd(prev);
        return true;
    }
    if (name == "GetSysModalWindow") {
        out = GuestHwnd(g_sysModal);
        return true;
    }
    if (name == "EnumTaskWindows") {
        ApiArgs a({2, 4, 4});
        uint16_t pSel, pOff; a.FarPtr(1, pSel, pOff);
        uint32_t lp = a.Dword(2);
        int count = 0;
        for (auto& kv : g_hwndMap) {
            if (!IsWindow(kv.second) || GetParent(kv.second)) continue;
            ++count;
            if (pSel) {
                uint32_t r = CallGuest(pSel, pOff,
                                       {kv.first, (uint16_t)(lp >> 16),
                                        (uint16_t)lp});
                if (!r) break;
            }
        }
        out = count;
        return true;
    }
    if (name == "GetProp" || name == "SetProp" || name == "RemoveProp" ||
        name == "EnumProps") {
        if (name == "EnumProps") {
            ApiArgs a({2, 4});
            HWND h = HostHwnd(a.Word(0));
            uint16_t pSel, pOff; a.FarPtr(1, pSel, pOff);
            int count = 0;
            for (auto& kv : g_props[h]) {
                ++count;
                if (pSel) {
                    // 屬性名經暫存 global 段傳 far ptr
                    uint16_t seg = GuestGlobalAlloc(
                        0, (uint32_t)kv.first.size() + 1);
                    WriteGuestStr(seg, 0, kv.first,
                                  (int)kv.first.size() + 1);
                    uint32_t r = CallGuest(
                        pSel, pOff,
                        {GuestHwnd(h), seg, 0, kv.second});
                    g_globalBlocks.erase(seg);
                    g_mem.Free(seg);
                    if (!r) break;
                }
            }
            out = count;
            return true;
        }
        ApiArgs a(name == "SetProp" ? std::vector<int>{2, 4, 2}
                                    : std::vector<int>{2, 4});
        HWND h = HostHwnd(a.Word(0));
        uint16_t sSel, sOff; a.FarPtr(1, sSel, sOff);
        std::string key = sSel ? g_mem.ReadStr(sSel, sOff)
                               : "#" + std::to_string(sOff);
        if (name == "GetProp") {
            auto it = g_props[h].find(key);
            out = it == g_props[h].end() ? 0 : it->second;
        } else if (name == "SetProp") {
            g_props[h][key] = a.Word(2);
            out = 1;
        } else {
            auto it = g_props[h].find(key);
            out = it == g_props[h].end() ? 0 : it->second;
            g_props[h].erase(key);
        }
        return true;
    }
    if (name == "GetClassWord" || name == "SetClassWord" ||
        name == "GetClassLong" || name == "SetClassLong") {
        bool isLong = name.find("Long") != std::string::npos;
        bool isSet = name.rfind("Set", 0) == 0;
        ApiArgs a(isSet ? (isLong ? std::vector<int>{2, 2, 4}
                                  : std::vector<int>{2, 2, 2})
                        : std::vector<int>{2, 2});
        HWND h = HostHwnd(a.Word(0));
        int index = (int16_t)a.Word(1);
        bool hasPrev = g_classWords[h].count(index) != 0;
        uint32_t prev = hasPrev ? g_classWords[h][index] : 0;
        if (!hasPrev && index < 0) {
            // GCL/GCW 負 index 預設值（第十六輪 Chinese Solitaire
            // VBX ThunderMhFormScroll WM_CREATE 取舊 class proc
            // 回 0 後 far jump 0000:0000 停機）
            auto it = g_windowClass.find(h);
            switch (index) {
                case -24:  // GCL_WNDPROC
                    prev = (it != g_windowClass.end() &&
                            it->second->wndProcSel)
                               ? ((uint32_t)it->second->wndProcSel << 16) |
                                     it->second->wndProcOff
                               : SystemProcThunk("USER", "", 107);
                    break;
                case -26:  // GCL_STYLE
                    prev = it != g_windowClass.end() ? it->second->classStyle : 0;
                    break;
                case -16: prev = FAKE_HINSTANCE; break;  // GCL_HMODULE
                case -10:  // GCL_HBRBACKGROUND
                    prev = it != g_windowClass.end() ? it->second->hbrBackground : 0;
                    break;
                case -12:  // GCL_HCURSOR
                    prev = it != g_windowClass.end() ? it->second->cursor : 0;
                    break;
                case -14:  // GCL_HICON
                    prev = it != g_windowClass.end() ? it->second->icon : 0;
                    break;
                case -18:  // GCW_CBWNDEXTRA（VB 控制項 ptr 存放位置）
                    prev = it != g_windowClass.end()
                               ? (uint16_t)it->second->cbWndExtra : 0;
                    break;
                case -20:  // GCW_CBCLSEXTRA
                    prev = it != g_windowClass.end()
                               ? (uint16_t)it->second->cbClsExtra : 0;
                    break;
                default: prev = 0; break;
            }
        }
        Logf("[API] %s guest=%04X index=%d -> %08X\n", name.c_str(),
             a.Word(0), index, prev);
        if (isSet) {
            g_classWords[h][index] = isLong ? a.Dword(2) : a.Word(2);
            out = prev;
        } else {
            out = prev;
        }
        return true;
    }
    if (name == "UnregisterClass") {
        ApiArgs a({4, 2});
        std::wstring cls = ToWide(a.Str(0));
        g_classes.erase(cls);
        out = UnregisterClassW(cls.c_str(), g_inst);
        return true;
    }
    if (name == "CreateWindowEx") {
        ApiArgs a({4, 4, 4, 4, 2, 2, 2, 2, 2, 2, 2, 4});
        std::wstring wcls = ToWide(a.Str(1));
        std::wstring title = ToWide(a.Str(2));
        DWORD style = a.Dword(3);
        int x = (int16_t)a.Word(4), y = (int16_t)a.Word(5);
        int w = (int16_t)a.Word(6), h = (int16_t)a.Word(7);
        HWND parent = HostHwnd(a.Word(8));
        if (x == (int16_t)0x8000) x = CW_USEDEFAULT;
        if (y == (int16_t)0x8000) y = CW_USEDEFAULT;
        if (w == (int16_t)0x8000) w = CW_USEDEFAULT;
        if (h == (int16_t)0x8000) h = CW_USEDEFAULT;
        Logf("[API] CreateWindowEx class=%ls title=%ls style=%08lX x=%d y=%d w=%d h=%d parent=%04X\n",
             wcls.c_str(), title.c_str(), style, x, y, w, h, a.Word(8));
        // CW 慣用法（第十八輪 atimer）：x=CW 時 y 忽略、w=CW 時
        // h 忽略，系統給預設；不處理則 h=0 幾何塌陷只剩一線
        if (!parent && !(style & WS_CHILD)) {
            if (x == CW_USEDEFAULT) y = CW_USEDEFAULT;
            if (w == CW_USEDEFAULT) h = CW_USEDEFAULT;
        }
        if (!parent) {  // CW_USEDEFAULT 在 Wine popup 會放到畫面外，給固定位置
            if (x == CW_USEDEFAULT) x = 60;
            if (y == CW_USEDEFAULT) y = 40;
        }
        // MDICLIENT 經 CreateWindowEx 建立（MFC AfxMDIFrame）：
        // 必須登記 g_mdiClients，否則 WM_MDICREATE 不攔截、
        // 文件建立失敗（TEXTMAN "Failed to create empty document"）
        if (UpperWide(wcls) == L"MDICLIENT") {
            uint16_t pSel, pOff; a.FarPtr(11, pSel, pOff);
            uint16_t firstId = pSel ? g_mem.Read16(pSel, (uint16_t)(pOff + 2))
                                    : 0xFF00;
            static bool mdiClassRegEx = false;
            if (!mdiClassRegEx) {
                WNDCLASSW mc{};
                mc.lpfnWndProc = DefWindowProcW;
                mc.hInstance = g_inst;
                mc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
                mc.hbrBackground = CreateSolidBrush(RGB(128, 128, 128));
                mc.lpszClassName = L"Win16MdiClient";
                RegisterClassW(&mc);
                mdiClassRegEx = true;
            }
            RECT pr{};
            if (parent) GetClientRect(parent, &pr);
            HWND client = CreateWindowExW(
                0, L"Win16MdiClient", L"",
                WS_CHILD | WS_VISIBLE | WS_CLIPCHILDREN |
                    (style & (WS_HSCROLL | WS_VSCROLL)),
                x == CW_USEDEFAULT ? 0 : x, y == CW_USEDEFAULT ? 0 : y,
                w > 0 ? w : std::max(1L, pr.right),
                h > 0 ? h : std::max(1L, pr.bottom),
                parent, nullptr, g_inst, nullptr);
            if (!client) { out = 0; return true; }
            MdiClientInfo info;
            info.frame = parent;
            info.firstChildId = firstId ? firstId : 0xFF00;
            g_mdiClients[client] = info;
            if (parent) g_mdiFrameClient[parent] = client;
            Logf("[MDI] MDICLIENT(CreateWindowEx) guest=%04X firstChildId=%04X\n",
                 GuestHwnd(client), info.firstChildId);
            out = GuestHwnd(client);
            return true;
        }
        if (IsControlClass(wcls)) {
            HWND ctl = CreateGuestControl(UpperWide(wcls), title, style,
                                          x, y, w, h, parent,
                                          (int16_t)a.Word(9));
            out = GuestHwnd(ctl);
            return true;
        }
        GuestClass* gc = nullptr;
        auto git = g_classes.find(wcls);
        if (git != g_classes.end()) gc = &git->second;
        EnsureHostClass(wcls);
        // Delphi TApplication 主表單 parent 是隱藏的 Application
        // 視窗，座標為螢幕座標；當子視窗建會被裁成窄條
        // （PCMag Checkers 實測）。parent 隱藏且 style 有
        // WS_CAPTION 時改 top-level。
        if (parent && (style & WS_CAPTION) == WS_CAPTION && !(style & WS_CHILD) &&
            !IsWindowVisible(parent)) {
            Logf("[API] CreateWindowEx parent 隱藏，改 top-level\n");
            parent = nullptr;
        }
        HWND hwnd = nullptr;
        if (g_win31Frame && !parent && (style & WS_CAPTION) == WS_CAPTION) {
            WNDCLASSW fc{};
            fc.style = CS_DBLCLKS;
            fc.lpfnWndProc = FrameWndProc;
            fc.hInstance = g_inst;
            fc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
            fc.hbrBackground = (HBRUSH)(COLOR_WINDOW + 1);
            fc.lpszClassName = L"Win31Frame";
            RegisterClassW(&fc);
            int fw = w == CW_USEDEFAULT ? 560 : w;
            int fh = (h == CW_USEDEFAULT || w == CW_USEDEFAULT || h <= 0) ? 400 : h;
            HWND frame = CreateWindowExW(
                0, L"Win31Frame", title.c_str(),
                WS_POPUP | (style & WS_VISIBLE),
                x, y, fw, fh, nullptr, nullptr, g_inst, nullptr);
            for (int retry = 0; !frame && retry < 30; ++retry) {
                Sleep(400); PumpHostMessages();
                DWORD fs = retry < 4 ? (WS_POPUP |
                                        (style & WS_VISIBLE))
                                     : WS_POPUP;
                frame = CreateWindowExW(0, L"Win31Frame",
                                        retry < 6 ? title.c_str() : L"",
                                        fs, x, y, fw, fh, nullptr, nullptr,
                                        g_inst, nullptr);
                Logf("[API] CreateWindowEx(frame) 重試 %d -> %p err=%lu\n",
                     retry, (void*)frame, GetLastError());
            }
            if (!frame) {
                HWND probe = CreateWindowExW(0, L"Win16WarmUp", L"",
                                             WS_POPUP, 0, 0, 10, 10,
                                             nullptr, nullptr, g_inst,
                                             nullptr);
                Logf("[API] CreateWindowEx(frame) 失敗 err=%lu，probe=%p err=%lu，改原生框\n",
                     GetLastError(), (void*)probe, GetLastError());
                if (probe) DestroyWindow(probe);
                hwnd = CreateWindowExW(0, HostClassName(wcls).c_str(),
                                       title.c_str(), style, x, y, fw, fh,
                                       parent, nullptr, g_inst, gc);
                if (!hwnd) { out = 0; return true; }
                if (gc) g_windowClass[hwnd] = gc;
                uint16_t g2 = GuestHwnd(hwnd);
                if (gc && gc->wndProcSel)
                    SendWmCreate(gc->wndProcSel, gc->wndProcOff, g2, style,
                                 x, y, w, h, a.Word(8), a.Word(9),
                                 a.Dword(11), wcls, title, hwnd);
                out = g2;
                return true;
            }
            DWORD childStyle = WS_CHILD | WS_VISIBLE | WS_CLIPCHILDREN |
                               (style & (WS_CLIPSIBLINGS | WS_HSCROLL |
                                         WS_VSCROLL));
            hwnd = CreateWindowExW(
                0, HostClassName(wcls).c_str(), title.c_str(), childStyle,
                FrameBorderForStyle(style),
                FrameBorderForStyle(style) + FRAME_CAPTION,
                std::max(0, fw - 2 * FrameBorderForStyle(style)),
                std::max(0, fh - 2 * FrameBorderForStyle(style) - FRAME_CAPTION),
                frame, nullptr, g_inst, gc);
            if (!hwnd) { DestroyWindow(frame); out = 0; return true; }
            FrameInfo fi;
            fi.child = hwnd;
            fi.guestStyle = style;
            g_frames[frame] = fi;
            g_childToFrame[hwnd] = frame;
        } else {
            hwnd = CreateWindowExW(a.Dword(0), HostClassName(wcls).c_str(), title.c_str(),
                                   style, x, y,
                                   w == CW_USEDEFAULT ? 560 : w,
                                   h == CW_USEDEFAULT ? 400 : h,
                                   parent, nullptr, g_inst, gc);
            if (!hwnd) { out = 0; return true; }
        }
        if (gc) g_windowClass[hwnd] = gc;
        uint16_t guest = GuestHwnd(hwnd);
        uint16_t menuParam = a.Word(9);
        if (menuParam && g_menus.count(menuParam) && !parent) {
            auto fit = g_childToFrame.find(hwnd);
            if (fit != g_childToFrame.end()) {
                g_frames[fit->second].menu = menuParam;
                LayoutFrameChild(fit->second);
                InvalidateRect(fit->second, nullptr, FALSE);
            }
        }
        if (gc && gc->wndProcSel)
            SendWmCreate(gc->wndProcSel, gc->wndProcOff, guest, style,
                         x, y, w, h, a.Word(8), a.Word(9), a.Dword(11),
                         wcls, title, hwnd);
        out = guest;
        return true;
    }
    if (name == "DefDlgProc") {
        ApiArgs a({2, 2, 2, 4});
        HWND h = HostHwnd(a.Word(0));
        out = h ? (uint32_t)DefDlgProcW(h, a.Word(1), a.Word(2),
                                        (LPARAM)a.Dword(3))
                : 0;
        return true;
    }
    if (name == "CallWindowProc") {
        ApiArgs a({4, 2, 2, 2, 4});
        uint16_t pSel, pOff; a.FarPtr(0, pSel, pOff);
        if (pSel == SEL_THUNK || !pSel) {
            // 指向 DefWindowProc thunk 等：轉宿主預設處理
            HWND h = HostHwnd(a.Word(1));
            if (h && PaintIconicDefault(h, a.Word(2))) { out = 0; return true; }
            out = h ? (uint32_t)DefWindowProcW(h, a.Word(2), a.Word(3),
                                               (LPARAM)a.Dword(4))
                    : 0;
            return true;
        }
        out = CallGuest(pSel, pOff,
                        {a.Word(1), a.Word(2), a.Word(3),
                         (uint16_t)(a.Dword(4) >> 16),
                         (uint16_t)a.Dword(4)});
        return true;
    }
    if (name == "CheckRadioButton") {
        ApiArgs a({2, 2, 2, 2});
        HWND dlg = HostHwnd(a.Word(0));
        out = dlg ? CheckRadioButton(dlg, a.Word(1), a.Word(2), a.Word(3))
                  : 0;
        return true;
    }
    if (name == "DlgDirList" || name == "DlgDirListComboBox") {
        ApiArgs a({2, 4, 2, 2, 2});
        HWND dlg = HostHwnd(a.Word(0));
        std::wstring spec = ToWide(a.Str(1));
        out = dlg ? DlgDirListW(dlg, spec.data(), a.Word(2), a.Word(3),
                                a.Word(4))
                  : 0;
        return true;
    }
    if (name == "DlgDirSelect" || name == "DlgDirSelectComboBox") {
        ApiArgs a({2, 4, 2});
        HWND dlg = HostHwnd(a.Word(0));
        uint16_t sel, off; a.FarPtr(1, sel, off);
        wchar_t buf[MAX_PATH] = {};
        BOOL r = dlg ? DlgDirSelectExW(dlg, buf, MAX_PATH, a.Word(2)) : 0;
        if (r) WriteGuestStr(sel, off, FromWide(buf), MAX_PATH);
        out = r;
        return true;
    }
    if (name == "IsDialogMessage") {
        ApiArgs a({2, 4});
        HWND dlg = HostHwnd(a.Word(0));
        uint16_t sel, off; a.FarPtr(1, sel, off);
        MSG msg{};
        msg.hwnd = HostHwnd(g_mem.Read16(sel, off));
        msg.message = g_mem.Read16(sel, (uint16_t)(off + 2));
        msg.wParam = g_mem.Read16(sel, (uint16_t)(off + 4));
        msg.lParam = (LPARAM)g_mem.Read32(sel, (uint16_t)(off + 6));
        out = dlg ? IsDialogMessageW(dlg, &msg) : 0;
        return true;
    }
    if (name == "GetMenuCheckMarkDimensions") {
        out = MAKELONG(GetSystemMetrics(SM_CXMENUCHECK),
                       GetSystemMetrics(SM_CYMENUCHECK));
        return true;
    }
    if (name == "LoadMenuIndirect") {
        ApiArgs a({4});
        uint16_t sel, off; a.FarPtr(0, sel, off);
        size_t avail = g_mem.Size(sel) > off ? g_mem.Size(sel) - off : 0;
        size_t len = std::min<size_t>(avail, 8192);
        std::vector<uint8_t> tpl(len);
        for (size_t i = 0; i < len; ++i)
            tpl[i] = g_mem.Read8(sel, (uint16_t)(off + i));
        out = ParseMenuTemplate(tpl);
        return true;
    }
    if (name == "ShowCursor") {
        ApiArgs a({2});
        g_cursorShowCount += a.Word(0) ? 1 : -1;
        out = ShowCursor(a.Word(0) ? TRUE : FALSE);
        return true;
    }
    if (name == "GetCursor") {
        out = g_currentCursor;
        return true;
    }
    if (name == "SetParent") {
        ApiArgs a({2, 2});
        HWND h = HostHwnd(a.Word(0));
        HWND parent = HostHwnd(a.Word(1));
        HWND prev = h ? SetParent(h, parent) : nullptr;
        if (h && parent) g_controlParent[h] = parent;
        out = GuestHwnd(prev);
        return true;
    }
    if (name == "FindWindow") {
        ApiArgs a({4, 4});
        uint16_t cSel, cOff, tSel, tOff;
        a.FarPtr(0, cSel, cOff);
        a.FarPtr(1, tSel, tOff);
        std::wstring cls = cSel ? ToWide(g_mem.ReadStr(cSel, cOff)) : L"";
        std::wstring title = tSel ? ToWide(g_mem.ReadStr(tSel, tOff)) : L"";
        HWND found = nullptr;
        for (auto& kv : g_hwndMap) {
            HWND h = kv.second;
            if (!IsWindow(h)) continue;
            wchar_t buf[256] = {};
            if (!cls.empty()) {
                GetClassNameW(h, buf, 256);
                if (UpperWide(buf) != UpperWide(cls)) continue;
            }
            if (!title.empty()) {
                GetWindowTextW(h, buf, 256);
                if (title != buf) continue;
            }
            found = h;
            break;
        }
        if (!found)
            found = FindWindowW(cls.empty() ? nullptr : cls.c_str(),
                                title.empty() ? nullptr : title.c_str());
        out = GuestHwnd(found);
        return true;
    }
    if (name == "wvsprintf") {
        ApiArgs a({4, 4, 4});
        uint16_t dSel, dOff, fSel, fOff, aSel, aOff;
        a.FarPtr(0, dSel, dOff);
        a.FarPtr(1, fSel, fOff);
        a.FarPtr(2, aSel, aOff);
        std::string fmt = g_mem.ReadStr(fSel, fOff);
        std::string result;
        int argOff = 0;
        auto nextWord = [&]() {
            uint16_t v = g_mem.Read16(aSel, (uint16_t)(aOff + argOff));
            argOff += 2;
            return v;
        };
        auto nextDword = [&]() {
            uint32_t v = g_mem.Read32(aSel, (uint16_t)(aOff + argOff));
            argOff += 4;
            return v;
        };
        for (size_t i = 0; i < fmt.size(); ++i) {
            if (fmt[i] != '%' || i + 1 >= fmt.size()) {
                result.push_back(fmt[i]);
                continue;
            }
            size_t j = i + 1;
            std::string spec = "%";
            while (j < fmt.size() &&
                   strchr("-+ #0123456789.*", fmt[j])) spec += fmt[j++];
            bool isLong = false;
            if (j < fmt.size() && (fmt[j] == 'l' || fmt[j] == 'L')) {
                isLong = true;
                spec += 'l';
                ++j;
            }
            if (j >= fmt.size()) break;
            char conv = fmt[j];
            spec += conv;
            i = j;
            char buf[512] = {};
            switch (conv) {
                case 'd': case 'i':
                    if (isLong)
                        snprintf(buf, sizeof(buf), spec.c_str(),
                                 (long)(int32_t)nextDword());
                    else
                        snprintf(buf, sizeof(buf), spec.c_str(),
                                 (int)(int16_t)nextWord());
                    break;
                case 'u': case 'x': case 'X': case 'o':
                    if (isLong)
                        snprintf(buf, sizeof(buf), spec.c_str(),
                                 (unsigned long)nextDword());
                    else
                        snprintf(buf, sizeof(buf), spec.c_str(),
                                 (unsigned)nextWord());
                    break;
                case 'c':
                    snprintf(buf, sizeof(buf), spec.c_str(),
                             (int)nextWord());
                    break;
                case 's': {
                    uint32_t fp = nextDword();
                    std::string s = g_mem.ReadStr(fp >> 16, fp & 0xFFFF);
                    snprintf(buf, sizeof(buf), spec.c_str(), s.c_str());
                    break;
                }
                case '%':
                    buf[0] = '%'; buf[1] = 0;
                    break;
                default:
                    snprintf(buf, sizeof(buf), "%%%c", conv);
                    break;
            }
            result += buf;
        }
        WriteGuestStr(dSel, dOff, result, 1024);
        out = (uint32_t)result.size();
        return true;
    }
    if (name == "DrawMenuBar") {
        // 第六輪為空操作，第七輪改為真重繪 frame 選單列（不計新增）
        ApiArgs a({2});
        HWND h = HostHwnd(a.Word(0));
        auto fit = g_childToFrame.find(h);
        if (fit != g_childToFrame.end()) {
            LayoutFrameChild(fit->second);
            InvalidateRect(fit->second, nullptr, FALSE);
            UpdateWindow(fit->second);
        } else if (h) {
            DrawMenuBar(h);
        }
        out = 1;
        return true;
    }
    return DispatchApi7GdiMm(name, im, out);
}

// 第七輪第二批：GDI / MMSYSTEM / SHELL / VER / LZEXPAND
static std::map<uint16_t, std::pair<int, int>> g_bitmapDims;
static std::map<uint16_t, HWAVEIN> g_waveIns;
static std::map<uint16_t, HMIDIOUT> g_midiOuts;
static std::map<uint16_t, HMIDIIN> g_midiIns;
static std::map<uint16_t, HMMIO> g_mmios;
static std::map<uint16_t, HKEY> g_regKeys;
static std::map<uint16_t, int> g_lzFiles;  // guest LZ handle -> g_files handle
static std::map<uint16_t, std::vector<uint8_t>> g_lzData;
static std::map<uint16_t, size_t> g_lzPos;
static bool DispatchApi7GdiMm(const std::string& name, const Import& im,
                              uint32_t& out) {
    (void)im;
    // ================= GDI =================
    if (name == "MaskBlt") {
        ApiArgs a({2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 4});
        HDC dst = HostHdc(a.Word(0));
        HDC src = HostHdc(a.Word(5));
        HBITMAP mask = (HBITMAP)HostGdiObj(a.Word(8));
        if (!dst) { out = 0; return true; }
        if (src) DibSectionSyncToHost(SelectedGuestBitmap(src));
        out = MaskBlt(dst, (int16_t)a.Word(1), (int16_t)a.Word(2),
                      (int16_t)a.Word(3), (int16_t)a.Word(4), src,
                      (int16_t)a.Word(6), (int16_t)a.Word(7), mask,
                      (int16_t)a.Word(9), (int16_t)a.Word(10), a.Dword(11));
        DibSectionSyncToGuest(SelectedGuestBitmap(dst));
        return true;
    }
    if (name == "PlgBlt") {
        ApiArgs a({2, 4, 2, 2, 2, 2, 2, 2, 2, 2});
        HDC dst = HostHdc(a.Word(0));
        uint16_t sel, off; a.FarPtr(1, sel, off);
        POINT pts[3];
        for (int i = 0; i < 3; ++i)
            pts[i] = {(int16_t)g_mem.Read16(sel, (uint16_t)(off + i * 4)),
                      (int16_t)g_mem.Read16(sel, (uint16_t)(off + i * 4 + 2))};
        HDC src = HostHdc(a.Word(2));
        HBITMAP mask = (HBITMAP)HostGdiObj(a.Word(7));
        if (!dst) { out = 0; return true; }
        if (src) DibSectionSyncToHost(SelectedGuestBitmap(src));
        out = PlgBlt(dst, pts, src, (int16_t)a.Word(3), (int16_t)a.Word(4),
                     (int16_t)a.Word(5), (int16_t)a.Word(6), mask,
                     (int16_t)a.Word(8), (int16_t)a.Word(9));
        DibSectionSyncToGuest(SelectedGuestBitmap(dst));
        return true;
    }
    if (name == "SetBitmapDimension" || name == "GetBitmapDimension") {
        if (name == "SetBitmapDimension") {
            ApiArgs a({2, 2, 2});
            auto prev = g_bitmapDims[a.Word(0)];
            g_bitmapDims[a.Word(0)] = {(int16_t)a.Word(1),
                                       (int16_t)a.Word(2)};
            HBITMAP bmp = (HBITMAP)HostGdiObj(a.Word(0));
            if (bmp) SetBitmapDimensionEx(bmp, (int16_t)a.Word(1),
                                          (int16_t)a.Word(2), nullptr);
            out = MAKELONG((uint16_t)prev.first, (uint16_t)prev.second);
        } else {
            ApiArgs a({2, 4});
            uint16_t sel, off; a.FarPtr(1, sel, off);
            auto it = g_bitmapDims.find(a.Word(0));
            int cx = 0, cy = 0;
            if (it != g_bitmapDims.end()) {
                cx = it->second.first; cy = it->second.second;
            } else {
                HBITMAP bmp = (HBITMAP)HostGdiObj(a.Word(0));
                SIZE sz{};
                if (bmp && GetBitmapDimensionEx(bmp, &sz)) {
                    cx = sz.cx; cy = sz.cy;
                }
            }
            WriteGuestPoint(sel, off, cx, cy);
            out = MAKELONG((uint16_t)cx, (uint16_t)cy);
        }
        return true;
    }
    if (name == "CreateDIBPatternBrush") {
        ApiArgs a({2, 2});
        // hPackedDIB：guest global 段內 BITMAPINFO+bits
        uint16_t seg = a.Word(0);
        size_t size = g_mem.Size(seg);
        if (!size) { out = 0; return true; }
        std::vector<uint8_t> buf(size);
        for (size_t i = 0; i < size; ++i)
            buf[i] = g_mem.Read8(seg, (uint16_t)i);
        HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, size);
        if (!hg) { out = 0; return true; }
        void* p = GlobalLock(hg);
        memcpy(p, buf.data(), size);
        GlobalUnlock(hg);
        HBRUSH br = CreateDIBPatternBrushPt(p, a.Word(1));
        GlobalFree(hg);
        out = GuestGdiObj(br);
        return true;
    }
    if (name == "EnumObjects") {
        ApiArgs a({2, 2, 4, 4});
        HDC dc = HostHdc(a.Word(0));
        uint16_t pSel, pOff; a.FarPtr(2, pSel, pOff);
        uint32_t lp = a.Dword(3);
        int type = a.Word(1);
        // 列舉宿主 stock 物件與 guest 已建物件（同型別）
        std::vector<HGDIOBJ> objs;
        for (auto& kv : g_gdiObjs)
            if (GetObjectType(kv.second) == (DWORD)type)
                objs.push_back(kv.second);
        int count = 0;
        for (HGDIOBJ obj : objs) {
            ++count;
            if (pSel) {
                // LOGPEN/LOGBRUSH 近似結構經暫存段傳遞
                uint16_t seg = GuestGlobalAlloc(0, 32);
                if (type == OBJ_PEN) {
                    LOGPEN pen{};
                    GetObjectW(obj, sizeof(pen), &pen);
                    g_mem.Write16(seg, 0, (uint16_t)pen.lopnStyle);
                    WriteGuestPoint(seg, 2, pen.lopnWidth.x, pen.lopnWidth.y);
                    g_mem.Write32(seg, 6, pen.lopnColor);
                } else if (type == OBJ_BRUSH) {
                    LOGBRUSH br{};
                    GetObjectW(obj, sizeof(br), &br);
                    g_mem.Write16(seg, 0, (uint16_t)br.lbStyle);
                    g_mem.Write32(seg, 2, br.lbColor);
                    g_mem.Write16(seg, 6, (uint16_t)br.lbHatch);
                }
                uint32_t r = CallGuest(pSel, pOff,
                                       {seg, 0, (uint16_t)(lp >> 16),
                                        (uint16_t)lp});
                g_globalBlocks.erase(seg);
                g_mem.Free(seg);
                if (!r) break;
            }
        }
        (void)dc;
        out = count;
        return true;
    }
    if (name == "EnumFonts" || name == "EnumFontFamilies") {
        ApiArgs a({2, 4, 4, 4});
        uint16_t fSel, fOff, pSel, pOff;
        a.FarPtr(1, fSel, fOff);
        a.FarPtr(2, pSel, pOff);
        uint32_t lp = a.Dword(3);
        std::string want = fSel ? g_mem.ReadStr(fSel, fOff) : "";
        // 常見字型清單（宿主實際可用者以 EnumFontFamiliesW 驗證存在）
        static const char* kFaces[] = {
            "Microsoft JhengHei UI", "Microsoft JhengHei", "PMingLiU",
            "MingLiU", "Arial", "Times New Roman", "Courier New",
            "MS Sans Serif", "System", "Fixedsys", "Terminal",
        };
        int count = 0;
        for (const char* face : kFaces) {
            if (!want.empty() && UpperStr(want) != UpperStr(face)) continue;
            ++count;
            if (pSel) {
                // LOGFONT16(50) + TEXTMETRIC16(53 近似) 經暫存段傳遞
                uint16_t seg = GuestGlobalAlloc(0, 128);
                LOGFONTW lf{};
                lf.lfHeight = -16;
                lf.lfCharSet = DEFAULT_CHARSET;
                wcsncpy(lf.lfFaceName, ToWide(face).c_str(), 31);
                WideToLogFont16(lf, seg, 0);
                uint32_t r = CallGuest(
                    pSel, pOff,
                    {seg, 0, seg, 64, (uint16_t)0 /*fontType*/,
                     (uint16_t)(lp >> 16), (uint16_t)lp});
                g_globalBlocks.erase(seg);
                g_mem.Free(seg);
                if (!r) break;
            }
        }
        out = count;
        return true;
    }
    if (name == "GetFontData") {
        ApiArgs a({2, 4, 4, 4, 4});
        HDC dc = HostHdc(a.Word(0));
        uint16_t sel, off; a.FarPtr(3, sel, off);
        if (!dc) { out = 0xFFFFFFFF; return true; }
        DWORD need = GetFontData(dc, a.Dword(1), a.Dword(2), nullptr, 0);
        if (need == GDI_ERROR) { out = 0xFFFFFFFF; return true; }
        if (sel && a.Dword(4)) {
            uint32_t n = std::min<uint32_t>(a.Dword(4), 0x10000);
            std::vector<uint8_t> buf(n);
            DWORD got = GetFontData(dc, a.Dword(1), a.Dword(2),
                                    buf.data(), n);
            if (got == GDI_ERROR) { out = 0xFFFFFFFF; return true; }
            for (uint32_t i = 0; i < std::min<DWORD>(got, n); ++i)
                g_mem.Write8(sel, (uint16_t)(off + i), buf[i]);
            out = got;
            return true;
        }
        out = need;
        return true;
    }
    if (name == "CreateScalableFontResource") {
        ApiArgs a({2, 4, 4, 4});
        Logf("[GDI] CreateScalableFontResource %s（記錄，未產生 FOT）\n",
             a.Str(1).c_str());
        out = 0;  // 誠實回報失敗（部分實作）
        return true;
    }
    if (name == "AddFontResource" || name == "RemoveFontResource") {
        ApiArgs a({4});
        std::wstring path = ToWide(GuestPath(a.Str(0)));
        out = name == "AddFontResource" ? AddFontResourceW(path.c_str())
                                        : RemoveFontResourceW(path.c_str());
        return true;
    }
    if (name == "GetOutlineTextMetrics") {
        ApiArgs a({2, 2, 4});
        HDC dc = HostHdc(a.Word(0));
        uint16_t sel, off; a.FarPtr(2, sel, off);
        if (!dc) { out = 0; return true; }
        UINT need = GetOutlineTextMetricsW(dc, 0, nullptr);
        if (!need) { out = 0; return true; }
        if (sel && a.Word(1)) {
            std::vector<uint8_t> buf(std::min<UINT>(a.Word(1), need));
            UINT got = GetOutlineTextMetricsW(
                dc, (UINT)buf.size(), (OUTLINETEXTMETRICW*)buf.data());
            // Win16 版結構與 Win32 不同，只回寫前段近似（明標部分）
            for (size_t i = 0; i < buf.size() && i < a.Word(1); ++i)
                g_mem.Write8(sel, (uint16_t)(off + i), buf[i]);
            out = got;
            return true;
        }
        out = need;
        return true;
    }
    if (name == "GetCharABCWidths") {
        ApiArgs a({2, 2, 2, 4});
        HDC dc = HostHdc(a.Word(0));
        uint16_t sel, off; a.FarPtr(3, sel, off);
        if (!dc || !sel) { out = 0; return true; }
        int first = a.Word(1), last = a.Word(2);
        int n = last - first + 1;
        if (n <= 0 || n > 256) { out = 0; return true; }
        std::vector<ABC> abc(n);
        if (!GetCharABCWidthsW(dc, first, last, abc.data())) {
            out = 0;
            return true;
        }
        for (int i = 0; i < n; ++i) {  // ABC16: int,int,UINT（各 word 近似）
            g_mem.Write16(sel, (uint16_t)(off + i * 6),
                          (uint16_t)abc[i].abcA);
            g_mem.Write16(sel, (uint16_t)(off + i * 6 + 2),
                          (uint16_t)abc[i].abcB);
            g_mem.Write16(sel, (uint16_t)(off + i * 6 + 4),
                          (uint16_t)abc[i].abcC);
        }
        out = 1;
        return true;
    }
    if (name == "GetKerningPairs") {
        ApiArgs a({2, 2, 4});
        HDC dc = HostHdc(a.Word(0));
        uint16_t sel, off; a.FarPtr(2, sel, off);
        if (!dc) { out = 0; return true; }
        DWORD total = GetKerningPairsW(dc, 0, nullptr);
        if (!sel || !a.Word(1)) { out = total; return true; }
        int n = std::min<int>(a.Word(1), (int)total);
        std::vector<KERNINGPAIR> pairs(n);
        DWORD got = GetKerningPairsW(dc, n, pairs.data());
        for (DWORD i = 0; i < got; ++i) {  // KERNINGPAIR16: word,word,int
            g_mem.Write16(sel, (uint16_t)(off + i * 6), pairs[i].wFirst);
            g_mem.Write16(sel, (uint16_t)(off + i * 6 + 2),
                          pairs[i].wSecond);
            g_mem.Write16(sel, (uint16_t)(off + i * 6 + 4),
                          (uint16_t)pairs[i].iKernAmount);
        }
        out = got;
        return true;
    }
    if (name == "GetAspectRatioFilter") {
        ApiArgs a({2});
        HDC dc = HostHdc(a.Word(0));
        SIZE sz{};
        if (dc) GetAspectRatioFilterEx(dc, &sz);
        out = MAKELONG((uint16_t)sz.cx, (uint16_t)sz.cy);
        return true;
    }
    if (name == "FillRgn" || name == "FrameRgn" || name == "InvertRgn" ||
        name == "PaintRgn") {
        ApiArgs a(name == "FrameRgn" ? std::vector<int>{2, 2, 2, 2, 2}
                                     : (name == "FillRgn"
                                            ? std::vector<int>{2, 2, 2}
                                            : std::vector<int>{2, 2}));
        HDC dc = HostHdc(a.Word(0));
        HRGN rgn = (HRGN)HostGdiObj(a.Word(1));
        if (!dc || !rgn) { out = 0; return true; }
        if (name == "FillRgn")
            out = FillRgn(dc, rgn, (HBRUSH)HostGdiObj(a.Word(2)));
        else if (name == "FrameRgn")
            out = FrameRgn(dc, rgn, (HBRUSH)HostGdiObj(a.Word(2)),
                           (int16_t)a.Word(3), (int16_t)a.Word(4));
        else if (name == "InvertRgn")
            out = InvertRgn(dc, rgn);
        else
            out = PaintRgn(dc, rgn);
        return true;
    }
    if (name == "ExtSelectClipRgn") {
        ApiArgs a({2, 2, 2});
        HDC dc = HostHdc(a.Word(0));
        HRGN rgn = (HRGN)HostGdiObj(a.Word(1));
        out = dc ? ExtSelectClipRgn(dc, rgn, a.Word(2)) : 0;
        return true;
    }
    if (name == "GetRandomRgn") {
        ApiArgs a({2, 2, 2});
        HDC dc = HostHdc(a.Word(0));
        HRGN rgn = (HRGN)HostGdiObj(a.Word(1));
        out = (dc && rgn) ? GetRandomRgn(dc, rgn, a.Word(2)) : 0;
        return true;
    }
    if (name == "OffsetClipRgn") {
        ApiArgs a({2, 2, 2});
        HDC dc = HostHdc(a.Word(0));
        out = dc ? OffsetClipRgn(dc, (int16_t)a.Word(1),
                                  (int16_t)a.Word(2))
                 : 0;
        return true;
    }
    if (name == "IntersectClipRect" || name == "ExcludeClipRect") {
        ApiArgs a({2, 2, 2, 2, 2});
        HDC dc = HostHdc(a.Word(0));
        if (!dc) { out = 0; return true; }
        out = name == "IntersectClipRect"
                  ? IntersectClipRect(dc, (int16_t)a.Word(1),
                                      (int16_t)a.Word(2),
                                      (int16_t)a.Word(3),
                                      (int16_t)a.Word(4))
                  : ExcludeClipRect(dc, (int16_t)a.Word(1),
                                    (int16_t)a.Word(2),
                                    (int16_t)a.Word(3),
                                    (int16_t)a.Word(4));
        return true;
    }
    if (name == "PtVisible" || name == "RectVisible") {
        if (name == "PtVisible") {
            ApiArgs a({2, 2, 2});
            HDC dc = HostHdc(a.Word(0));
            out = dc ? PtVisible(dc, (int16_t)a.Word(1),
                                 (int16_t)a.Word(2))
                     : 0;
        } else {
            ApiArgs a({2, 4});
            HDC dc = HostHdc(a.Word(0));
            uint16_t sel, off; a.FarPtr(1, sel, off);
            RECT rc = ReadGuestRect(sel, off);
            out = dc ? RectVisible(dc, &rc) : 0;
        }
        return true;
    }
    if (name == "SetMetaRgn") {
        ApiArgs a({2});
        HDC dc = HostHdc(a.Word(0));
        out = dc ? SetMetaRgn(dc) : 0;
        return true;
    }
    if (name == "GetClipRgn") {
        ApiArgs a({2, 2});
        HDC dc = HostHdc(a.Word(0));
        HRGN rgn = (HRGN)HostGdiObj(a.Word(1));
        out = (dc && rgn) ? GetClipRgn(dc, rgn) : 0;
        return true;
    }
    if (name == "CreatePolyPolygonRgn") {
        ApiArgs a({4, 4, 2, 2});
        uint16_t pSel, pOff, cSel, cOff;
        a.FarPtr(0, pSel, pOff);
        a.FarPtr(1, cSel, cOff);
        int nPoly = a.Word(2);
        std::vector<int> counts;
        int total = 0;
        for (int i = 0; i < nPoly; ++i) {
            int c = g_mem.Read16(cSel, (uint16_t)(cOff + i * 2));
            counts.push_back(c);
            total += c;
        }
        std::vector<POINT> pts;
        for (int i = 0; i < total; ++i)
            pts.push_back({(int16_t)g_mem.Read16(pSel, (uint16_t)(pOff + i * 4)),
                           (int16_t)g_mem.Read16(pSel, (uint16_t)(pOff + i * 4 + 2))});
        out = GuestGdiObj(CreatePolyPolygonRgn(pts.data(), counts.data(),
                                               nPoly, a.Word(3)));
        return true;
    }
    if (name == "CreateRectRgnIndirect" ||
        name == "CreateEllipticRgnIndirect") {
        ApiArgs a({4});
        uint16_t sel, off; a.FarPtr(0, sel, off);
        RECT rc = ReadGuestRect(sel, off);
        out = GuestGdiObj(name == "CreateRectRgnIndirect"
                              ? CreateRectRgnIndirect(&rc)
                              : CreateEllipticRgnIndirect(&rc));
        return true;
    }
    if (name == "LineDDA") {
        ApiArgs a({2, 2, 2, 2, 4, 4});
        uint16_t pSel, pOff; a.FarPtr(4, pSel, pOff);
        uint32_t lp = a.Dword(5);
        int x1 = (int16_t)a.Word(0), y1 = (int16_t)a.Word(1);
        int x2 = (int16_t)a.Word(2), y2 = (int16_t)a.Word(3);
        int steps = std::max(std::abs(x2 - x1), std::abs(y2 - y1));
        if (!steps) steps = 1;
        for (int i = 0; i <= steps; ++i) {
            int x = x1 + (x2 - x1) * i / steps;
            int y = y1 + (y2 - y1) * i / steps;
            if (pSel) {
                uint32_t r = CallGuest(pSel, pOff,
                                       {(uint16_t)x, (uint16_t)y,
                                        (uint16_t)(lp >> 16),
                                        (uint16_t)lp});
                if (!r && i > 0) break;
            }
        }
        out = 1;
        return true;
    }
    if (name == "PolyPolygon") {
        ApiArgs a({2, 4, 4, 2});
        HDC dc = HostHdc(a.Word(0));
        uint16_t pSel, pOff, cSel, cOff;
        a.FarPtr(1, pSel, pOff);
        a.FarPtr(2, cSel, cOff);
        int nPoly = a.Word(3);
        std::vector<int> counts;
        int total = 0;
        for (int i = 0; i < nPoly; ++i) {
            int c = g_mem.Read16(cSel, (uint16_t)(cOff + i * 2));
            counts.push_back(c);
            total += c;
        }
        std::vector<POINT> pts;
        for (int i = 0; i < total; ++i)
            pts.push_back({(int16_t)g_mem.Read16(pSel, (uint16_t)(pOff + i * 4)),
                           (int16_t)g_mem.Read16(pSel, (uint16_t)(pOff + i * 4 + 2))});
        out = dc ? PolyPolygon(dc, pts.data(), counts.data(), nPoly) : 0;
        return true;
    }
    if (name == "TabbedTextOut" || name == "GetTabbedTextExtent") {
        if (name == "TabbedTextOut") {
            ApiArgs a({2, 2, 2, 4, 2, 2, 4, 2});
            HDC dc = HostHdc(a.Word(0));
            uint16_t sSel, sOff, tSel, tOff;
            a.FarPtr(3, sSel, sOff);
            a.FarPtr(6, tSel, tOff);
            std::string s;
            for (int i = 0; i < (int16_t)a.Word(4); ++i)
                s.push_back((char)g_mem.Read8(sSel, (uint16_t)(sOff + i)));
            std::wstring w = ToWide(s);
            std::vector<int> tabs;
            for (int i = 0; i < a.Word(5); ++i)
                tabs.push_back((int16_t)g_mem.Read16(
                    tSel, (uint16_t)(tOff + i * 2)));
            out = dc ? TabbedTextOutW(dc, (int16_t)a.Word(1),
                                      (int16_t)a.Word(2), w.c_str(),
                                      (int)w.size(), (int)tabs.size(),
                                      tabs.empty() ? nullptr : tabs.data(),
                                      (int16_t)a.Word(7))
                     : 0;
        } else {
            ApiArgs a({2, 4, 2, 2, 4});
            HDC dc = HostHdc(a.Word(0));
            uint16_t sSel, sOff, tSel, tOff;
            a.FarPtr(1, sSel, sOff);
            a.FarPtr(4, tSel, tOff);
            std::string s;
            for (int i = 0; i < (int16_t)a.Word(2); ++i)
                s.push_back((char)g_mem.Read8(sSel, (uint16_t)(sOff + i)));
            std::wstring w = ToWide(s);
            std::vector<int> tabs;
            for (int i = 0; i < a.Word(3); ++i)
                tabs.push_back((int16_t)g_mem.Read16(
                    tSel, (uint16_t)(tOff + i * 2)));
            DWORD r = dc ? GetTabbedTextExtentW(
                               dc, w.c_str(), (int)w.size(),
                               (int)tabs.size(),
                               tabs.empty() ? nullptr : tabs.data())
                         : 0;
            out = r;
        }
        return true;
    }
    if (name == "GrayString") {
        ApiArgs a({2, 2, 4, 4, 2, 2, 2, 2, 2});
        HDC dc = HostHdc(a.Word(0));
        HBRUSH br = (HBRUSH)HostGdiObj(a.Word(1));
        uint16_t pSel, pOff; a.FarPtr(2, pSel, pOff);
        uint32_t lp = a.Dword(3);
        int n = (int16_t)a.Word(4);
        if (!dc) { out = 0; return true; }
        if (pSel) {
            // callback 形式：呼叫 guest 繪圖程序（近似 GrayString 語意）
            CallGuest(pSel, pOff,
                      {a.Word(0), (uint16_t)(lp >> 16), (uint16_t)lp,
                       (uint16_t)n});
            out = 1;
            return true;
        }
        std::string s = g_mem.ReadStr(lp >> 16, lp & 0xFFFF);
        std::wstring w = ToWide(s);
        out = GrayStringW(dc, br, nullptr, (LPARAM)w.c_str(),
                          n < 0 ? -1 : (int)w.size(), (int16_t)a.Word(5),
                          (int16_t)a.Word(6), (int16_t)a.Word(7),
                          (int16_t)a.Word(8));
        return true;
    }
    if (name == "SetTextCharacterExtra" || name == "GetTextCharacterExtra") {
        if (name == "SetTextCharacterExtra") {
            ApiArgs a({2, 2});
            HDC dc = HostHdc(a.Word(0));
            out = dc ? SetTextCharacterExtra(dc, (int16_t)a.Word(1)) : 0;
        } else {
            ApiArgs a({2});
            HDC dc = HostHdc(a.Word(0));
            out = dc ? GetTextCharacterExtra(dc) : 0;
        }
        return true;
    }
    if (name == "CreateIC") {
        ApiArgs a({4, 4, 4, 4});
        std::wstring driver = ToWide(a.Str(0));
        std::wstring device = ToWide(a.Str(1));
        out = GuestHdc(CreateICW(driver.empty() ? nullptr : driver.c_str(),
                                 device.empty() ? nullptr : device.c_str(),
                                 nullptr, nullptr));
        return true;
    }
    if (name == "GetSystemPaletteEntries") {
        ApiArgs a({2, 2, 2, 4});
        HDC dc = HostHdc(a.Word(0));
        uint16_t sel, off; a.FarPtr(3, sel, off);
        if (!dc || !sel) { out = 0; return true; }
        std::vector<PALETTEENTRY> entries(a.Word(2));
        UINT got = GetSystemPaletteEntries(dc, a.Word(1), a.Word(2),
                                           entries.data());
        for (UINT i = 0; i < got; ++i) {
            g_mem.Write8(sel, (uint16_t)(off + i * 4), entries[i].peRed);
            g_mem.Write8(sel, (uint16_t)(off + i * 4 + 1),
                         entries[i].peGreen);
            g_mem.Write8(sel, (uint16_t)(off + i * 4 + 2),
                         entries[i].peBlue);
            g_mem.Write8(sel, (uint16_t)(off + i * 4 + 3),
                         entries[i].peFlags);
        }
        out = got;
        return true;
    }
    if (name == "GetSystemPaletteUse" || name == "SetSystemPaletteUse") {
        if (name == "GetSystemPaletteUse") {
            ApiArgs a({2});
            HDC dc = HostHdc(a.Word(0));
            out = dc ? GetSystemPaletteUse(dc) : 0;
        } else {
            ApiArgs a({2, 2});
            HDC dc = HostHdc(a.Word(0));
            out = dc ? SetSystemPaletteUse(dc, a.Word(1)) : 0;
        }
        return true;
    }
    if (name == "UpdateColors") {
        ApiArgs a({2});
        HDC dc = HostHdc(a.Word(0));
        out = dc ? UpdateColors(dc) : 0;
        return true;
    }
    if (name == "GetColorAdjustment" || name == "SetColorAdjustment") {
        ApiArgs a({2, 4});
        HDC dc = HostHdc(a.Word(0));
        uint16_t sel, off; a.FarPtr(1, sel, off);
        if (!dc || !sel) { out = 0; return true; }
        COLORADJUSTMENT ca{};
        if (name == "GetColorAdjustment") {
            if (!GetColorAdjustment(dc, &ca)) { out = 0; return true; }
            g_mem.Write16(sel, off, ca.caSize);
            g_mem.Write16(sel, (uint16_t)(off + 2), ca.caFlags);
            g_mem.Write16(sel, (uint16_t)(off + 4), ca.caIlluminantIndex);
            g_mem.Write16(sel, (uint16_t)(off + 6), ca.caRedGamma);
            g_mem.Write16(sel, (uint16_t)(off + 8), ca.caGreenGamma);
            g_mem.Write16(sel, (uint16_t)(off + 10), ca.caBlueGamma);
            g_mem.Write16(sel, (uint16_t)(off + 12),
                          (uint16_t)ca.caReferenceBlack);
            g_mem.Write16(sel, (uint16_t)(off + 14),
                          (uint16_t)ca.caReferenceWhite);
            g_mem.Write16(sel, (uint16_t)(off + 16),
                          (uint16_t)ca.caContrast);
            g_mem.Write16(sel, (uint16_t)(off + 18),
                          (uint16_t)ca.caBrightness);
            g_mem.Write16(sel, (uint16_t)(off + 20),
                          (uint16_t)ca.caColorfulness);
            g_mem.Write16(sel, (uint16_t)(off + 22),
                          (uint16_t)ca.caRedGreenTint);
            out = 1;
        } else {
            ca.caSize = sizeof(ca);
            ca.caFlags = g_mem.Read16(sel, (uint16_t)(off + 2));
            ca.caIlluminantIndex = g_mem.Read16(sel, (uint16_t)(off + 4));
            ca.caRedGamma = g_mem.Read16(sel, (uint16_t)(off + 6));
            ca.caGreenGamma = g_mem.Read16(sel, (uint16_t)(off + 8));
            ca.caBlueGamma = g_mem.Read16(sel, (uint16_t)(off + 10));
            ca.caReferenceBlack =
                (SHORT)g_mem.Read16(sel, (uint16_t)(off + 12));
            ca.caReferenceWhite =
                (SHORT)g_mem.Read16(sel, (uint16_t)(off + 14));
            ca.caContrast = (SHORT)g_mem.Read16(sel, (uint16_t)(off + 16));
            ca.caBrightness =
                (SHORT)g_mem.Read16(sel, (uint16_t)(off + 18));
            ca.caColorfulness =
                (SHORT)g_mem.Read16(sel, (uint16_t)(off + 20));
            ca.caRedGreenTint =
                (SHORT)g_mem.Read16(sel, (uint16_t)(off + 22));
            out = SetColorAdjustment(dc, &ca);
        }
        return true;
    }
    if (name == "CreateHalftonePalette") {
        ApiArgs a({2});
        HDC dc = HostHdc(a.Word(0));
        out = GuestGdiObj(dc ? CreateHalftonePalette(dc) : nullptr);
        return true;
    }
    if (name == "GetDeviceGammaRamp" || name == "SetDeviceGammaRamp") {
        // Win32 GDI 擴充（Win16 無此 API，宿主對映、部分實作明標）
        ApiArgs a({2, 4});
        HDC dc = HostHdc(a.Word(0));
        uint16_t sel, off; a.FarPtr(1, sel, off);
        if (!dc || !sel) { out = 0; return true; }
        WORD ramp[3][256];
        if (name == "GetDeviceGammaRamp") {
            if (!GetDeviceGammaRamp(dc, ramp)) { out = 0; return true; }
            for (int c = 0; c < 3; ++c)
                for (int i = 0; i < 256; ++i)
                    g_mem.Write16(sel,
                                  (uint16_t)(off + (c * 256 + i) * 2),
                                  ramp[c][i]);
            out = 1;
        } else {
            for (int c = 0; c < 3; ++c)
                for (int i = 0; i < 256; ++i)
                    ramp[c][i] =
                        g_mem.Read16(sel, (uint16_t)(off + (c * 256 + i) * 2));
            out = SetDeviceGammaRamp(dc, ramp);
        }
        return true;
    }
    // ================= MMSYSTEM =================
    if (name == "waveInGetNumDevs") { out = std::max<UINT>(waveInGetNumDevs(), 1); return true; }
    if (name == "waveOutGetDevCaps" || name == "waveInGetDevCaps" ||
        name == "midiOutGetDevCaps" || name == "midiInGetDevCaps" ||
        name == "auxGetDevCaps" || name == "joyGetDevCaps") {
        ApiArgs a({2, 4, 2});
        uint16_t sel, off; a.FarPtr(1, sel, off);
        // 各裝置 caps 結構大小不一，統一以 64 bytes 緩衝取宿主結果前段
        std::vector<uint8_t> buf(128, 0);
        MMRESULT r = MMSYSERR_NODRIVER;
        UINT id = a.Word(0);
        if (name == "waveOutGetDevCaps")
            r = waveOutGetDevCapsW(id, (WAVEOUTCAPSW*)buf.data(),
                                   sizeof(WAVEOUTCAPSW));
        else if (name == "waveInGetDevCaps")
            r = waveInGetDevCapsW(id, (WAVEINCAPSW*)buf.data(),
                                  sizeof(WAVEINCAPSW));
        else if (name == "midiOutGetDevCaps")
            r = midiOutGetDevCapsW(id, (MIDIOUTCAPSW*)buf.data(),
                                   sizeof(MIDIOUTCAPSW));
        else if (name == "midiInGetDevCaps")
            r = midiInGetDevCapsW(id, (MIDIINCAPSW*)buf.data(),
                                  sizeof(MIDIINCAPSW));
        else if (name == "auxGetDevCaps")
            r = auxGetDevCapsW(id, (AUXCAPSW*)buf.data(), sizeof(AUXCAPSW));
        else
            r = joyGetDevCapsW(id, (JOYCAPSW*)buf.data(), sizeof(JOYCAPSW));
        if (r == MMSYSERR_NOERROR && sel) {
            int n = std::min<int>(a.Word(2), 64);
            for (int i = 0; i < n; ++i)
                g_mem.Write8(sel, (uint16_t)(off + i), buf[i]);
        }
        out = r;
        return true;
    }
    if (name == "waveInOpen") {
        ApiArgs a({4, 2, 4, 4, 4, 4});
        uint16_t hSel, hOff, fSel, fOff;
        a.FarPtr(0, hSel, hOff);
        a.FarPtr(2, fSel, fOff);
        WAVEFORMATEX fmt{};
        fmt.wFormatTag = g_mem.Read16(fSel, fOff);
        fmt.nChannels = g_mem.Read16(fSel, (uint16_t)(fOff + 2));
        fmt.nSamplesPerSec = g_mem.Read32(fSel, (uint16_t)(fOff + 4));
        fmt.nAvgBytesPerSec = g_mem.Read32(fSel, (uint16_t)(fOff + 8));
        fmt.nBlockAlign = g_mem.Read16(fSel, (uint16_t)(fOff + 12));
        fmt.wBitsPerSample = g_mem.Read16(fSel, (uint16_t)(fOff + 14));
        HWAVEIN hwi = nullptr;
        MMRESULT r = waveInOpen(&hwi, a.Word(1), &fmt, 0, 0,
                                CALLBACK_NULL);
        if (r == MMSYSERR_NOERROR && hwi) {
            uint16_t g = g_nextHandle++;
            g_waveIns[g] = hwi;
            if (hSel) g_mem.Write16(hSel, hOff, g);
        } else if (r != MMSYSERR_NOERROR) {
            // 虛擬錄音裝置（第二十輪，無聲明標）：宿主無裝置時
            // 接受 open，buffer 丟棄
            uint16_t g = g_nextHandle++;
            g_waveIns[g] = nullptr;
            if (hSel) g_mem.Write16(hSel, hOff, g);
            Logf("[MM] waveInOpen 虛擬裝置 guest=%04X\n", g);
            r = MMSYSERR_NOERROR;
        }
        out = r;
        return true;
    }
    if (name == "waveInClose" || name == "waveInStart" ||
        name == "waveInStop" || name == "waveInReset") {
        ApiArgs a({2});
        auto it = g_waveIns.find(a.Word(0));
        if (it == g_waveIns.end()) { out = MMSYSERR_INVALHANDLE; return true; }
        if (!it->second) {
            if (name == "waveInClose") g_waveIns.erase(it);
            out = MMSYSERR_NOERROR; return true;
        }
        MMRESULT r = name == "waveInClose" ? waveInClose(it->second)
                     : name == "waveInStart" ? waveInStart(it->second)
                     : name == "waveInStop" ? waveInStop(it->second)
                                            : waveInReset(it->second);
        if (name == "waveInClose" && r == MMSYSERR_NOERROR)
            g_waveIns.erase(it);
        out = r;
        return true;
    }
    if (name == "waveInPrepareHeader" || name == "waveInUnprepareHeader" ||
        name == "waveInAddBuffer" || name == "waveInGetPosition") {
        ApiArgs a({2, 4, 2});
        auto it = g_waveIns.find(a.Word(0));
        if (it == g_waveIns.end()) { out = MMSYSERR_INVALHANDLE; return true; }
        uint16_t sel, off; a.FarPtr(1, sel, off);
        if (!it->second) {  // 虛擬裝置
            if (name == "waveInGetPosition" && sel) {
                g_mem.Write16(sel, off, TIME_MS);
                g_mem.Write32(sel, (uint16_t)(off + 2), 0);
            }
            if (name == "waveInPrepareHeader" && sel)
                g_mem.Write32(sel, (uint16_t)(off + 16),
                              g_mem.Read32(sel, (uint16_t)(off + 16)) | WHDR_PREPARED);
            out = MMSYSERR_NOERROR; return true;
        }
        if (name == "waveInGetPosition") {
            MMTIME mt{}; mt.wType = TIME_MS;
            MMRESULT r = waveInGetPosition(it->second, &mt, sizeof(mt));
            if (sel) {
                g_mem.Write16(sel, off, (uint16_t)mt.wType);
                g_mem.Write32(sel, (uint16_t)(off + 2), mt.u.ms);
            }
            out = r;
            return true;
        }
        // WAVEHDR16: lpData(4) dwBufferLength(4) dwBytesRecorded(4)
        //           dwUser(4) dwFlags(4) dwLoops(4)
        uint16_t dSel = g_mem.Read16(sel, (uint16_t)(off + 2));
        uint16_t dOff = g_mem.Read16(sel, off);
        DWORD len = g_mem.Read32(sel, (uint16_t)(off + 4));
        static std::vector<uint8_t> waveInBuf;
        waveInBuf.assign(std::min<DWORD>(len, 0x10000), 0);
        WAVEHDR hdr{};
        hdr.lpData = (LPSTR)waveInBuf.data();
        hdr.dwBufferLength = (DWORD)waveInBuf.size();
        MMRESULT r;
        if (name == "waveInPrepareHeader")
            r = waveInPrepareHeader(it->second, &hdr, sizeof(hdr));
        else if (name == "waveInUnprepareHeader")
            r = waveInUnprepareHeader(it->second, &hdr, sizeof(hdr));
        else
            r = waveInAddBuffer(it->second, &hdr, sizeof(hdr));
        (void)dSel; (void)dOff;
        out = r;
        return true;
    }
    if (name == "waveInGetID" || name == "waveOutGetID" ||
        name == "midiOutGetID" || name == "midiInGetID") {
        ApiArgs a({2, 4});
        uint16_t sel, off; a.FarPtr(1, sel, off);
        UINT id = 0;
        MMRESULT r = MMSYSERR_INVALHANDLE;
        if (name == "waveInGetID" && g_waveIns.count(a.Word(0)))
            r = waveInGetID(g_waveIns[a.Word(0)], &id);
        else if (name == "waveOutGetID" && g_waveOuts.count(a.Word(0)))
            r = waveOutGetID(g_waveOuts[a.Word(0)], &id);
        else if (name == "midiOutGetID" && g_midiOuts.count(a.Word(0)))
            r = midiOutGetID(g_midiOuts[a.Word(0)], &id);
        else if (name == "midiInGetID" && g_midiIns.count(a.Word(0)))
            r = midiInGetID(g_midiIns[a.Word(0)], &id);
        if (sel) g_mem.Write16(sel, off, (uint16_t)id);
        out = r;
        return true;
    }
    if (name == "waveInMessage" || name == "waveOutMessage" ||
        name == "midiOutMessage" || name == "midiInMessage" ||
        name == "auxOutMessage") {
        ApiArgs a({2, 2, 4, 4});
        MMRESULT r = MMSYSERR_INVALHANDLE;
        if (name == "waveInMessage" && g_waveIns.count(a.Word(0)))
            r = waveInMessage(g_waveIns[a.Word(0)], a.Word(1),
                              a.Dword(2), a.Dword(3));
        else if (name == "waveOutMessage" && g_waveOuts.count(a.Word(0)))
            r = waveOutMessage(g_waveOuts[a.Word(0)], a.Word(1),
                               a.Dword(2), a.Dword(3));
        else if (name == "midiOutMessage" && g_midiOuts.count(a.Word(0)))
            r = midiOutMessage(g_midiOuts[a.Word(0)], a.Word(1),
                               a.Dword(2), a.Dword(3));
        else if (name == "midiInMessage" && g_midiIns.count(a.Word(0)))
            r = midiInMessage(g_midiIns[a.Word(0)], a.Word(1),
                              a.Dword(2), a.Dword(3));
        else if (name == "auxOutMessage")
            r = auxOutMessage(a.Word(0), a.Word(1), a.Dword(2), a.Dword(3));
        out = r;
        return true;
    }
    if (name == "waveOutGetVolume" || name == "waveOutSetVolume" ||
        name == "auxGetVolume" || name == "auxSetVolume" ||
        name == "midiOutGetVolume" || name == "midiOutSetVolume") {
        bool isGet = name.find("Get") != std::string::npos;
        ApiArgs a(isGet ? std::vector<int>{2, 4} : std::vector<int>{2, 4});
        MMRESULT r;
        if (isGet) {
            uint16_t sel, off; a.FarPtr(1, sel, off);
            DWORD vol = 0;
            if (name == "waveOutGetVolume")
                r = waveOutGetVolume((HWAVEOUT)(UINT_PTR)a.Word(0), &vol);
            else if (name == "auxGetVolume")
                r = auxGetVolume(a.Word(0), &vol);
            else
                r = g_midiOuts.count(a.Word(0))
                        ? midiOutGetVolume(g_midiOuts[a.Word(0)], &vol)
                        : MMSYSERR_INVALHANDLE;
            if (sel) g_mem.Write32(sel, off, vol);
        } else {
            if (name == "waveOutSetVolume")
                r = waveOutSetVolume((HWAVEOUT)(UINT_PTR)a.Word(0),
                                     a.Dword(1));
            else if (name == "auxSetVolume")
                r = auxSetVolume(a.Word(0), a.Dword(1));
            else
                r = g_midiOuts.count(a.Word(0))
                        ? midiOutSetVolume(g_midiOuts[a.Word(0)], a.Dword(1))
                        : MMSYSERR_INVALHANDLE;
        }
        out = r;
        return true;
    }
    if (name == "waveOutGetPitch" || name == "waveOutSetPitch" ||
        name == "waveOutGetPlaybackRate" ||
        name == "waveOutSetPlaybackRate") {
        bool isGet = name.find("Get") != std::string::npos;
        ApiArgs a({2, 4});
        auto it = g_waveOuts.find(a.Word(0));
        if (it == g_waveOuts.end()) { out = MMSYSERR_INVALHANDLE; return true; }
        MMRESULT r;
        if (isGet) {
            uint16_t sel, off; a.FarPtr(1, sel, off);
            DWORD v = 0;
            r = name == "waveOutGetPitch"
                    ? waveOutGetPitch(it->second, &v)
                    : waveOutGetPlaybackRate(it->second, &v);
            if (sel) g_mem.Write32(sel, off, v);
        } else {
            r = name == "waveOutSetPitch"
                    ? waveOutSetPitch(it->second, a.Dword(1))
                    : waveOutSetPlaybackRate(it->second, a.Dword(1));
        }
        out = r;
        return true;
    }
    if (name == "waveOutPause" || name == "waveOutRestart" ||
        name == "waveOutBreakLoop") {
        ApiArgs a({2});
        auto it = g_waveOuts.find(a.Word(0));
        if (it == g_waveOuts.end()) { out = MMSYSERR_INVALHANDLE; return true; }
        if (!it->second) { out = MMSYSERR_NOERROR; return true; }
        out = name == "waveOutPause" ? waveOutPause(it->second)
              : name == "waveOutRestart" ? waveOutRestart(it->second)
                                         : waveOutBreakLoop(it->second);
        return true;
    }
    if (name == "waveOutGetPosition") {
        ApiArgs a({2, 4, 2});
        auto it = g_waveOuts.find(a.Word(0));
        if (it == g_waveOuts.end()) { out = MMSYSERR_INVALHANDLE; return true; }
        uint16_t sel, off; a.FarPtr(1, sel, off);
        if (!it->second) {
            if (sel) {
                g_mem.Write16(sel, off, TIME_MS);
                g_mem.Write32(sel, (uint16_t)(off + 2), 0);
            }
            out = MMSYSERR_NOERROR; return true;
        }
        MMTIME mt{}; mt.wType = TIME_MS;
        MMRESULT r = waveOutGetPosition(it->second, &mt, sizeof(mt));
        if (sel) {
            g_mem.Write16(sel, off, (uint16_t)mt.wType);
            g_mem.Write32(sel, (uint16_t)(off + 2), mt.u.ms);
        }
        out = r;
        return true;
    }
    if (name == "midiOutGetNumDevs") { out = std::max<UINT>(midiOutGetNumDevs(), 1); return true; }
    if (name == "midiInGetNumDevs") { out = midiInGetNumDevs(); return true; }
    if (name == "auxGetNumDevs") { out = std::max<UINT>(auxGetNumDevs(), 1); return true; }
    // 虛擬 mixer 裝置子集（第二十輪 CTMIXER；無聲明標）
    if (name.rfind("mixer", 0) == 0) {
        Logf("[MM] %s 虛擬裝置子集\n", name.c_str());
        if (name == "mixerGetNumDevs") { out = 1; return true; }
        if (name == "mixerOpen") {
            ApiArgs a({4, 4, 4, 4, 4});
            uint16_t hSel, hOff; a.FarPtr(0, hSel, hOff);
            if (hSel) g_mem.Write16(hSel, hOff, 0x6D01);
            out = 0; return true;
        }
        if (name == "mixerClose" || name == "mixerSetControlDetails") {
            out = 0; return true;
        }
        if (name == "mixerGetDevCaps") {
            ApiArgs a({2, 4, 2});
            uint16_t sel, off; a.FarPtr(1, sel, off);
            if (sel) {
                for (int i = 0; i < std::min<int>(a.Word(2), 64); ++i)
                    g_mem.Write8(sel, (uint16_t)(off + i), 0);
                WriteGuestStr(sel, (uint16_t)(off + 8), "Win16 Virtual Mixer", 32);
            }
            out = 0; return true;
        }
        // GetLineInfo/GetLineControls/GetControlDetails 等：
        // 結構清零回成功，guest 以 0 條目走無控制項路徑
        out = 0; return true;
    }
    if (name == "joyGetNumDevs") { out = joyGetNumDevs(); return true; }
    if (name == "midiOutOpen" || name == "midiInOpen") {
        ApiArgs a({4, 2, 4, 4, 4});
        uint16_t hSel, hOff; a.FarPtr(0, hSel, hOff);
        MMRESULT r;
        if (name == "midiOutOpen") {
            HMIDIOUT h = nullptr;
            r = midiOutOpen(&h, a.Word(1), 0, 0, CALLBACK_NULL);
            if (r == MMSYSERR_NOERROR && h) {
                uint16_t g = g_nextHandle++;
                g_midiOuts[g] = h;
                if (hSel) g_mem.Write16(hSel, hOff, g);
            }
        } else {
            HMIDIIN h = nullptr;
            r = midiInOpen(&h, a.Word(1), 0, 0, CALLBACK_NULL);
            if (r == MMSYSERR_NOERROR && h) {
                uint16_t g = g_nextHandle++;
                g_midiIns[g] = h;
                if (hSel) g_mem.Write16(hSel, hOff, g);
            }
        }
        out = r;
        return true;
    }
    if (name == "midiOutClose" || name == "midiOutReset" ||
        name == "midiInClose" || name == "midiInStart" ||
        name == "midiInStop" || name == "midiInReset") {
        ApiArgs a({2});
        MMRESULT r = MMSYSERR_INVALHANDLE;
        if (name.rfind("midiOut", 0) == 0) {
            auto it = g_midiOuts.find(a.Word(0));
            if (it != g_midiOuts.end()) {
                r = name == "midiOutClose" ? midiOutClose(it->second)
                                           : midiOutReset(it->second);
                if (name == "midiOutClose" && r == MMSYSERR_NOERROR)
                    g_midiOuts.erase(it);
            }
        } else {
            auto it = g_midiIns.find(a.Word(0));
            if (it != g_midiIns.end()) {
                r = name == "midiInClose" ? midiInClose(it->second)
                    : name == "midiInStart" ? midiInStart(it->second)
                    : name == "midiInStop" ? midiInStop(it->second)
                                           : midiInReset(it->second);
                if (name == "midiInClose" && r == MMSYSERR_NOERROR)
                    g_midiIns.erase(it);
            }
        }
        out = r;
        return true;
    }
    if (name == "midiOutPrepareHeader" || name == "midiOutUnprepareHeader" ||
        name == "midiOutLongMsg" || name == "midiInPrepareHeader" ||
        name == "midiInUnprepareHeader" || name == "midiInAddBuffer") {
        ApiArgs a({2, 4, 2});
        uint16_t sel, off; a.FarPtr(1, sel, off);
        uint16_t dSel = g_mem.Read16(sel, (uint16_t)(off + 2));
        uint16_t dOff = g_mem.Read16(sel, off);
        DWORD len = g_mem.Read32(sel, (uint16_t)(off + 4));
        static std::vector<uint8_t> midiBuf;
        midiBuf.assign(std::min<DWORD>(len, 0x10000), 0);
        for (size_t i = 0; i < midiBuf.size(); ++i)
            midiBuf[i] = g_mem.Read8(dSel, (uint16_t)(dOff + i));
        MIDIHDR hdr{};
        hdr.lpData = (LPSTR)midiBuf.data();
        hdr.dwBufferLength = (DWORD)midiBuf.size();
        MMRESULT r = MMSYSERR_INVALHANDLE;
        bool isOut = name.rfind("midiOut", 0) == 0;
        if (isOut && g_midiOuts.count(a.Word(0))) {
            HMIDIOUT h = g_midiOuts[a.Word(0)];
            r = name == "midiOutPrepareHeader"
                    ? midiOutPrepareHeader(h, &hdr, sizeof(hdr))
                    : name == "midiOutUnprepareHeader"
                          ? midiOutUnprepareHeader(h, &hdr, sizeof(hdr))
                          : midiOutLongMsg(h, &hdr, sizeof(hdr));
        } else if (!isOut && g_midiIns.count(a.Word(0))) {
            HMIDIIN h = g_midiIns[a.Word(0)];
            r = name == "midiInPrepareHeader"
                    ? midiInPrepareHeader(h, &hdr, sizeof(hdr))
                    : name == "midiInUnprepareHeader"
                          ? midiInUnprepareHeader(h, &hdr, sizeof(hdr))
                          : midiInAddBuffer(h, &hdr, sizeof(hdr));
        }
        out = r;
        return true;
    }
    if (name == "midiOutShortMsg") {
        ApiArgs a({2, 4});
        auto it = g_midiOuts.find(a.Word(0));
        out = it == g_midiOuts.end() ? MMSYSERR_INVALHANDLE
                                     : midiOutShortMsg(it->second,
                                                       a.Dword(1));
        return true;
    }
    if (name == "joyGetPos") {
        ApiArgs a({2, 4});
        uint16_t sel, off; a.FarPtr(1, sel, off);
        JOYINFO info{};
        MMRESULT r = joyGetPos(a.Word(0), &info);
        if (sel) {  // JOYINFO16: wXpos wYpos wZpos wButtons
            g_mem.Write16(sel, off, (uint16_t)info.wXpos);
            g_mem.Write16(sel, (uint16_t)(off + 2), (uint16_t)info.wYpos);
            g_mem.Write16(sel, (uint16_t)(off + 4), (uint16_t)info.wZpos);
            g_mem.Write16(sel, (uint16_t)(off + 6),
                          (uint16_t)info.wButtons);
        }
        out = r;
        return true;
    }
    if (name == "joyGetThreshold" || name == "joySetThreshold") {
        if (name == "joyGetThreshold") {
            ApiArgs a({2, 4});
            uint16_t sel, off; a.FarPtr(1, sel, off);
            UINT threshold = 0;
            MMRESULT r = joyGetThreshold(a.Word(0), &threshold);
            if (sel) g_mem.Write16(sel, off, (uint16_t)threshold);
            out = r;
        } else {
            ApiArgs a({2, 2});
            out = joySetThreshold(a.Word(0), a.Word(1));
        }
        return true;
    }
    if (name == "joySetCapture" || name == "joyReleaseCapture") {
        if (name == "joySetCapture") {
            ApiArgs a({2, 2, 2, 2});
            HWND h = HostHwnd(a.Word(0));
            out = h ? joySetCapture(h, a.Word(1), a.Word(2), a.Word(3))
                    : MMSYSERR_INVALPARAM;
        } else {
            ApiArgs a({2});
            out = joyReleaseCapture(a.Word(0));
        }
        return true;
    }
    if (name == "mciSendCommand") {
        ApiArgs a({2, 2, 4, 4});
        // dwParam 為 guest 結構指標：常見命令轉宿主（參數結構近似，部分）
        Logf("[MCI] mciSendCommand id=%u msg=%u flags=%08X\n",
             a.Word(0), a.Word(1), a.Dword(2));
        out = mciSendCommandW(a.Word(0), a.Word(1), a.Dword(2), 0);
        return true;
    }
    if (name == "mciGetDeviceID") {
        ApiArgs a({4});
        out = mciGetDeviceIDW(ToWide(a.Str(0)).c_str());
        return true;
    }
    if (name == "mciGetErrorString") {
        ApiArgs a({4, 4, 2});
        uint16_t sel, off; a.FarPtr(1, sel, off);
        wchar_t buf[256] = {};
        BOOL r = mciGetErrorStringW(a.Dword(0), buf, 256);
        if (r) WriteGuestStr(sel, off, FromWide(buf), a.Word(2));
        out = r;
        return true;
    }
    if (name == "mciGetCreatorTask") {
        ApiArgs a({2});
        out = 0x0ABC;  // 目前 task（近似）
        return true;
    }
    if (name == "mciExecute") {
        ApiArgs a({4});
        std::wstring cmd = ToWide(a.Str(0));
        wchar_t buf[256] = {};
        MCIERROR r = mciSendStringW(cmd.c_str(), buf, 256, nullptr);
        out = r == 0 ? 1 : 0;
        return true;
    }
    if (name == "mmioOpen" || name == "mmioClose" || name == "mmioRead" ||
        name == "mmioWrite" || name == "mmioSeek" || name == "mmioGetInfo" ||
        name == "mmioSetInfo" || name == "mmioSetBuffer" ||
        name == "mmioFlush" || name == "mmioAdvance" ||
        name == "mmioDescend" || name == "mmioAscend" ||
        name == "mmioCreateChunk" || name == "mmioRename" ||
        name == "mmioStringToFOURCC" || name == "mmioInstallIOProc") {
        if (name == "mmioOpen") {
            ApiArgs a({4, 4, 4});
            std::wstring path = ToWide(GuestPath(a.Str(0)));
            DWORD flags = a.Dword(2);
            HMMIO h = mmioOpenW(path.data(), nullptr,
                                flags & (MMIO_READ | MMIO_WRITE |
                                         MMIO_READWRITE | MMIO_CREATE));
            if (!h) { out = 0; return true; }
            uint16_t g = g_nextHandle++;
            g_mmios[g] = h;
            out = g;
            return true;
        }
        if (name == "mmioRename") {
            ApiArgs a({4, 4, 4, 4});
            std::wstring oldP = ToWide(GuestPath(a.Str(0)));
            std::wstring newP = ToWide(GuestPath(a.Str(1)));
            out = mmioRenameW(oldP.data(), newP.data(), nullptr, 0);
            return true;
        }
        if (name == "mmioStringToFOURCC") {
            ApiArgs a({4, 2});
            std::string s = a.Str(0);
            out = mmioStringToFOURCCW(ToWide(s).c_str(), a.Word(1));
            return true;
        }
        if (name == "mmioInstallIOProc") {
            ApiArgs a({4, 4, 4});
            Logf("[MMIO] mmioInstallIOProc fourcc=%08X（guest proc 未支援）\n",
                 a.Dword(0));
            out = 0;
            return true;
        }
        // 以下第一參數為 mmio handle
        if (name == "mmioClose" || name == "mmioFlush") {
            ApiArgs a({2, 2});
            auto it = g_mmios.find(a.Word(0));
            if (it == g_mmios.end()) { out = MMSYSERR_INVALHANDLE; return true; }
            MMRESULT r = name == "mmioClose"
                             ? mmioClose(it->second, a.Word(1))
                             : mmioFlush(it->second, a.Word(1));
            if (name == "mmioClose") g_mmios.erase(it);
            out = r;
            return true;
        }
        if (name == "mmioRead" || name == "mmioWrite") {
            ApiArgs a({2, 4, 4});
            auto it = g_mmios.find(a.Word(0));
            if (it == g_mmios.end()) { out = 0xFFFFFFFF; return true; }
            uint16_t sel, off; a.FarPtr(1, sel, off);
            uint32_t count = std::min<uint32_t>(a.Dword(2), 0x10000);
            std::vector<char> buf(count);
            LONG done;
            if (name == "mmioRead") {
                done = mmioRead(it->second, buf.data(), count);
                if (done > 0)
                    for (LONG i = 0; i < done; ++i)
                        g_mem.Write8(sel, (uint16_t)(off + i),
                                     (uint8_t)buf[i]);
            } else {
                for (uint32_t i = 0; i < count; ++i)
                    buf[i] = (char)g_mem.Read8(sel, (uint16_t)(off + i));
                done = mmioWrite(it->second, buf.data(), count);
            }
            out = (uint32_t)done;
            return true;
        }
        if (name == "mmioSeek") {
            ApiArgs a({2, 4, 2});
            auto it = g_mmios.find(a.Word(0));
            out = it == g_mmios.end()
                      ? 0xFFFFFFFF
                      : (uint32_t)mmioSeek(it->second,
                                           (LONG)(int32_t)a.Dword(1),
                                           a.Word(2));
            return true;
        }
        if (name == "mmioGetInfo" || name == "mmioSetInfo" ||
            name == "mmioAdvance") {
            ApiArgs a({2, 4, 2});
            auto it = g_mmios.find(a.Word(0));
            if (it == g_mmios.end()) { out = MMSYSERR_INVALHANDLE; return true; }
            uint16_t sel, off; a.FarPtr(1, sel, off);
            MMIOINFO info{};
            MMRESULT r;
            if (name == "mmioGetInfo") {
                r = mmioGetInfo(it->second, &info, a.Word(2));
                if (sel && r == MMSYSERR_NOERROR) {
                    g_mem.Write32(sel, off, info.dwFlags);
                    g_mem.Write32(sel, (uint16_t)(off + 4), info.fccIOProc);
                    g_mem.Write32(sel, (uint16_t)(off + 12),
                                  (uint32_t)info.lDiskOffset);
                    g_mem.Write32(sel, (uint16_t)(off + 16),
                                  (uint32_t)info.lDiskOffset);
                }
            } else if (name == "mmioAdvance") {
                r = mmioAdvance(it->second, nullptr, a.Word(2));
            } else {
                r = mmioGetInfo(it->second, &info, 0);
                if (r == MMSYSERR_NOERROR)
                    r = mmioSetInfo(it->second, &info, a.Word(2));
            }
            out = r;
            return true;
        }
        if (name == "mmioSetBuffer") {
            ApiArgs a({2, 4, 4, 2});
            auto it = g_mmios.find(a.Word(0));
            out = it == g_mmios.end()
                      ? MMSYSERR_INVALHANDLE
                      : mmioSetBuffer(it->second, nullptr, a.Dword(2),
                                      a.Word(3));
            return true;
        }
        // mmioDescend / Ascend / CreateChunk：MMCKINFO16
        // (ckid dword, cksize dword, fccType dword, dwDataOffset dword, dwFlags dword)
        ApiArgs a(name == "mmioAscend" ? std::vector<int>{2, 4, 2}
                                       : std::vector<int>{2, 4, 4, 2});
        auto it = g_mmios.find(a.Word(0));
        if (it == g_mmios.end()) { out = MMSYSERR_INVALHANDLE; return true; }
        uint16_t sel, off; a.FarPtr(1, sel, off);
        MMCKINFO chunk{};
        chunk.ckid = g_mem.Read32(sel, off);
        chunk.cksize = g_mem.Read32(sel, (uint16_t)(off + 4));
        chunk.fccType = g_mem.Read32(sel, (uint16_t)(off + 8));
        MMRESULT r;
        if (name == "mmioDescend") {
            uint16_t pSel, pOff; a.FarPtr(2, pSel, pOff);
            MMCKINFO parent{};
            const MMCKINFO* pParent = nullptr;
            if (pSel) {
                parent.ckid = g_mem.Read32(pSel, pOff);
                parent.cksize = g_mem.Read32(pSel, (uint16_t)(pOff + 4));
                parent.fccType = g_mem.Read32(pSel, (uint16_t)(pOff + 8));
                parent.dwDataOffset =
                    g_mem.Read32(pSel, (uint16_t)(pOff + 12));
                pParent = &parent;
            }
            r = mmioDescend(it->second, &chunk, pParent, a.Word(3));
        } else if (name == "mmioAscend") {
            chunk.dwDataOffset = g_mem.Read32(sel, (uint16_t)(off + 12));
            r = mmioAscend(it->second, &chunk, a.Word(2));
        } else {
            r = mmioCreateChunk(it->second, &chunk, a.Word(3));
        }
        if (sel) {
            g_mem.Write32(sel, off, chunk.ckid);
            g_mem.Write32(sel, (uint16_t)(off + 4), chunk.cksize);
            g_mem.Write32(sel, (uint16_t)(off + 8), chunk.fccType);
            g_mem.Write32(sel, (uint16_t)(off + 12), chunk.dwDataOffset);
            g_mem.Write32(sel, (uint16_t)(off + 16), chunk.dwFlags);
        }
        out = r;
        return true;
    }
    if (name == "timeGetDevCaps" || name == "timeGetSystemTime") {
        ApiArgs a({4, 2});
        uint16_t sel, off; a.FarPtr(0, sel, off);
        if (name == "timeGetDevCaps") {
            TIMECAPS caps{};
            MMRESULT r = timeGetDevCaps(&caps, sizeof(caps));
            if (sel && r == MMSYSERR_NOERROR) {
                g_mem.Write16(sel, off, (uint16_t)caps.wPeriodMin);
                g_mem.Write16(sel, (uint16_t)(off + 2),
                              (uint16_t)caps.wPeriodMax);
            }
            out = r;
        } else {
            MMTIME mt{}; mt.wType = TIME_MS;
            MMRESULT r = timeGetSystemTime(&mt, sizeof(mt));
            if (sel) {
                g_mem.Write16(sel, off, (uint16_t)mt.wType);
                g_mem.Write32(sel, (uint16_t)(off + 2), mt.u.ms);
            }
            out = r;
        }
        return true;
    }
    if (name == "timeBeginPeriod" || name == "timeEndPeriod") {
        ApiArgs a({2});
        out = name == "timeBeginPeriod" ? timeBeginPeriod(a.Word(0))
                                        : timeEndPeriod(a.Word(0));
        return true;
    }
    if (name == "timeSetEvent" || name == "timeKillEvent") {
        if (name == "timeKillEvent") {
            ApiArgs a({2});
            out = timeKillEvent(a.Word(0));
            return true;
        }
        ApiArgs a({2, 2, 4, 4, 2});
        // guest callback 轉宿主 timer（以 SetTimer 近似一次性/週期）
        Logf("[MM] timeSetEvent delay=%u（宿主 timer 近似）\n", a.Word(0));
        UINT_PTR id = SetTimer(nullptr, 0, a.Word(0), nullptr);
        out = (uint32_t)id;
        return true;
    }
    // ================= SHELL / VER / LZEXPAND =================
    if (name == "ShellAbout") {
        ApiArgs a({2, 4, 4, 2});
        HWND h = HostHwnd(a.Word(0));
        std::wstring app = ToWide(a.Str(1));
        std::wstring other = ToWide(a.Str(2));
        HICON icon = g_icons.count(a.Word(3)) ? g_icons[a.Word(3)]
                                              : nullptr;
        out = ShellAboutW(h, app.c_str(),
                          other.empty() ? nullptr : other.c_str(), icon);
        return true;
    }
    if (name == "FindExecutable") {
        ApiArgs a({4, 4, 4});
        uint16_t sel, off; a.FarPtr(2, sel, off);
        std::wstring file = ToWide(GuestPath(a.Str(0)));
        std::wstring dir = ToWide(GuestPath(a.Str(1)));
        wchar_t result[MAX_PATH] = {};
        HINSTANCE inst = FindExecutableW(
            file.c_str(), dir.empty() ? nullptr : dir.c_str(), result);
        UINT_PTR r = (UINT_PTR)inst;
        if (r > 32) WriteGuestStr(sel, off, FromWide(result), MAX_PATH);
        out = r > 32 ? 0x1234 : (uint32_t)r;
        return true;
    }
    if (name == "ExtractAssociatedIcon") {
        ApiArgs a({2, 4, 4});
        uint16_t iSel, iOff; a.FarPtr(2, iSel, iOff);
        std::wstring path = ToWide(GuestPath(a.Str(1)));
        WORD iconIndex = iSel ? g_mem.Read16(iSel, iOff) : 0;
        HICON icon = ExtractAssociatedIconW(g_inst, path.data(),
                                            &iconIndex);
        if (iSel) g_mem.Write16(iSel, iOff, iconIndex);
        if (!icon) { out = 0; return true; }
        uint16_t g = g_nextHandle++;
        g_icons[g] = icon;
        out = g;
        return true;
    }
    if (name == "RegOpenKey" || name == "RegCreateKey") {
        ApiArgs a({2, 4, 4});
        uint16_t rSel, rOff; a.FarPtr(2, rSel, rOff);
        HKEY root = g_regKeys.count(a.Word(0))
                        ? g_regKeys[a.Word(0)]
                        : (a.Word(0) == 1 ? HKEY_CLASSES_ROOT
                           : a.Word(0) == 2 ? HKEY_CURRENT_USER
                                            : HKEY_LOCAL_MACHINE);
        std::wstring sub = ToWide(a.Str(1));
        HKEY key = nullptr;
        // 空子鍵 = root 本身（REGEDIT 開 HKEY_CLASSES_ROOT）
        LONG r = sub.empty() ? (key = root, ERROR_SUCCESS)
                 : name == "RegOpenKey"
                     ? RegOpenKeyExW(root, sub.c_str(), 0, KEY_READ, &key)
                     : RegCreateKeyExW(root, sub.c_str(), 0, nullptr, 0,
                                       KEY_ALL_ACCESS, nullptr, &key,
                                       nullptr);
        Logf("[REG] %s root=%u sub=%s -> %ld\n", name.c_str(),
             a.Word(0), a.Str(1).c_str(), r);
        if (r == ERROR_SUCCESS && key) {
            uint16_t g = g_nextHandle++;
            g_regKeys[g] = key;
            if (rSel) g_mem.Write16(rSel, rOff, g);
        }
        out = r;
        return true;
    }
    if (name == "RegCloseKey") {
        ApiArgs a({2});
        auto it = g_regKeys.find(a.Word(0));
        if (it == g_regKeys.end()) { out = ERROR_INVALID_HANDLE; return true; }
        LONG r = RegCloseKey(it->second);
        g_regKeys.erase(it);
        out = r;
        return true;
    }
    if (name == "RegQueryValue") {
        ApiArgs a({2, 4, 4, 4});
        HKEY root = g_regKeys.count(a.Word(0))
                        ? g_regKeys[a.Word(0)] : HKEY_CLASSES_ROOT;
        uint16_t vSel, vOff, cSel, cOff;
        a.FarPtr(2, vSel, vOff);
        a.FarPtr(3, cSel, cOff);
        DWORD cb = cSel ? g_mem.Read32(cSel, cOff) : 0;
        std::vector<char> buf(cb ? cb : 256);
        DWORD type = 0;
        DWORD size = (DWORD)buf.size();
        LONG r = RegQueryValueExA(root, a.Str(1).c_str(), nullptr, &type,
                                  (LPBYTE)buf.data(), &size);
        if (r == ERROR_SUCCESS && vSel && cb) {
            int n = std::min<int>((int)size, (int)cb);
            for (int i = 0; i < n; ++i)
                g_mem.Write8(vSel, (uint16_t)(vOff + i), (uint8_t)buf[i]);
        }
        if (cSel) g_mem.Write32(cSel, cOff, size);
        Logf("[REG] RegQueryValue sub=%s cb=%lu -> %ld size=%lu\n",
             a.Str(1).c_str(), cb, r, size);
        out = r;
        return true;
    }
    if (name == "RegSetValue") {
        ApiArgs a({2, 4, 4, 4, 4});
        HKEY root = g_regKeys.count(a.Word(0))
                        ? g_regKeys[a.Word(0)] : HKEY_CLASSES_ROOT;
        uint16_t dSel, dOff; a.FarPtr(3, dSel, dOff);
        DWORD cb = a.Dword(4);
        std::vector<uint8_t> data(std::min<DWORD>(cb, 0x10000));
        for (size_t i = 0; i < data.size(); ++i)
            data[i] = g_mem.Read8(dSel, (uint16_t)(dOff + i));
        out = RegSetValueExA(root, a.Str(1).c_str(), 0, a.Dword(2),
                             data.data(), (DWORD)data.size());
        return true;
    }
    if (name == "RegDeleteKey") {
        ApiArgs a({2, 4});
        HKEY root = g_regKeys.count(a.Word(0))
                        ? g_regKeys[a.Word(0)] : HKEY_CLASSES_ROOT;
        out = RegDeleteKeyW(root, ToWide(a.Str(1)).c_str());
        return true;
    }
    if (name == "RegEnumKey") {
        ApiArgs a({2, 4, 4, 4});
        HKEY root = g_regKeys.count(a.Word(0))
                        ? g_regKeys[a.Word(0)] : HKEY_CLASSES_ROOT;
        uint16_t nSel, nOff; a.FarPtr(2, nSel, nOff);
        wchar_t buf[256] = {};
        DWORD size = 256;
        // 跳過空名鍵（Wine HKCR 首鍵為空名，Win3.1 REG.DAT 無；
        // REGEDIT 誤判錯誤框，第二十輪）
        LONG r = ERROR_NO_MORE_ITEMS;
        DWORD want = a.Dword(1), seen = 0;
        for (DWORD idx = 0; idx < 4096; ++idx) {
            size = 256; buf[0] = 0;
            r = RegEnumKeyExW(root, idx, buf, &size, nullptr,
                              nullptr, nullptr, nullptr);
            if (r != ERROR_SUCCESS) break;
            if (buf[0] == 0) continue;
            if (seen++ == want) break;
            r = ERROR_NO_MORE_ITEMS;
        }
        if (r == ERROR_SUCCESS)
            WriteGuestStr(nSel, nOff, FromWide(buf),
                          (int)std::min<DWORD>(a.Dword(3), 256));
        Logf("[REG] RegEnumKey idx=%lu cb=%lu -> %ld %ls\n",
             a.Dword(1), a.Dword(3), r, buf);
        out = r;
        return true;
    }
    if (name == "GetFileVersionInfoSize") {
        ApiArgs a({4, 4});
        uint16_t sel, off; a.FarPtr(1, sel, off);
        DWORD handle = 0;
        std::wstring path = ToWide(GuestPath(a.Str(0)));
        DWORD size = GetFileVersionInfoSizeW(path.c_str(), &handle);
        if (sel) g_mem.Write32(sel, off, handle);
        out = size;
        return true;
    }
    if (name == "GetFileVersionInfo") {
        ApiArgs a({4, 4, 4, 4});
        uint16_t sel, off; a.FarPtr(3, sel, off);
        std::wstring path = ToWide(GuestPath(a.Str(0)));
        DWORD size = std::min<DWORD>(a.Dword(2), 0x10000);
        std::vector<uint8_t> buf(size);
        BOOL r = GetFileVersionInfoW(path.c_str(), a.Dword(1), size,
                                     buf.data());
        if (r && sel)
            for (DWORD i = 0; i < size; ++i)
                g_mem.Write8(sel, (uint16_t)(off + i), buf[i]);
        out = r;
        return true;
    }
    if (name == "VerQueryValue") {
        ApiArgs a({4, 4, 4, 4});
        uint16_t bSel, bOff, sSel, sOff, bufSel, bufOff, lSel, lOff;
        a.FarPtr(0, bSel, bOff);
        a.FarPtr(1, sSel, sOff);
        a.FarPtr(2, bufSel, bufOff);
        a.FarPtr(3, lSel, lOff);
        // guest 版本區塊複製到宿主緩衝再查詢（區塊大小未知，取 64K 上限）
        size_t avail = g_mem.Size(bSel) > bOff ? g_mem.Size(bSel) - bOff : 0;
        size_t len = std::min<size_t>(avail, 0x10000);
        std::vector<uint8_t> block(len);
        for (size_t i = 0; i < len; ++i)
            block[i] = g_mem.Read8(bSel, (uint16_t)(bOff + i));
        std::wstring sub = ToWide(g_mem.ReadStr(sSel, sOff));
        LPVOID value = nullptr;
        UINT valueLen = 0;
        BOOL r = VerQueryValueW(block.data(), sub.c_str(), &value,
                                &valueLen);
        if (r && value) {
            size_t offset = (uint8_t*)value - block.data();
            if (bufSel) {
                g_mem.Write16(bufSel, bufOff,
                              (uint16_t)(bOff + offset));
                g_mem.Write16(bufSel, (uint16_t)(bufOff + 2), bSel);
            }
            if (lSel) g_mem.Write16(lSel, lOff, (uint16_t)valueLen);
        }
        out = r;
        return true;
    }
    if (name == "VerLanguageName") {
        ApiArgs a({2, 4, 2});
        uint16_t sel, off; a.FarPtr(1, sel, off);
        wchar_t buf[128] = {};
        DWORD n = VerLanguageNameW(a.Word(0), buf, 128);
        if (n) WriteGuestStr(sel, off, FromWide(buf), a.Word(2));
        out = n;
        return true;
    }
    if (name == "VerFindFile") {
        ApiArgs a({2, 4, 4, 4, 4, 4, 4, 4});
        uint16_t cSel, cOff, clSel, clOff, dSel, dOff, dlSel, dlOff;
        a.FarPtr(4, cSel, cOff);
        a.FarPtr(5, clSel, clOff);
        a.FarPtr(6, dSel, dOff);
        a.FarPtr(7, dlSel, dlOff);
        wchar_t curDir[MAX_PATH] = {}, destDir[MAX_PATH] = {};
        UINT curLen = MAX_PATH, destLen = MAX_PATH;
        std::wstring file = ToWide(a.Str(1));
        std::wstring winDir = ToWide(GuestPath(a.Str(2)));
        std::wstring appDir = ToWide(GuestPath(a.Str(3)));
        DWORD r = VerFindFileW(a.Word(0), file.data(),
                               winDir.empty() ? nullptr : winDir.data(),
                               appDir.empty() ? nullptr : appDir.data(),
                               curDir, &curLen, destDir, &destLen);
        WriteGuestStr(cSel, cOff, FromWide(curDir), MAX_PATH);
        WriteGuestStr(dSel, dOff, FromWide(destDir), MAX_PATH);
        if (clSel) g_mem.Write16(clSel, clOff, (uint16_t)curLen);
        if (dlSel) g_mem.Write16(dlSel, dlOff, (uint16_t)destLen);
        out = r;
        return true;
    }
    if (name == "VerInstallFile") {
        ApiArgs a({2, 4, 4, 4, 4, 4, 4, 4});
        uint16_t tSel, tOff, tlSel, tlOff;
        a.FarPtr(6, tSel, tOff);
        a.FarPtr(7, tlSel, tlOff);
        wchar_t tmpFile[MAX_PATH] = {};
        UINT tmpLen = MAX_PATH;
        std::wstring src = ToWide(a.Str(1)), dst = ToWide(a.Str(2));
        std::wstring srcDir = ToWide(GuestPath(a.Str(3)));
        std::wstring dstDir = ToWide(GuestPath(a.Str(4)));
        std::wstring curDir = ToWide(GuestPath(a.Str(5)));
        DWORD r = VerInstallFileW(a.Word(0), src.data(), dst.data(),
                                  srcDir.data(), dstDir.data(),
                                  curDir.data(), tmpFile, &tmpLen);
        WriteGuestStr(tSel, tOff, FromWide(tmpFile), MAX_PATH);
        if (tlSel) g_mem.Write16(tlSel, tlOff, (uint16_t)tmpLen);
        out = r;
        return true;
    }
    // LZEXPAND：支援未壓縮檔直通與 LZ77 壓縮檔（SZDD 格式）解壓
    if (name == "LZStart" || name == "LZDone") { out = 0; return true; }
    if (name == "LZInit") {
        ApiArgs a({2});
        out = g_files.count(a.Word(0)) ? a.Word(0) : 0xFFFF;
        return true;
    }
    if (name == "LZOpenFile") {
        ApiArgs a({4, 4, 2});
        std::string path = GuestPath(a.Str(0));
        uint16_t style = a.Word(2);
        FILE* f = fopen(path.c_str(), (style & 0x1000) ? "wb" : "rb");
        if (!f) { out = 0xFFFF; return true; }
        uint16_t fh = GuestFile(f);
        uint16_t g = g_nextHandle++;
        g_lzFiles[g] = fh;
        g_lzPos[g] = 0;
        // 讀入並判斷 SZDD 壓縮
        if (!(style & 0x1000)) {
            std::vector<uint8_t> raw;
            int ch;
            while ((ch = fgetc(f)) != EOF) raw.push_back((uint8_t)ch);
            rewind(f);
            if (raw.size() > 14 && memcmp(raw.data(), "SZDD", 4) == 0) {
                // SZDD header: 8 bytes magic+mode, last char, 4 bytes size
                uint32_t origSize = raw[10] | (raw[11] << 8) |
                                    (raw[12] << 16) |
                                    ((uint32_t)raw[13] << 24);
                std::vector<uint8_t> outData;
                outData.reserve(origSize);
                size_t p = 14;
                uint8_t window[4096] = {};
                int wpos = 4096 - 16;
                while (p < raw.size() && outData.size() < origSize) {
                    uint8_t flags = raw[p++];
                    for (int bit = 0; bit < 8 && p < raw.size() &&
                                    outData.size() < origSize; ++bit) {
                        if (flags & (1 << bit)) {
                            uint8_t byte = raw[p++];
                            outData.push_back(byte);
                            window[wpos++ & 4095] = byte;
                        } else {
                            if (p + 1 >= raw.size()) break;
                            int pos = raw[p] | ((raw[p + 1] & 0xF0) << 4);
                            int len = (raw[p + 1] & 0x0F) + 3;
                            p += 2;
                            for (int i = 0; i < len; ++i) {
                                uint8_t byte = window[(pos + i) & 4095];
                                outData.push_back(byte);
                                window[wpos++ & 4095] = byte;
                            }
                        }
                    }
                }
                g_lzData[g] = outData;
                Logf("[LZ] %s SZDD 解壓 %u -> %u bytes\n", path.c_str(),
                     (unsigned)raw.size(), (unsigned)outData.size());
            } else {
                g_lzData[g] = raw;
            }
        }
        out = g;
        return true;
    }
    if (name == "LZRead") {
        ApiArgs a({2, 4, 2});
        auto it = g_lzData.find(a.Word(0));
        if (it == g_lzData.end()) { out = 0xFFFF; return true; }
        uint16_t sel, off; a.FarPtr(1, sel, off);
        size_t& pos = g_lzPos[a.Word(0)];
        int n = 0;
        while (n < a.Word(2) && pos < it->second.size()) {
            g_mem.Write8(sel, (uint16_t)(off + n), it->second[pos++]);
            ++n;
        }
        out = n;
        return true;
    }
    if (name == "LZSeek") {
        ApiArgs a({2, 4, 2});
        auto it = g_lzData.find(a.Word(0));
        if (it == g_lzData.end()) { out = 0xFFFFFFFF; return true; }
        long base = a.Word(2) == 1 ? (long)g_lzPos[a.Word(0)]
                    : a.Word(2) == 2 ? (long)it->second.size() : 0;
        long pos = base + (long)(int32_t)a.Dword(1);
        if (pos < 0) pos = 0;
        if (pos > (long)it->second.size()) pos = (long)it->second.size();
        g_lzPos[a.Word(0)] = pos;
        out = pos;
        return true;
    }
    if (name == "LZCopy") {
        ApiArgs a({2, 2});
        auto src = g_lzData.find(a.Word(0));
        auto dstFile = g_files.find(g_lzFiles[a.Word(1)]);
        if (src == g_lzData.end() || dstFile == g_files.end()) {
            out = 0xFFFFFFFF;
            return true;
        }
        fwrite(src->second.data(), 1, src->second.size(), dstFile->second);
        fflush(dstFile->second);
        out = (uint32_t)src->second.size();
        return true;
    }
    if (name == "LZClose") {
        ApiArgs a({2});
        auto it = g_lzFiles.find(a.Word(0));
        if (it != g_lzFiles.end()) {
            auto fit = g_files.find(it->second);
            if (fit != g_files.end()) {
                fclose(fit->second);
                g_files.erase(fit);
            }
            g_lzFiles.erase(it);
        }
        g_lzData.erase(a.Word(0));
        g_lzPos.erase(a.Word(0));
        out = 0;
        return true;
    }
    if (name == "GetExpandedName") {
        ApiArgs a({4, 4});
        uint16_t sel, off; a.FarPtr(1, sel, off);
        std::string src = a.Str(0);
        // 壓縮檔名最後字元 '_' 還原為原副檔名尾字（近似：去底線）
        std::string dst = src;
        if (!dst.empty() && dst.back() == '_') dst.pop_back();
        WriteGuestStr(sel, off, dst, MAX_PATH);
        out = 1;
        return true;
    }
    return false;
}


// ---------------------------------------------------------------------------
// 第八輪 API 分派（大輪次）：ordinal 對照校正 + OLE 基本 + WinSock +
// TOOLHELP + USER/GDI/KERNEL(Win32s 子集) 批次補強。
// DispatchApi 先呼叫 DispatchApi8，handled=true 時採用 out。
// 參數大小同步登錄於 ApiParamBytes 第八輪區段（清 stack 用，必須一致）。
// Win32s 式 API（CreateFile/ReadFile/HeapAlloc/VirtualAlloc 等）為
// Win32s 相容子集：guest 以 Pascal 慣例呼叫、handle 為 16 位元 guest handle，
// 結構欄位以 16 位元 guest 佈局轉換（見 README 第八輪）。
// ---------------------------------------------------------------------------
static DWORD g_lastError8 = 0;
static int g_oleInitCount = 0;
static int g_coInitCount = 0;
static std::map<uint16_t, HANDLE> g_win32Handles;  // guest handle -> HANDLE
static std::map<uint16_t, std::string> g_win32HandleKind;
static uint16_t GuestWin32Handle(HANDLE h, const char* kind) {
    if (!h || h == INVALID_HANDLE_VALUE) return 0xFFFF;
    uint16_t g = g_nextHandle++;
    g_win32Handles[g] = h;
    g_win32HandleKind[g] = kind;
    return g;
}
static HANDLE HostWin32Handle(uint16_t g) {
    auto it = g_win32Handles.find(g);
    return it == g_win32Handles.end() ? nullptr : it->second;
}
// guest 緩衝 <-> 宿主緩衝（far ptr 讀寫，跨 64K 截斷）
static void GuestReadBytes(uint16_t sel, uint16_t off, void* dst, size_t n) {
    uint8_t* d = (uint8_t*)dst;
    for (size_t i = 0; i < n; ++i)
        d[i] = g_mem.Read8(sel, (uint16_t)(off + i));
}
static void GuestWriteBytes(uint16_t sel, uint16_t off, const void* src,
                            size_t n) {
    const uint8_t* s = (const uint8_t*)src;
    for (size_t i = 0; i < n; ++i)
        g_mem.Write8(sel, (uint16_t)(off + i), s[i]);
}
static void WriteGuestDword(uint16_t sel, uint16_t off, uint32_t v) {
    if (sel) g_mem.Write32(sel, off, v);
}
static uint32_t ReadGuestDword(uint16_t sel, uint16_t off) {
    return sel ? g_mem.Read32(sel, off) : 0;
}
// SYSTEMTIME guest 佈局：8 個 WORD（年/月/星期/日/時/分/秒/毫秒）同宿主
static void WriteGuestSystemTime(uint16_t sel, uint16_t off,
                                 const SYSTEMTIME& st) {
    const WORD f[8] = {st.wYear, st.wMonth, st.wDayOfWeek, st.wDay,
                       st.wHour, st.wMinute, st.wSecond, st.wMilliseconds};
    for (int i = 0; i < 8; ++i)
        g_mem.Write16(sel, (uint16_t)(off + i * 2), f[i]);
}
static SYSTEMTIME ReadGuestSystemTime(uint16_t sel, uint16_t off) {
    SYSTEMTIME st{};
    WORD* f = &st.wYear;
    for (int i = 0; i < 8; ++i)
        f[i] = g_mem.Read16(sel, (uint16_t)(off + i * 2));
    return st;
}
// FILETIME guest 佈局：2 個 DWORD 同宿主
static FILETIME ReadGuestFileTime(uint16_t sel, uint16_t off) {
    FILETIME ft;
    ft.dwLowDateTime = ReadGuestDword(sel, off);
    ft.dwHighDateTime = ReadGuestDword(sel, (uint16_t)(off + 4));
    return ft;
}
static void WriteGuestFileTime(uint16_t sel, uint16_t off,
                               const FILETIME& ft) {
    WriteGuestDword(sel, off, ft.dwLowDateTime);
    WriteGuestDword(sel, (uint16_t)(off + 4), ft.dwHighDateTime);
}
// 路徑：guest Big5 -> 宿主寬字元（斜線轉換同 GuestPath）
static std::wstring GuestWidePath(const std::string& p) {
    return ToWide(GuestPath(p));
}
static bool DispatchApi8(const std::string& name, const Import& im,
                         uint32_t& out);
static bool DispatchApi8Kernel(const std::string& name, const Import& im,
                               uint32_t& out);
static bool DispatchApi8Ole(const std::string& name, const Import& im,
                            uint32_t& out);
static bool DispatchApi8SockTool(const std::string& name, const Import& im,
                                 uint32_t& out);
static bool DispatchApi8(const std::string& name, const Import& im,
                         uint32_t& out) {
    // ================= USER（第八輪） =================
    if (name == "GetWindowModuleFileName") {
        ApiArgs a({2, 4, 2});
        uint16_t sel, off; a.FarPtr(1, sel, off);
        std::string p = g_ne.path;
        int n = WriteGuestStr(sel, off, p, a.Word(2));
        out = n;
        return true;
    }
    if (name == "GetShellWindow") {
        HWND shell = GetShellWindow();
        if (!shell && !g_childToFrame.empty())
            shell = g_childToFrame.begin()->first;
        out = GuestHwnd(shell);
        return true;
    }
    if (name == "SwitchToThisWindow") {
        ApiArgs a({2, 2});
        HWND h = HostHwnd(a.Word(0));
        if (h) {
            auto fit = g_childToFrame.find(h);
            HWND target = fit != g_childToFrame.end() ? fit->second : h;
            if (IsIconic(target)) ShowWindow(target, SW_RESTORE);
            SetForegroundWindow(target);
            BringWindowToTop(target);
        }
        out = 0;
        return true;
    }
    if (name == "LockSetForegroundWindow") {
        ApiArgs a({2});
        out = LockSetForegroundWindow(a.Word(0));
        return true;
    }
    if (name == "AttachThreadInput") {
        ApiArgs a({4, 4, 2});
        out = AttachThreadInput(a.Dword(0), a.Dword(1), a.Word(2));
        return true;
    }
    if (name == "GetGUIThreadInfo") {
        ApiArgs a({4, 4});
        uint16_t sel, off; a.FarPtr(1, sel, off);
        GUITHREADINFO gti{};
        gti.cbSize = sizeof(gti);
        BOOL ok = GetGUIThreadInfo(a.Dword(0), &gti);
        if (ok && sel) {
            // guest GUITHREADINFO16 近似佈局：cbSize,flags,hwndActive,
            // hwndFocus,hwndCapture,hwndMenuOwner,hwndMoveSize,hwndCaret,
            // rcCaret(4 WORD)
            g_mem.Write32(sel, off, 4 + 4 + 6 * 2 + 8);
            g_mem.Write32(sel, (uint16_t)(off + 4), gti.flags);
            HWND hs[6] = {gti.hwndActive, gti.hwndFocus, gti.hwndCapture,
                          gti.hwndMenuOwner, gti.hwndMoveSize, gti.hwndCaret};
            for (int i = 0; i < 6; ++i)
                g_mem.Write16(sel, (uint16_t)(off + 8 + i * 2),
                              GuestHwnd(hs[i]));
            WriteGuestRect(sel, (uint16_t)(off + 20), gti.rcCaret);
        }
        out = ok;
        return true;
    }
    if (name == "TrackMouseEvent") {
        ApiArgs a({4});
        uint16_t sel, off; a.FarPtr(0, sel, off);
        // TRACKMOUSEEVENT16: cbSize(dword), dwFlags(dword), hwndTrack(word),
        // dwHoverTime(dword)
        TRACKMOUSEEVENT tme{};
        tme.cbSize = sizeof(tme);
        tme.dwFlags = ReadGuestDword(sel, (uint16_t)(off + 4));
        tme.hwndTrack = HostHwnd(g_mem.Read16(sel, (uint16_t)(off + 8)));
        tme.dwHoverTime = ReadGuestDword(sel, (uint16_t)(off + 10));
        out = tme.hwndTrack ? TrackMouseEvent(&tme) : 0;
        return true;
    }
    if (name == "GetScrollInfo" || name == "SetScrollInfo") {
        ApiArgs a(name == "GetScrollInfo" ? std::vector<int>{2, 2, 4}
                                          : std::vector<int>{2, 2, 4, 2});
        HWND h = HostHwnd(a.Word(0));
        uint16_t sel, off; a.FarPtr(2, sel, off);
        // SCROLLINFO16: cbSize(dword) fMask(dword) nMin nMax nPage(dword)
        // nPos nTrackPos（皆 32 位元欄位，guest 近似佈局）
        SCROLLINFO si{};
        si.cbSize = sizeof(si);
        si.fMask = ReadGuestDword(sel, (uint16_t)(off + 4));
        if (name == "SetScrollInfo") {
            si.nMin = (int)ReadGuestDword(sel, (uint16_t)(off + 8));
            si.nMax = (int)ReadGuestDword(sel, (uint16_t)(off + 12));
            si.nPage = ReadGuestDword(sel, (uint16_t)(off + 16));
            si.nPos = (int)ReadGuestDword(sel, (uint16_t)(off + 20));
            out = h ? SetScrollInfo(h, (int16_t)a.Word(1), &si, a.Word(3))
                    : 0;
        } else {
            BOOL ok = h && GetScrollInfo(h, (int16_t)a.Word(1), &si);
            if (ok && sel) {
                WriteGuestDword(sel, (uint16_t)(off + 8), (uint32_t)si.nMin);
                WriteGuestDword(sel, (uint16_t)(off + 12), (uint32_t)si.nMax);
                WriteGuestDword(sel, (uint16_t)(off + 16), si.nPage);
                WriteGuestDword(sel, (uint16_t)(off + 20), (uint32_t)si.nPos);
                WriteGuestDword(sel, (uint16_t)(off + 24),
                                (uint32_t)si.nTrackPos);
            }
            out = ok;
        }
        return true;
    }
    if (name == "GetMenuDefaultItem" || name == "SetMenuDefaultItem") {
        ApiArgs a({2, 2, 2});
        auto it = g_menus.find(a.Word(0));
        if (it == g_menus.end()) { out = 0xFFFFFFFF; return true; }
        if (name == "SetMenuDefaultItem") {
            it->second.defaultId = (int16_t)a.Word(1);
            out = 1;
        } else {
            out = it->second.defaultId < 0 ? 0xFFFFFFFF
                                           : (uint32_t)it->second.defaultId;
        }
        return true;
    }
    if (name == "GetMenuItemInfo" || name == "SetMenuItemInfo" ||
        name == "InsertMenuItem") {
        ApiArgs a({2, 2, 2, 4});
        uint16_t sel, off; a.FarPtr(3, sel, off);
        // MENUITEMINFO16 近似佈局：cbSize(d) fMask(d) fType(d) fState(d)
        // wID(d) hSubMenu(w) hbmpChecked(w) hbmpUnchecked(w) dwItemData(d)
        // dwTypeData(far) cch(d) hbmpItem(w)
        auto& items = g_menus[a.Word(0)].items;
        bool byPos = a.Word(2) != 0;
        int idx = -1;
        for (int i = 0; i < (int)items.size(); ++i) {
            if (byPos ? i == (int)a.Word(1) : items[i].id == a.Word(1)) {
                idx = i;
                break;
            }
        }
        if (name == "InsertMenuItem") {
            GuestMenuItem item;
            item.flags = (uint16_t)ReadGuestDword(sel, (uint16_t)(off + 8));
            item.id = (uint16_t)ReadGuestDword(sel, (uint16_t)(off + 20));
            uint16_t tSel = g_mem.Read16(sel, (uint16_t)(off + 38));
            uint16_t tOff = g_mem.Read16(sel, (uint16_t)(off + 36));
            if (tSel) item.text = ToWide(g_mem.ReadStr(tSel, tOff));
            int pos = byPos ? std::min<int>(a.Word(1), (int)items.size())
                            : (int)items.size();
            items.insert(items.begin() + pos, item);
            out = 1;
            return true;
        }
        if (idx < 0) { out = 0; return true; }
        auto& item = items[idx];
        if (name == "GetMenuItemInfo") {
            if (sel) {
                WriteGuestDword(sel, (uint16_t)(off + 8),
                                item.flags & MF_SEPARATOR ? 0x800 : 0);
                WriteGuestDword(sel, (uint16_t)(off + 12),
                                item.flags & (MF_CHECKED | MF_GRAYED |
                                              MF_DISABLED | MF_HILITE));
                WriteGuestDword(sel, (uint16_t)(off + 16), item.id);
                g_mem.Write16(sel, (uint16_t)(off + 20), item.submenu);
                uint16_t tSel = g_mem.Read16(sel, (uint16_t)(off + 38));
                uint16_t tOff = g_mem.Read16(sel, (uint16_t)(off + 36));
                uint32_t cch = ReadGuestDword(sel, (uint16_t)(off + 40));
                std::string text = FromWide(item.text);
                if (tSel && cch)
                    WriteGuestStr(tSel, tOff, text, (int)cch);
                WriteGuestDword(sel, (uint16_t)(off + 40),
                                (uint32_t)text.size());
            }
            out = 1;
        } else {
            item.flags = (uint16_t)((item.flags &
                                     ~(MF_CHECKED | MF_GRAYED | MF_DISABLED |
                                       MF_HILITE)) |
                                    (ReadGuestDword(sel, (uint16_t)(off + 12)) &
                                     (MF_CHECKED | MF_GRAYED | MF_DISABLED |
                                      MF_HILITE)));
            uint16_t tSel = g_mem.Read16(sel, (uint16_t)(off + 38));
            uint16_t tOff = g_mem.Read16(sel, (uint16_t)(off + 36));
            if (tSel) item.text = ToWide(g_mem.ReadStr(tSel, tOff));
            out = 1;
        }
        return true;
    }
    if (name == "CheckMenuRadioItem") {
        ApiArgs a({2, 2, 2, 2, 2});
        auto it = g_menus.find(a.Word(0));
        if (it == g_menus.end()) { out = 0; return true; }
        for (auto& item : it->second.items) {
            bool inRange = a.Word(4)
                               ? false
                               : (item.id >= a.Word(1) && item.id <= a.Word(2));
            if (inRange) {
                if (item.id == a.Word(3)) item.flags |= MF_CHECKED;
                else item.flags &= ~MF_CHECKED;
            }
        }
        if (a.Word(4)) {  // MF_BYPOSITION
            for (int i = a.Word(1);
                 i <= (int)a.Word(2) && i < (int)it->second.items.size();
                 ++i) {
                if (i == (int)a.Word(3))
                    it->second.items[i].flags |= MF_CHECKED;
                else
                    it->second.items[i].flags &= ~MF_CHECKED;
            }
        }
        out = 1;
        return true;
    }
    if (name == "MenuItemFromPoint") {
        ApiArgs a({2, 2, 4});
        // guest 選單列自繪，座標命中近似：回傳 -1（無命中）明標
        (void)a;
        out = 0xFFFFFFFF;
        return true;
    }
    if (name == "EndMenu") { out = EndMenu(); return true; }
    if (name == "GetMenuContextHelpId" || name == "SetMenuContextHelpId") {
        ApiArgs a(name == "GetMenuContextHelpId" ? std::vector<int>{2}
                                                 : std::vector<int>{2, 4});
        auto it = g_menus.find(a.Word(0));
        if (it == g_menus.end()) { out = 0; return true; }
        if (name == "SetMenuContextHelpId") {
            it->second.helpId = a.Dword(1);
            out = 1;
        } else out = it->second.helpId;
        return true;
    }
    if (name == "GetWindowContextHelpId" ||
        name == "SetWindowContextHelpId") {
        ApiArgs a(name == "GetWindowContextHelpId" ? std::vector<int>{2}
                                                   : std::vector<int>{2, 4});
        static std::map<uint16_t, uint32_t> helpIds;
        if (name == "SetWindowContextHelpId") {
            helpIds[a.Word(0)] = a.Dword(1);
            out = 1;
        } else {
            auto it = helpIds.find(a.Word(0));
            out = it == helpIds.end() ? 0 : it->second;
        }
        return true;
    }
    if (name == "GetWindowThreadProcessId") {
        ApiArgs a({2, 4});
        HWND h = HostHwnd(a.Word(0));
        DWORD pid = 0;
        DWORD tid = h ? GetWindowThreadProcessId(h, &pid) : 0;
        uint16_t sel, off; a.FarPtr(1, sel, off);
        WriteGuestDword(sel, off, pid);
        out = tid;
        return true;
    }
    if (name == "IsHungAppWindow") {
        ApiArgs a({2});
        HWND h = HostHwnd(a.Word(0));
        out = h ? IsHungAppWindow(h) : 0;
        return true;
    }
    if (name == "ChildWindowFromPointEx" ||
        name == "RealChildWindowFromPoint") {
        ApiArgs a(name == "ChildWindowFromPointEx"
                      ? std::vector<int>{2, 4, 2}
                      : std::vector<int>{2, 4});
        HWND h = HostHwnd(a.Word(0));
        POINT pt{(int16_t)(a.Dword(1) & 0xFFFF),
                 (int16_t)(a.Dword(1) >> 16)};
        HWND found = nullptr;
        if (h)
            found = name == "ChildWindowFromPointEx"
                        ? ChildWindowFromPointEx(h, pt, a.Word(2))
                        : RealChildWindowFromPoint(h, pt);
        out = GuestHwnd(found);
        return true;
    }
    if (name == "GetAncestor") {
        ApiArgs a({2, 2});
        HWND h = HostHwnd(a.Word(0));
        out = GuestHwnd(h ? GetAncestor(h, a.Word(1)) : nullptr);
        return true;
    }
    if (name == "GetWindowInfo") {
        ApiArgs a({2, 4});
        HWND h = HostHwnd(a.Word(0));
        uint16_t sel, off; a.FarPtr(1, sel, off);
        WINDOWINFO wi{};
        wi.cbSize = sizeof(wi);
        BOOL ok = h && GetWindowInfo(h, &wi);
        if (ok && sel) {
            // guest WINDOWINFO16 近似：cbSize(d) rcWindow rcClient(各 4 WORD)
            // dwStyle(d) dwExStyle(d) dwWindowStatus(d) cxWindowBorders(d)
            // cyWindowBorders(d) atomWindowType(w) wCreatorVersion(w)
            WriteGuestDword(sel, off, 4 + 16 + 20 + 4);
            WriteGuestRect(sel, (uint16_t)(off + 4), wi.rcWindow);
            WriteGuestRect(sel, (uint16_t)(off + 12), wi.rcClient);
            WriteGuestDword(sel, (uint16_t)(off + 20), wi.dwStyle);
            WriteGuestDword(sel, (uint16_t)(off + 24), wi.dwExStyle);
            WriteGuestDword(sel, (uint16_t)(off + 28), wi.dwWindowStatus);
            WriteGuestDword(sel, (uint16_t)(off + 32), wi.cxWindowBorders);
            WriteGuestDword(sel, (uint16_t)(off + 36), wi.cyWindowBorders);
            g_mem.Write16(sel, (uint16_t)(off + 40), wi.atomWindowType);
            g_mem.Write16(sel, (uint16_t)(off + 42), wi.wCreatorVersion);
        }
        out = ok;
        return true;
    }
    if (name == "BlockInput") {
        ApiArgs a({2});
        out = BlockInput(a.Word(0));
        return true;
    }
    if (name == "GetLastInputInfo") {
        ApiArgs a({4});
        uint16_t sel, off; a.FarPtr(0, sel, off);
        LASTINPUTINFO lii{};
        lii.cbSize = sizeof(lii);
        BOOL ok = GetLastInputInfo(&lii);
        if (ok && sel) {
            WriteGuestDword(sel, off, 8);
            WriteGuestDword(sel, (uint16_t)(off + 4), lii.dwTime);
        }
        out = ok;
        return true;
    }
    if (name == "DrawAnimatedRects") {
        ApiArgs a({2, 2, 4, 4});
        HWND h = HostHwnd(a.Word(0));
        uint16_t s1, o1, s2, o2;
        a.FarPtr(2, s1, o1);
        a.FarPtr(3, s2, o2);
        RECT from = ReadGuestRect(s1, o1), to = ReadGuestRect(s2, o2);
        out = DrawAnimatedRects(h, a.Word(1), &from, &to);
        return true;
    }
    if (name == "GetScrollBarInfo" || name == "GetTitleBarInfo" ||
        name == "GetComboBoxInfo" || name == "GetMenuBarInfo") {
        // 結構較大且 guest 佈局近似：回傳宿主查詢成功與否並寫 cbSize
        ApiArgs a(name == "GetMenuBarInfo" ? std::vector<int>{2, 4, 2, 4}
                                           : std::vector<int>{2, 4, 4});
        HWND h = HostHwnd(a.Word(0));
        uint16_t sel, off;
        a.FarPtr(name == "GetMenuBarInfo" ? 3 : 2, sel, off);
        BOOL ok = FALSE;
        if (h && name == "GetScrollBarInfo") {
            SCROLLBARINFO sbi{};
            sbi.cbSize = sizeof(sbi);
            ok = GetScrollBarInfo(h, (LONG)a.Dword(1), &sbi);
            if (ok && sel) {
                WriteGuestRect(sel, (uint16_t)(off + 4), sbi.rcScrollBar);
                WriteGuestDword(sel, (uint16_t)(off + 12),
                                (uint32_t)sbi.dxyLineButton);
                WriteGuestDword(sel, (uint16_t)(off + 16),
                                (uint32_t)sbi.xyThumbTop);
                WriteGuestDword(sel, (uint16_t)(off + 20),
                                (uint32_t)sbi.xyThumbBottom);
            }
        } else if (h && name == "GetTitleBarInfo") {
            TITLEBARINFO tbi{};
            tbi.cbSize = sizeof(tbi);
            ok = GetTitleBarInfo(h, &tbi);
            if (ok && sel)
                WriteGuestRect(sel, (uint16_t)(off + 4), tbi.rcTitleBar);
        } else if (h && name == "GetComboBoxInfo") {
            COMBOBOXINFO cbi{};
            cbi.cbSize = sizeof(cbi);
            ok = GetComboBoxInfo(h, &cbi);
            if (ok && sel) {
                WriteGuestRect(sel, (uint16_t)(off + 4), cbi.rcItem);
                WriteGuestRect(sel, (uint16_t)(off + 12), cbi.rcButton);
                g_mem.Write16(sel, (uint16_t)(off + 24),
                              GuestHwnd(cbi.hwndCombo));
                g_mem.Write16(sel, (uint16_t)(off + 26),
                              GuestHwnd(cbi.hwndItem));
                g_mem.Write16(sel, (uint16_t)(off + 28),
                              GuestHwnd(cbi.hwndList));
            }
        } else if (h && name == "GetMenuBarInfo") {
            MENUBARINFO mbi{};
            mbi.cbSize = sizeof(mbi);
            ok = GetMenuBarInfo(h, (LONG)a.Dword(1), (int16_t)a.Word(2),
                                &mbi);
            if (ok && sel)
                WriteGuestRect(sel, (uint16_t)(off + 4), mbi.rcBar);
        }
        out = ok;
        return true;
    }
    if (name == "GetListBoxInfo") {
        ApiArgs a({2});
        HWND h = HostHwnd(a.Word(0));
        out = h ? (uint32_t)GetListBoxInfo(h) : 0;
        return true;
    }
    // ================= GDI（第八輪） =================
    if (name == "GetDCEx") {
        ApiArgs a({2, 2, 4});
        HWND h = HostHwnd(a.Word(0));
        HRGN rgn = (HRGN)HostGdiObj(a.Word(1));
        HDC dc = GetDCEx(h, rgn, a.Dword(2));
        out = GuestHdc(dc);
        return true;
    }
    if (name == "GetObjectType") {
        ApiArgs a({2});
        HGDIOBJ obj = HostGdiObj(a.Word(0));
        if (!obj) {
            HDC dc = HostHdc(a.Word(0));
            out = dc ? GetObjectType(dc) : 0;
        } else out = GetObjectType(obj);
        return true;
    }
    if (name == "ExtCreatePen") {
        ApiArgs a({4, 2, 4, 2, 4});
        uint16_t sel, off; a.FarPtr(2, sel, off);
        LOGBRUSH lb{};
        lb.lbStyle = ReadGuestDword(sel, off);
        lb.lbColor = ReadGuestDword(sel, (uint16_t)(off + 4)) & 0xFFFFFF;
        lb.lbHatch = (LONG)ReadGuestDword(sel, (uint16_t)(off + 8));
        uint16_t dSel, dOff; a.FarPtr(4, dSel, dOff);
        std::vector<DWORD> dashes;
        for (int i = 0; i < a.Word(3) && i < 16; ++i)
            dashes.push_back(ReadGuestDword(dSel, (uint16_t)(dOff + i * 4)));
        out = GuestGdiObj(ExtCreatePen(a.Dword(0), a.Word(1), &lb,
                                       (DWORD)dashes.size(),
                                       dashes.empty() ? nullptr
                                                      : dashes.data()));
        return true;
    }
    if (name == "GetBrushOrgEx" || name == "SetBrushOrgEx") {
        ApiArgs a(name == "GetBrushOrgEx" ? std::vector<int>{2, 4}
                                          : std::vector<int>{2, 2, 2, 4});
        HDC dc = HostHdc(a.Word(0));
        uint16_t sel, off;
        a.FarPtr(name == "GetBrushOrgEx" ? 1 : 3, sel, off);
        POINT pt{};
        BOOL ok = FALSE;
        if (dc && name == "GetBrushOrgEx") ok = GetBrushOrgEx(dc, &pt);
        if (dc && name == "SetBrushOrgEx")
            ok = SetBrushOrgEx(dc, (int16_t)a.Word(1), (int16_t)a.Word(2),
                               &pt);
        if (sel) WriteGuestPoint(sel, off, pt.x, pt.y);
        out = ok;
        return true;
    }
    if (name == "CreateFontIndirectEx") {
        ApiArgs a({4});
        uint16_t sel, off; a.FarPtr(0, sel, off);
        // ENUMLOGFONTEXDV16 近似：開頭為 LOGFONT16
        LOGFONTW lf{};
        LogFont16ToWide(sel, off, lf);
        out = GuestGdiObj(CreateFontIndirectW(&lf));
        return true;
    }
    if (name == "AddFontMemResourceEx") {
        ApiArgs a({4, 4, 4, 4});
        uint16_t sel, off; a.FarPtr(0, sel, off);
        uint32_t size = std::min<uint32_t>(a.Dword(1), 0x10000);
        std::vector<uint8_t> font(size);
        GuestReadBytes(sel, off, font.data(), size);
        DWORD numFonts = 0;
        HANDLE h = AddFontMemResourceEx(font.data(), size, nullptr,
                                        &numFonts);
        uint16_t cSel, cOff; a.FarPtr(3, cSel, cOff);
        WriteGuestDword(cSel, cOff, numFonts);
        out = h ? GuestWin32Handle(h, "fontmem") : 0;
        return true;
    }
    if (name == "GetFontUnicodeRanges") {
        ApiArgs a({2, 4});
        HDC dc = HostHdc(a.Word(0));
        uint16_t sel, off; a.FarPtr(1, sel, off);
        DWORD need = dc ? GetFontUnicodeRanges(dc, nullptr) : 0;
        if (sel && need && need <= 0x8000) {
            std::vector<uint8_t> buf(need);
            GetFontUnicodeRanges(dc, (GLYPHSET*)buf.data());
            GuestWriteBytes(sel, off, buf.data(), need);
        }
        out = need;
        return true;
    }
    if (name == "GetGlyphOutline") {
        ApiArgs a({2, 2, 2, 4, 4, 4, 4});
        HDC dc = HostHdc(a.Word(0));
        uint16_t gmSel, gmOff, bufSel, bufOff, matSel, matOff;
        a.FarPtr(3, gmSel, gmOff);
        a.FarPtr(5, bufSel, bufOff);
        a.FarPtr(6, matSel, matOff);
        MAT2 mat{};
        if (matSel) {
            // FIXED 2.14 格式 guest 佈局與宿主相同（4 個 FIXED）
            GuestReadBytes(matSel, matOff, &mat, sizeof(mat));
        } else {
            mat.eM11.value = 1; mat.eM22.value = 1;
        }
        GLYPHMETRICS gm{};
        uint32_t bufSize = std::min<uint32_t>(a.Dword(4), 0x8000);
        std::vector<uint8_t> buf(bufSize);
        DWORD r = dc ? GetGlyphOutlineW(dc, a.Word(1), a.Word(2), &gm,
                                        bufSize, bufSize ? buf.data() : nullptr,
                                        &mat)
                     : GDI_ERROR;
        if (r != GDI_ERROR && gmSel) {
            g_mem.Write16(gmSel, gmOff, (uint16_t)gm.gmBlackBoxX);
            g_mem.Write16(gmSel, (uint16_t)(gmOff + 2),
                          (uint16_t)gm.gmBlackBoxY);
            WriteGuestPoint(gmSel, (uint16_t)(gmOff + 4),
                            gm.gmptGlyphOrigin.x, gm.gmptGlyphOrigin.y);
            g_mem.Write16(gmSel, (uint16_t)(gmOff + 8),
                          (uint16_t)gm.gmCellIncX);
            g_mem.Write16(gmSel, (uint16_t)(gmOff + 10),
                          (uint16_t)gm.gmCellIncY);
        }
        if (r != GDI_ERROR && bufSel && bufSize)
            GuestWriteBytes(bufSel, bufOff, buf.data(),
                            std::min<uint32_t>(r, bufSize));
        out = r;
        return true;
    }
    if (name == "GetTextCharset" || name == "GetTextCharsetInfo" ||
        name == "GetFontLanguageInfo") {
        ApiArgs a(name == "GetTextCharsetInfo" ? std::vector<int>{2, 4, 2}
                                               : std::vector<int>{2});
        HDC dc = HostHdc(a.Word(0));
        if (!dc) { out = 0; return true; }
        if (name == "GetTextCharset") out = GetTextCharset(dc);
        else if (name == "GetFontLanguageInfo")
            out = GetFontLanguageInfo(dc);
        else {
            uint16_t sel, off; a.FarPtr(1, sel, off);
            FONTSIGNATURE fs{};
            DWORD r = GetTextCharsetInfo(dc, &fs, a.Word(2));
            if (sel) GuestWriteBytes(sel, off, &fs, sizeof(fs));
            out = r;
        }
        return true;
    }
    if (name == "TranslateCharsetInfo") {
        ApiArgs a({4, 4, 4});
        uint16_t sSel, sOff, dSel, dOff;
        a.FarPtr(0, sSel, sOff);
        a.FarPtr(1, dSel, dOff);
        DWORD src = a.Dword(0);
        CHARSETINFO ci{};
        BOOL ok;
        if (a.Dword(2) == TCI_SRCCHARSET || a.Dword(2) == TCI_SRCCODEPAGE ||
            a.Dword(2) == TCI_SRCFONTSIG) {
            DWORD* pSrc = a.Dword(2) == TCI_SRCFONTSIG ? nullptr : &src;
            FONTSIGNATURE fs{};
            if (a.Dword(2) == TCI_SRCFONTSIG && sSel)
                GuestReadBytes(sSel, sOff, &fs, sizeof(fs));
            ok = TranslateCharsetInfo(
                a.Dword(2) == TCI_SRCFONTSIG ? (DWORD*)&fs : pSrc, &ci,
                a.Dword(2));
        } else ok = FALSE;
        if (ok && dSel) {
            WriteGuestDword(dSel, dOff, ci.ciCharset);
            WriteGuestDword(dSel, (uint16_t)(dOff + 4), ci.ciACP);
            GuestWriteBytes(dSel, (uint16_t)(dOff + 8), &ci.fs,
                            sizeof(ci.fs));
        }
        out = ok;
        return true;
    }
    if (name == "GetCharacterPlacement") {
        ApiArgs a({2, 4, 2, 2, 4, 4});
        HDC dc = HostHdc(a.Word(0));
        std::string s = a.Str(1);
        std::wstring w = ToWide(s);
        GCP_RESULTSW gcp{};
        gcp.lStructSize = sizeof(gcp);
        DWORD r = dc ? GetCharacterPlacementW(dc, w.c_str(),
                                              (int)w.size(), a.Word(3),
                                              &gcp, a.Dword(5))
                     : 0;
        uint16_t sel, off; a.FarPtr(4, sel, off);
        if (r && sel) {
            // guest GCP_RESULTS16 近似：lStructSize(d) lpOutString(far)
            // lpOrder(far) lpDx(far) lpCaretPos(far) lpClass(far)
            // lpGlyphs(far) nGlyphs(d) nMaxFit(d)
            WriteGuestDword(sel, off, 4 + 6 * 4 + 8);
            WriteGuestDword(sel, (uint16_t)(off + 28), gcp.nGlyphs);
            WriteGuestDword(sel, (uint16_t)(off + 32), gcp.nMaxFit);
        }
        out = r;
        return true;
    }
    if (name == "PolyTextOut") {
        ApiArgs a({2, 4, 2});
        HDC dc = HostHdc(a.Word(0));
        uint16_t sel, off; a.FarPtr(1, sel, off);
        BOOL ok = dc != nullptr;
        // POLYTEXT16: x(w) y(w) n(d) lpString(far) uiFlags(d) rcl(4w) pdx(far)
        for (int i = 0; i < a.Word(2) && ok; ++i) {
            uint16_t e = (uint16_t)(off + i * 26);
            int x = (int16_t)g_mem.Read16(sel, e);
            int y = (int16_t)g_mem.Read16(sel, (uint16_t)(e + 2));
            uint32_t n = ReadGuestDword(sel, (uint16_t)(e + 4));
            uint16_t tSel = g_mem.Read16(sel, (uint16_t)(e + 10));
            uint16_t tOff = g_mem.Read16(sel, (uint16_t)(e + 8));
            std::string s;
            for (uint32_t j = 0; j < n; ++j)
                s.push_back((char)g_mem.Read8(tSel, (uint16_t)(tOff + j)));
            std::wstring w = ToWide(s);
            ok = TextOutW(dc, x, y, w.c_str(), (int)w.size());
        }
        out = ok;
        return true;
    }
    if (name == "PolyPolyline") {
        ApiArgs a({2, 4, 4, 2});
        HDC dc = HostHdc(a.Word(0));
        uint16_t pSel, pOff, cSel, cOff;
        a.FarPtr(1, pSel, pOff);
        a.FarPtr(2, cSel, cOff);
        BOOL ok = dc != nullptr;
        int pointIdx = 0;
        for (int i = 0; i < a.Word(3) && ok; ++i) {
            uint32_t count = ReadGuestDword(cSel, (uint16_t)(cOff + i * 4));
            std::vector<POINT> pts;
            for (uint32_t j = 0; j < count; ++j, ++pointIdx)
                pts.push_back(
                    {(int16_t)g_mem.Read16(pSel, (uint16_t)(pOff + pointIdx * 4)),
                     (int16_t)g_mem.Read16(
                         pSel, (uint16_t)(pOff + pointIdx * 4 + 2))});
            if (!pts.empty()) ok = Polyline(dc, pts.data(), (int)pts.size());
        }
        out = ok;
        return true;
    }
    if (name == "AngleArc") {
        ApiArgs a({2, 2, 2, 4, 4, 4});
        HDC dc = HostHdc(a.Word(0));
        float start, sweep;
        uint32_t sb = a.Dword(4), sw = a.Dword(5);
        memcpy(&start, &sb, 4);
        memcpy(&sweep, &sw, 4);
        out = dc ? AngleArc(dc, (int16_t)a.Word(1), (int16_t)a.Word(2),
                            a.Dword(3), start, sweep)
                 : 0;
        return true;
    }
    if (name == "SetArcDirection" || name == "GetArcDirection") {
        ApiArgs a(name == "SetArcDirection" ? std::vector<int>{2, 2}
                                            : std::vector<int>{2});
        HDC dc = HostHdc(a.Word(0));
        out = !dc ? 0
                  : name == "SetArcDirection"
                        ? SetArcDirection(dc, (int16_t)a.Word(1))
                        : GetArcDirection(dc);
        return true;
    }
    if (name == "SetMiterLimit" || name == "GetMiterLimit") {
        ApiArgs a(name == "SetMiterLimit" ? std::vector<int>{2, 4, 4}
                                          : std::vector<int>{2, 4});
        HDC dc = HostHdc(a.Word(0));
        float oldLimit = 0;
        BOOL ok = FALSE;
        if (dc && name == "SetMiterLimit") {
            float limit;
            uint32_t bits = a.Dword(1);
            memcpy(&limit, &bits, 4);
            ok = SetMiterLimit(dc, limit, &oldLimit);
            uint16_t sel, off; a.FarPtr(2, sel, off);
            if (sel) {
                uint32_t ob;
                memcpy(&ob, &oldLimit, 4);
                WriteGuestDword(sel, off, ob);
            }
        } else if (dc) {
            ok = GetMiterLimit(dc, &oldLimit);
            uint16_t sel, off; a.FarPtr(1, sel, off);
            if (sel) {
                uint32_t ob;
                memcpy(&ob, &oldLimit, 4);
                WriteGuestDword(sel, off, ob);
            }
        }
        out = ok;
        return true;
    }
    if (name == "BeginPath" || name == "EndPath" || name == "StrokePath" ||
        name == "FillPath" || name == "StrokeAndFillPath" ||
        name == "FlattenPath" || name == "WidenPath" ||
        name == "AbortPath" || name == "CloseFigure" ||
        name == "PathToRegion") {
        ApiArgs a({2});
        HDC dc = HostHdc(a.Word(0));
        if (!dc) { out = 0; return true; }
        if (name == "BeginPath") out = BeginPath(dc);
        else if (name == "EndPath") out = EndPath(dc);
        else if (name == "StrokePath") out = StrokePath(dc);
        else if (name == "FillPath") out = FillPath(dc);
        else if (name == "StrokeAndFillPath") out = StrokeAndFillPath(dc);
        else if (name == "FlattenPath") out = FlattenPath(dc);
        else if (name == "WidenPath") out = WidenPath(dc);
        else if (name == "AbortPath") out = AbortPath(dc);
        else if (name == "CloseFigure") out = CloseFigure(dc);
        else out = GuestGdiObj(PathToRegion(dc));
        return true;
    }
    if (name == "SelectClipPath") {
        ApiArgs a({2, 2});
        HDC dc = HostHdc(a.Word(0));
        out = dc ? SelectClipPath(dc, (int16_t)a.Word(1)) : 0;
        return true;
    }
    if (name == "GetPath") {
        ApiArgs a({2, 4, 4, 2});
        HDC dc = HostHdc(a.Word(0));
        int count = (int16_t)a.Word(3);
        std::vector<POINT> pts(std::max(count, 0));
        std::vector<BYTE> types(std::max(count, 0));
        int r = dc ? GetPath(dc, count ? pts.data() : nullptr,
                             count ? types.data() : nullptr, count)
                   : -1;
        uint16_t pSel, pOff, tSel, tOff;
        a.FarPtr(1, pSel, pOff);
        a.FarPtr(2, tSel, tOff);
        if (r > 0) {
            for (int i = 0; i < r; ++i) {
                WriteGuestPoint(pSel, (uint16_t)(pOff + i * 4), pts[i].x,
                                pts[i].y);
                if (tSel) g_mem.Write8(tSel, (uint16_t)(tOff + i), types[i]);
            }
        }
        out = (uint32_t)r;
        return true;
    }
    if (name == "SetGraphicsMode" || name == "GetGraphicsMode") {
        ApiArgs a(name == "SetGraphicsMode" ? std::vector<int>{2, 2}
                                            : std::vector<int>{2});
        HDC dc = HostHdc(a.Word(0));
        out = !dc ? 0
                  : name == "SetGraphicsMode"
                        ? SetGraphicsMode(dc, (int16_t)a.Word(1))
                        : GetGraphicsMode(dc);
        return true;
    }
    if (name == "SetWorldTransform" || name == "GetWorldTransform" ||
        name == "ModifyWorldTransform" || name == "CombineTransform") {
        // XFORM guest 佈局：6 個 float 同宿主
        auto readXform = [&](uint16_t sel, uint16_t off, XFORM& xf) {
            GuestReadBytes(sel, off, &xf, sizeof(xf));
        };
        auto writeXform = [&](uint16_t sel, uint16_t off, const XFORM& xf) {
            if (sel) GuestWriteBytes(sel, off, &xf, sizeof(xf));
        };
        if (name == "CombineTransform") {
            ApiArgs a({4, 4, 4});
            uint16_t dSel, dOff, s1, o1, s2, o2;
            a.FarPtr(0, dSel, dOff);
            a.FarPtr(1, s1, o1);
            a.FarPtr(2, s2, o2);
            XFORM xf1{}, xf2{}, result{};
            readXform(s1, o1, xf1);
            readXform(s2, o2, xf2);
            BOOL ok = CombineTransform(&result, &xf1, &xf2);
            if (ok) writeXform(dSel, dOff, result);
            out = ok;
            return true;
        }
        ApiArgs a(name == "ModifyWorldTransform"
                      ? std::vector<int>{2, 4, 2}
                      : std::vector<int>{2, 4});
        HDC dc = HostHdc(a.Word(0));
        uint16_t sel, off; a.FarPtr(1, sel, off);
        XFORM xf{};
        BOOL ok = FALSE;
        if (dc && name == "GetWorldTransform") {
            ok = GetWorldTransform(dc, &xf);
            if (ok) writeXform(sel, off, xf);
        } else if (dc) {
            readXform(sel, off, xf);
            ok = name == "SetWorldTransform"
                     ? SetWorldTransform(dc, &xf)
                     : ModifyWorldTransform(dc, &xf, a.Word(2));
        }
        out = ok;
        return true;
    }
    if (name == "GetTextExtentExPoint" || name == "GetTextExtentPoint32") {
        ApiArgs a(name == "GetTextExtentExPoint"
                      ? std::vector<int>{2, 4, 2, 2, 4, 4, 4}
                      : std::vector<int>{2, 4, 2, 4});
        HDC dc = HostHdc(a.Word(0));
        uint16_t tSel, tOff; a.FarPtr(1, tSel, tOff);
        std::string s;
        for (int i = 0; i < (int16_t)a.Word(2); ++i)
            s.push_back((char)g_mem.Read8(tSel, (uint16_t)(tOff + i)));
        std::wstring w = ToWide(s);
        SIZE sz{};
        BOOL ok = FALSE;
        if (dc && name == "GetTextExtentPoint32")
            ok = GetTextExtentPoint32W(dc, w.c_str(), (int)w.size(), &sz);
        else if (dc) {
            int fit = 0;
            std::vector<INT> dx(w.size());
            ok = GetTextExtentExPointW(dc, w.c_str(), (int)w.size(),
                                       (int16_t)a.Word(3), &fit,
                                       dx.empty() ? nullptr : dx.data(),
                                       &sz);
            uint16_t fSel, fOff, dSel, dOff;
            a.FarPtr(4, fSel, fOff);
            a.FarPtr(5, dSel, dOff);
            WriteGuestDword(fSel, fOff, (uint32_t)fit);
            if (dSel)
                for (size_t i = 0; i < dx.size(); ++i)
                    WriteGuestDword(dSel, (uint16_t)(dOff + i * 4),
                                    (uint32_t)dx[i]);
        }
        uint16_t sSel, sOff;
        a.FarPtr(name == "GetTextExtentExPoint" ? 6 : 3, sSel, sOff);
        if (sSel) {
            WriteGuestDword(sSel, sOff, (uint32_t)sz.cx);
            WriteGuestDword(sSel, (uint16_t)(sOff + 4), (uint32_t)sz.cy);
        }
        out = ok;
        return true;
    }
    if (name == "SetDIBColorTable" || name == "GetDIBColorTable") {
        ApiArgs a({2, 2, 2, 4});
        HDC dc = HostHdc(a.Word(0));
        uint16_t sel, off; a.FarPtr(3, sel, off);
        std::vector<RGBQUAD> colors(a.Word(2));
        if (name == "SetDIBColorTable" && sel)
            GuestReadBytes(sel, off, colors.data(),
                           colors.size() * sizeof(RGBQUAD));
        UINT r = !dc ? 0
                     : name == "SetDIBColorTable"
                           ? SetDIBColorTable(dc, a.Word(1), a.Word(2),
                                              colors.data())
                           : GetDIBColorTable(dc, a.Word(1), a.Word(2),
                                              colors.data());
        if (name == "GetDIBColorTable" && sel && r)
            GuestWriteBytes(sel, off, colors.data(),
                            r * sizeof(RGBQUAD));
        out = r;
        return true;
    }
    if (DispatchApi8Kernel(name, im, out)) return true;
    if (DispatchApi8Ole(name, im, out)) return true;
    if (DispatchApi8SockTool(name, im, out)) return true;
    return false;
}


// ================= KERNEL / Win32s 子集（第八輪） =================
// 以下多為 Win32s 相容 API：guest handle 16 位元、結構 guest 佈局轉換。
static std::map<uint16_t, std::vector<uint8_t>> g_heapBlocks;
static std::map<uint16_t, uint16_t> g_heapOwner;  // block handle -> heap id
static std::map<uint16_t, uint16_t> g_virtualBlocks;  // handle -> selector
static std::map<uint32_t, uint32_t> g_tlsValues;
static uint32_t g_nextTls = 0;
static std::map<uint16_t, CRITICAL_SECTION*> g_critSecs;
static std::string g_consoleTitle = "Win16 轉換層";
static std::map<uint16_t, WIN32_FIND_DATAW> g_findData;
static std::map<uint16_t, HANDLE> g_findHandles;

static bool DispatchApi8Kernel(const std::string& name, const Import& im,
                               uint32_t& out) {
    (void)im;
    if (name == "GetVersionEx") {
        ApiArgs a({4});
        uint16_t sel, off; a.FarPtr(0, sel, off);
        // OSVERSIONINFO16 近似：dwOSVersionInfoSize, dwMajorVersion,
        // dwMinorVersion, dwBuildNumber, dwPlatformId（皆 dword）
        // + szCSDVersion[128]
        if (sel) {
            WriteGuestDword(sel, off, 20 + 128);
            WriteGuestDword(sel, (uint16_t)(off + 4), 3);
            WriteGuestDword(sel, (uint16_t)(off + 8), 10);
            WriteGuestDword(sel, (uint16_t)(off + 12), 103);
            WriteGuestDword(sel, (uint16_t)(off + 16), 0);  // Win32s
            WriteGuestStr(sel, (uint16_t)(off + 20), "Win16Layer", 128);
        }
        out = 1;
        return true;
    }
    if (name == "GetSystemInfo") {
        ApiArgs a({4});
        uint16_t sel, off; a.FarPtr(0, sel, off);
        SYSTEM_INFO si{};
        GetSystemInfo(&si);
        if (sel) {
            // guest SYSTEM_INFO 近似：wProcessorArchitecture(w) wReserved(w)
            // dwPageSize lpMinimumApplicationAddress lpMaximumApplicationAddress
            // dwActiveProcessorMask dwNumberOfProcessors dwProcessorType
            // dwAllocationGranularity wProcessorLevel(w) wProcessorRevision(w)
            g_mem.Write16(sel, off, si.wProcessorArchitecture);
            WriteGuestDword(sel, (uint16_t)(off + 4), si.dwPageSize);
            WriteGuestDword(sel, (uint16_t)(off + 8), 0x10000);
            WriteGuestDword(sel, (uint16_t)(off + 12), 0x7FFF0000);
            WriteGuestDword(sel, (uint16_t)(off + 16),
                            (uint32_t)si.dwActiveProcessorMask);
            WriteGuestDword(sel, (uint16_t)(off + 20),
                            si.dwNumberOfProcessors);
            WriteGuestDword(sel, (uint16_t)(off + 24), si.dwProcessorType);
            WriteGuestDword(sel, (uint16_t)(off + 28),
                            si.dwAllocationGranularity);
            g_mem.Write16(sel, (uint16_t)(off + 32), si.wProcessorLevel);
            g_mem.Write16(sel, (uint16_t)(off + 34), si.wProcessorRevision);
        }
        out = 0;
        return true;
    }
    if (name == "GlobalMemoryStatus") {
        ApiArgs a({4});
        uint16_t sel, off; a.FarPtr(0, sel, off);
        MEMORYSTATUSEX ms{};
        ms.dwLength = sizeof(ms);
        GlobalMemoryStatusEx(&ms);
        if (sel) {
            // MEMORYSTATUS guest：dwLength dwMemoryLoad dwTotalPhys
            // dwAvailPhys dwTotalPageFile dwAvailPageFile dwTotalVirtual
            // dwAvailVirtual（皆 dword，>4GB 截斷）
            uint32_t vals[8] = {32, ms.dwMemoryLoad,
                                (uint32_t)std::min<DWORDLONG>(ms.ullTotalPhys, 0xFFFFFFFF),
                                (uint32_t)std::min<DWORDLONG>(ms.ullAvailPhys, 0xFFFFFFFF),
                                (uint32_t)std::min<DWORDLONG>(ms.ullTotalPageFile, 0xFFFFFFFF),
                                (uint32_t)std::min<DWORDLONG>(ms.ullAvailPageFile, 0xFFFFFFFF),
                                (uint32_t)std::min<DWORDLONG>(ms.ullTotalVirtual, 0xFFFFFFFF),
                                (uint32_t)std::min<DWORDLONG>(ms.ullAvailVirtual, 0xFFFFFFFF)};
            for (int i = 0; i < 8; ++i)
                WriteGuestDword(sel, (uint16_t)(off + i * 4), vals[i]);
        }
        out = 0;
        return true;
    }
    if (name == "GetLogicalDrives") {
        out = GetLogicalDrives();
        return true;
    }
    if (name == "GetLogicalDriveStrings") {
        ApiArgs a({2, 4});
        uint16_t sel, off; a.FarPtr(1, sel, off);
        wchar_t buf[512] = {};
        DWORD n = GetLogicalDriveStringsW(512, buf);
        std::string result;
        for (DWORD i = 0; i < n; ++i) {
            if (buf[i] == 0) result.push_back('\0');
            else result += FromWide(std::wstring(1, buf[i]));
        }
        if (sel && a.Word(0)) {
            int maxLen = std::min<int>(a.Word(0), (int)result.size());
            for (int i = 0; i < maxLen; ++i)
                g_mem.Write8(sel, (uint16_t)(off + i), result[i]);
        }
        out = n;
        return true;
    }
    if (name == "GetDiskFreeSpace" || name == "GetDiskFreeSpaceEx") {
        if (name == "GetDiskFreeSpace") {
            ApiArgs a({4, 4, 4, 4, 4});
            std::wstring path = GuestWidePath(a.Str(0));
            DWORD spc = 0, bps = 0, freeCl = 0, totalCl = 0;
            BOOL ok = GetDiskFreeSpaceW(path.empty() ? nullptr : path.c_str(),
                                        &spc, &bps, &freeCl, &totalCl);
            uint16_t sel, off;
            a.FarPtr(1, sel, off); WriteGuestDword(sel, off, spc);
            a.FarPtr(2, sel, off); WriteGuestDword(sel, off, bps);
            a.FarPtr(3, sel, off); WriteGuestDword(sel, off, freeCl);
            a.FarPtr(4, sel, off); WriteGuestDword(sel, off, totalCl);
            out = ok;
        } else {
            ApiArgs a({4, 4, 4, 4});
            std::wstring path = GuestWidePath(a.Str(0));
            ULARGE_INTEGER avail{}, total{}, freeBytes{};
            BOOL ok = GetDiskFreeSpaceExW(
                path.empty() ? nullptr : path.c_str(), &avail, &total,
                &freeBytes);
            uint16_t sel, off;
            auto write64 = [&](int idx, ULARGE_INTEGER v) {
                a.FarPtr(idx, sel, off);
                WriteGuestDword(sel, off, v.LowPart);
                WriteGuestDword(sel, (uint16_t)(off + 4), v.HighPart);
            };
            write64(1, avail);
            write64(2, total);
            write64(3, freeBytes);
            out = ok;
        }
        return true;
    }
    if (name == "GetVolumeInformation") {
        ApiArgs a({4, 4, 2, 4, 4, 4, 4, 2});
        std::wstring root = GuestWidePath(a.Str(0));
        wchar_t volName[256] = {}, fsName[256] = {};
        DWORD serial = 0, maxComp = 0, fsFlags = 0;
        BOOL ok = GetVolumeInformationW(
            root.empty() ? nullptr : root.c_str(), volName, 256, &serial,
            &maxComp, &fsFlags, fsName, 256);
        uint16_t sel, off;
        a.FarPtr(1, sel, off);
        if (sel) WriteGuestStr(sel, off, FromWide(volName), a.Word(2));
        a.FarPtr(3, sel, off); WriteGuestDword(sel, off, serial);
        a.FarPtr(4, sel, off); WriteGuestDword(sel, off, maxComp);
        a.FarPtr(5, sel, off); WriteGuestDword(sel, off, fsFlags);
        a.FarPtr(6, sel, off);
        if (sel) WriteGuestStr(sel, off, FromWide(fsName), a.Word(7));
        out = ok;
        return true;
    }
    if (name == "SetCurrentDirectory" || name == "SetCurrentDirectoryA") {
        ApiArgs a({4});
        out = SetCurrentDirectoryW(GuestWidePath(a.Str(0)).c_str());
        if (!out) g_lastError8 = GetLastError();
        return true;
    }
    if (name == "GetCurrentDirectory" || name == "GetCurrentDirectoryA") {
        ApiArgs a({2, 4});
        uint16_t sel, off; a.FarPtr(1, sel, off);
        wchar_t buf[MAX_PATH] = {};
        DWORD n = GetCurrentDirectoryW(MAX_PATH, buf);
        std::string s = FromWide(buf);
        if (sel && a.Word(0) > s.size())
            WriteGuestStr(sel, off, s, a.Word(0));
        out = n;
        return true;
    }
    if (name == "CreateDirectory" || name == "CreateDirectoryA") {
        ApiArgs a({4, 4});
        out = CreateDirectoryW(GuestWidePath(a.Str(0)).c_str(), nullptr);
        if (!out) g_lastError8 = GetLastError();
        return true;
    }
    if (name == "RemoveDirectory" || name == "RemoveDirectoryA") {
        ApiArgs a({4});
        out = RemoveDirectoryW(GuestWidePath(a.Str(0)).c_str());
        if (!out) g_lastError8 = GetLastError();
        return true;
    }
    if (name == "DeleteFile" || name == "DeleteFileA") {
        ApiArgs a({4});
        out = DeleteFileW(GuestWidePath(a.Str(0)).c_str());
        if (!out) g_lastError8 = GetLastError();
        return true;
    }
    if (name == "MoveFile" || name == "MoveFileA" || name == "MoveFileEx") {
        ApiArgs a(name == "MoveFileEx" ? std::vector<int>{4, 4, 4}
                                       : std::vector<int>{4, 4});
        std::wstring src = GuestWidePath(a.Str(0));
        std::wstring dst = GuestWidePath(a.Str(1));
        out = name == "MoveFileEx"
                  ? MoveFileExW(src.c_str(), dst.empty() ? nullptr : dst.c_str(),
                                a.Dword(2))
                  : MoveFileW(src.c_str(), dst.c_str());
        if (!out) g_lastError8 = GetLastError();
        return true;
    }
    if (name == "CopyFile" || name == "CopyFileA") {
        ApiArgs a({4, 4, 2});
        out = CopyFileW(GuestWidePath(a.Str(0)).c_str(),
                        GuestWidePath(a.Str(1)).c_str(), a.Word(2));
        if (!out) g_lastError8 = GetLastError();
        return true;
    }
    if (name == "CreateHardLink") {
        ApiArgs a({4, 4, 4});
        out = CreateHardLinkW(GuestWidePath(a.Str(0)).c_str(),
                              GuestWidePath(a.Str(1)).c_str(), nullptr);
        if (!out) g_lastError8 = GetLastError();
        return true;
    }
    if (name == "GetFileAttributesA" || name == "SetFileAttributesA") {
        ApiArgs a(name == "GetFileAttributesA" ? std::vector<int>{4}
                                               : std::vector<int>{4, 4});
        if (name == "GetFileAttributesA") {
            DWORD attr =
                GetFileAttributesW(GuestWidePath(a.Str(0)).c_str());
            out = attr;
            if (attr == INVALID_FILE_ATTRIBUTES)
                g_lastError8 = GetLastError();
        } else {
            out = SetFileAttributesW(GuestWidePath(a.Str(0)).c_str(),
                                     a.Dword(1));
            if (!out) g_lastError8 = GetLastError();
        }
        return true;
    }
    if (name == "GetFileAttributesEx") {
        ApiArgs a({4, 4, 4});
        uint16_t sel, off; a.FarPtr(2, sel, off);
        WIN32_FILE_ATTRIBUTE_DATA data{};
        BOOL ok = GetFileAttributesExW(GuestWidePath(a.Str(0)).c_str(),
                                       GetFileExInfoStandard, &data);
        if (ok && sel) {
            // WIN32_FILE_ATTRIBUTE_DATA guest：dwFileAttributes(d)
            // ftCreationTime ftLastAccessTime ftLastWriteTime（各 8）
            // nFileSizeHigh(d) nFileSizeLow(d)
            WriteGuestDword(sel, off, data.dwFileAttributes);
            WriteGuestFileTime(sel, (uint16_t)(off + 4), data.ftCreationTime);
            WriteGuestFileTime(sel, (uint16_t)(off + 12),
                               data.ftLastAccessTime);
            WriteGuestFileTime(sel, (uint16_t)(off + 20),
                               data.ftLastWriteTime);
            WriteGuestDword(sel, (uint16_t)(off + 28), data.nFileSizeHigh);
            WriteGuestDword(sel, (uint16_t)(off + 32), data.nFileSizeLow);
        }
        if (!ok) g_lastError8 = GetLastError();
        out = ok;
        return true;
    }
    // WIN32_FIND_DATA guest 佈局（近似）：dwFileAttributes(d)
    // ftCreation/Access/Write（各 8） nFileSizeHigh(d) nFileSizeLow(d)
    // dwReserved0(d) dwReserved1(d) cFileName[260] cAlternateFileName[14]
    auto writeFindData = [&](uint16_t sel, uint16_t off,
                             const WIN32_FIND_DATAW& fd) {
        if (!sel) return;
        WriteGuestDword(sel, off, fd.dwFileAttributes);
        WriteGuestFileTime(sel, (uint16_t)(off + 4), fd.ftCreationTime);
        WriteGuestFileTime(sel, (uint16_t)(off + 12), fd.ftLastAccessTime);
        WriteGuestFileTime(sel, (uint16_t)(off + 20), fd.ftLastWriteTime);
        WriteGuestDword(sel, (uint16_t)(off + 28), fd.nFileSizeHigh);
        WriteGuestDword(sel, (uint16_t)(off + 32), fd.nFileSizeLow);
        WriteGuestDword(sel, (uint16_t)(off + 36), fd.dwReserved0);
        WriteGuestDword(sel, (uint16_t)(off + 40), fd.dwReserved1);
        WriteGuestStr(sel, (uint16_t)(off + 44), FromWide(fd.cFileName), 260);
        WriteGuestStr(sel, (uint16_t)(off + 304),
                      FromWide(fd.cAlternateFileName), 14);
    };
    if (name == "FindFirstFile" || name == "FindFirstFileA") {
        ApiArgs a({4, 4});
        uint16_t sel, off; a.FarPtr(1, sel, off);
        WIN32_FIND_DATAW fd{};
        HANDLE h = FindFirstFileW(GuestWidePath(a.Str(0)).c_str(), &fd);
        if (h == INVALID_HANDLE_VALUE) {
            g_lastError8 = GetLastError();
            out = 0xFFFF;
            return true;
        }
        writeFindData(sel, off, fd);
        uint16_t g = g_nextHandle++;
        g_findHandles[g] = h;
        out = g;
        return true;
    }
    if (name == "FindNextFile") {
        ApiArgs a({2, 4});
        uint16_t sel, off; a.FarPtr(1, sel, off);
        auto it = g_findHandles.find(a.Word(0));
        if (it == g_findHandles.end()) { out = 0; return true; }
        WIN32_FIND_DATAW fd{};
        BOOL ok = FindNextFileW(it->second, &fd);
        if (ok) writeFindData(sel, off, fd);
        else g_lastError8 = GetLastError();
        out = ok;
        return true;
    }
    if (name == "FindClose") {
        ApiArgs a({2});
        auto it = g_findHandles.find(a.Word(0));
        if (it == g_findHandles.end()) { out = 0; return true; }
        out = FindClose(it->second);
        g_findHandles.erase(it);
        return true;
    }
    if (name == "CreateFile" || name == "CreateFileA") {
        ApiArgs a({4, 4, 4, 4, 4, 4, 2});
        HANDLE h = CreateFileW(GuestWidePath(a.Str(0)).c_str(), a.Dword(1),
                               a.Dword(2), nullptr, a.Dword(4), a.Dword(5),
                               nullptr);
        if (h == INVALID_HANDLE_VALUE) {
            g_lastError8 = GetLastError();
            out = 0xFFFF;
            return true;
        }
        out = GuestWin32Handle(h, "file");
        return true;
    }
    if (name == "CloseHandle") {
        ApiArgs a({2});
        uint16_t g = a.Word(0);
        auto fit = g_files.find(g);
        if (fit != g_files.end()) {
            fclose(fit->second);
            g_files.erase(fit);
            out = 1;
            return true;
        }
        auto it = g_win32Handles.find(g);
        if (it == g_win32Handles.end()) { out = 0; return true; }
        out = CloseHandle(it->second);
        g_win32Handles.erase(it);
        g_win32HandleKind.erase(g);
        return true;
    }
    if (name == "ReadFile" || name == "WriteFile") {
        ApiArgs a({2, 4, 4, 4, 4});
        HANDLE h = HostWin32Handle(a.Word(0));
        uint16_t bufSel, bufOff, doneSel, doneOff;
        a.FarPtr(1, bufSel, bufOff);
        a.FarPtr(3, doneSel, doneOff);
        uint32_t count = std::min<uint32_t>(a.Dword(2), 0x8000);
        std::vector<uint8_t> buf(count);
        DWORD done = 0;
        BOOL ok = FALSE;
        if (h && name == "ReadFile")
            ok = ReadFile(h, buf.data(), count, &done, nullptr);
        else if (h) {
            GuestReadBytes(bufSel, bufOff, buf.data(), count);
            ok = WriteFile(h, buf.data(), count, &done, nullptr);
        }
        if (ok && name == "ReadFile")
            GuestWriteBytes(bufSel, bufOff, buf.data(), done);
        WriteGuestDword(doneSel, doneOff, done);
        if (!ok) g_lastError8 = GetLastError();
        out = ok;
        return true;
    }
    if (name == "GetFileSize") {
        ApiArgs a({2, 4});
        HANDLE h = HostWin32Handle(a.Word(0));
        DWORD high = 0;
        DWORD low = h ? GetFileSize(h, &high) : INVALID_FILE_SIZE;
        uint16_t sel, off; a.FarPtr(1, sel, off);
        WriteGuestDword(sel, off, high);
        if (low == INVALID_FILE_SIZE) g_lastError8 = GetLastError();
        out = low;
        return true;
    }
    if (name == "SetFilePointer") {
        ApiArgs a({2, 4, 4, 2});
        HANDLE h = HostWin32Handle(a.Word(0));
        uint16_t sel, off; a.FarPtr(2, sel, off);
        LONG high = sel ? (LONG)ReadGuestDword(sel, off) : 0;
        DWORD r = h ? SetFilePointer(h, (LONG)a.Dword(1),
                                     sel ? &high : nullptr, a.Word(3))
                    : INVALID_SET_FILE_POINTER;
        if (sel) WriteGuestDword(sel, off, (uint32_t)high);
        if (r == INVALID_SET_FILE_POINTER) g_lastError8 = GetLastError();
        out = r;
        return true;
    }
    if (name == "SetEndOfFile" || name == "FlushFileBuffers") {
        ApiArgs a({2});
        HANDLE h = HostWin32Handle(a.Word(0));
        out = !h ? 0
                 : name == "SetEndOfFile" ? SetEndOfFile(h)
                                          : FlushFileBuffers(h);
        return true;
    }
    if (name == "LockFile" || name == "UnlockFile") {
        ApiArgs a({2, 4, 4, 4, 4});
        HANDLE h = HostWin32Handle(a.Word(0));
        out = !h ? 0
                 : name == "LockFile"
                       ? LockFile(h, a.Dword(1), a.Dword(2), a.Dword(3),
                                  a.Dword(4))
                       : UnlockFile(h, a.Dword(1), a.Dword(2), a.Dword(3),
                                    a.Dword(4));
        return true;
    }
    if (name == "GetFileInformationByHandle") {
        ApiArgs a({2, 4});
        HANDLE h = HostWin32Handle(a.Word(0));
        uint16_t sel, off; a.FarPtr(1, sel, off);
        BY_HANDLE_FILE_INFORMATION info{};
        BOOL ok = h && GetFileInformationByHandle(h, &info);
        if (ok && sel) {
            WriteGuestDword(sel, off, info.dwFileAttributes);
            WriteGuestFileTime(sel, (uint16_t)(off + 4),
                               info.ftCreationTime);
            WriteGuestFileTime(sel, (uint16_t)(off + 12),
                               info.ftLastAccessTime);
            WriteGuestFileTime(sel, (uint16_t)(off + 20),
                               info.ftLastWriteTime);
            WriteGuestDword(sel, (uint16_t)(off + 28),
                            info.dwVolumeSerialNumber);
            WriteGuestDword(sel, (uint16_t)(off + 32), info.nFileSizeHigh);
            WriteGuestDword(sel, (uint16_t)(off + 36), info.nFileSizeLow);
            WriteGuestDword(sel, (uint16_t)(off + 40),
                            info.nNumberOfLinks);
            WriteGuestDword(sel, (uint16_t)(off + 44), info.nFileIndexHigh);
            WriteGuestDword(sel, (uint16_t)(off + 48), info.nFileIndexLow);
        }
        out = ok;
        return true;
    }
    if (name == "GetStdHandle") {
        ApiArgs a({4});
        HANDLE h = GetStdHandle((DWORD)a.Dword(0));
        out = h && h != INVALID_HANDLE_VALUE
                  ? GuestWin32Handle(h, "std")
                  : 0xFFFF;
        return true;
    }
    if (name == "AllocConsole" || name == "FreeConsole" ||
        name == "AttachConsole") {
        ApiArgs a(name == "AttachConsole" ? std::vector<int>{4}
                                          : std::vector<int>{});
        // 宿主已有主控台（診斷輸出），不另開視窗（部分實作）
        Logf("[KERNEL] %s（宿主主控台共用，部分實作）\n", name.c_str());
        out = 1;
        return true;
    }
    if (name == "GetConsoleTitle" || name == "SetConsoleTitle") {
        ApiArgs a(name == "GetConsoleTitle" ? std::vector<int>{4, 2}
                                            : std::vector<int>{4});
        if (name == "SetConsoleTitle") {
            g_consoleTitle = a.Str(0);
            SetConsoleTitleW(ToWide(g_consoleTitle).c_str());
            out = 1;
        } else {
            uint16_t sel, off; a.FarPtr(0, sel, off);
            out = WriteGuestStr(sel, off, g_consoleTitle, a.Word(1));
        }
        return true;
    }
    if (name == "QueryPerformanceCounter" ||
        name == "QueryPerformanceFrequency") {
        ApiArgs a({4});
        uint16_t sel, off; a.FarPtr(0, sel, off);
        LARGE_INTEGER v{};
        BOOL ok = name == "QueryPerformanceCounter"
                      ? QueryPerformanceCounter(&v)
                      : QueryPerformanceFrequency(&v);
        if (sel) {
            WriteGuestDword(sel, off, v.LowPart);
            WriteGuestDword(sel, (uint16_t)(off + 4), (uint32_t)v.HighPart);
        }
        out = ok;
        return true;
    }
    if (name == "GetLocalTime" || name == "GetSystemTime") {
        ApiArgs a({4});
        uint16_t sel, off; a.FarPtr(0, sel, off);
        SYSTEMTIME st{};
        if (name == "GetLocalTime") GetLocalTime(&st);
        else GetSystemTime(&st);
        if (sel) WriteGuestSystemTime(sel, off, st);
        out = 0;
        return true;
    }
    if (name == "SystemTimeToFileTime" || name == "FileTimeToSystemTime") {
        ApiArgs a({4, 4});
        uint16_t sSel, sOff, dSel, dOff;
        a.FarPtr(0, sSel, sOff);
        a.FarPtr(1, dSel, dOff);
        BOOL ok = FALSE;
        if (name == "SystemTimeToFileTime") {
            SYSTEMTIME st = ReadGuestSystemTime(sSel, sOff);
            FILETIME ft{};
            ok = SystemTimeToFileTime(&st, &ft);
            if (ok) WriteGuestFileTime(dSel, dOff, ft);
        } else {
            FILETIME ft = ReadGuestFileTime(sSel, sOff);
            SYSTEMTIME st{};
            ok = FileTimeToSystemTime(&ft, &st);
            if (ok && dSel) WriteGuestSystemTime(dSel, dOff, st);
        }
        out = ok;
        return true;
    }
    if (name == "CompareFileTime") {
        ApiArgs a({4, 4});
        uint16_t s1, o1, s2, o2;
        a.FarPtr(0, s1, o1);
        a.FarPtr(1, s2, o2);
        FILETIME f1 = ReadGuestFileTime(s1, o1);
        FILETIME f2 = ReadGuestFileTime(s2, o2);
        out = (uint32_t)CompareFileTime(&f1, &f2);
        return true;
    }
    if (name == "GetFileTime" || name == "SetFileTime") {
        ApiArgs a({2, 4, 4, 4});
        HANDLE h = HostWin32Handle(a.Word(0));
        uint16_t sel[3], off[3];
        for (int i = 0; i < 3; ++i) a.FarPtr(1 + i, sel[i], off[i]);
        BOOL ok = FALSE;
        if (h && name == "GetFileTime") {
            FILETIME ft[3]{};
            ok = GetFileTime(h, sel[0] ? &ft[0] : nullptr,
                             sel[1] ? &ft[1] : nullptr,
                             sel[2] ? &ft[2] : nullptr);
            if (ok)
                for (int i = 0; i < 3; ++i)
                    if (sel[i]) WriteGuestFileTime(sel[i], off[i], ft[i]);
        } else if (h) {
            FILETIME ft[3];
            for (int i = 0; i < 3; ++i)
                ft[i] = ReadGuestFileTime(sel[i], off[i]);
            ok = SetFileTime(h, sel[0] ? &ft[0] : nullptr,
                             sel[1] ? &ft[1] : nullptr,
                             sel[2] ? &ft[2] : nullptr);
        }
        out = ok;
        return true;
    }
    if (name == "DosDateTimeToFileTime" || name == "FileTimeToDosDateTime") {
        if (name == "DosDateTimeToFileTime") {
            ApiArgs a({2, 2, 4});
            uint16_t sel, off; a.FarPtr(2, sel, off);
            FILETIME ft{};
            BOOL ok = DosDateTimeToFileTime(a.Word(0), a.Word(1), &ft);
            if (ok) WriteGuestFileTime(sel, off, ft);
            out = ok;
        } else {
            ApiArgs a({4, 4, 4});
            uint16_t sSel, sOff, dSel, dOff, tSel, tOff;
            a.FarPtr(0, sSel, sOff);
            a.FarPtr(1, dSel, dOff);
            a.FarPtr(2, tSel, tOff);
            FILETIME ft = ReadGuestFileTime(sSel, sOff);
            WORD date = 0, time = 0;
            BOOL ok = FileTimeToDosDateTime(&ft, &date, &time);
            if (dSel) g_mem.Write16(dSel, dOff, date);
            if (tSel) g_mem.Write16(tSel, tOff, time);
            out = ok;
        }
        return true;
    }
    if (name == "GetTimeZoneInformation") {
        ApiArgs a({4});
        uint16_t sel, off; a.FarPtr(0, sel, off);
        TIME_ZONE_INFORMATION tzi{};
        DWORD r = GetTimeZoneInformation(&tzi);
        if (sel) {
            // guest 近似：Bias(d) StandardName[32] StandardDate(SYSTEMTIME)
            // StandardBias(d) DaylightName[32] DaylightDate DaylightBias(d)
            WriteGuestDword(sel, off, (uint32_t)tzi.Bias);
            WriteGuestStr(sel, (uint16_t)(off + 4),
                          FromWide(tzi.StandardName), 32);
            WriteGuestSystemTime(sel, (uint16_t)(off + 36), tzi.StandardDate);
            WriteGuestDword(sel, (uint16_t)(off + 52),
                            (uint32_t)tzi.StandardBias);
            WriteGuestStr(sel, (uint16_t)(off + 56),
                          FromWide(tzi.DaylightName), 32);
            WriteGuestSystemTime(sel, (uint16_t)(off + 88), tzi.DaylightDate);
            WriteGuestDword(sel, (uint16_t)(off + 104),
                            (uint32_t)tzi.DaylightBias);
        }
        out = r;
        return true;
    }
    if (name == "Sleep") {
        ApiArgs a({4});
        Sleep(std::min<uint32_t>(a.Dword(0), 60000));
        out = 0;
        return true;
    }
    if (name == "Beep") {
        ApiArgs a({4, 4});
        out = Beep(a.Dword(0), std::min<uint32_t>(a.Dword(1), 5000));
        return true;
    }
    if (name == "WaitForSingleObject") {
        ApiArgs a({2, 4});
        HANDLE h = HostWin32Handle(a.Word(0));
        out = h ? WaitForSingleObject(h, a.Dword(1)) : WAIT_FAILED;
        return true;
    }
    if (name == "WaitForMultipleObjects" ||
        name == "MsgWaitForMultipleObjects") {
        ApiArgs a(name == "WaitForMultipleObjects"
                      ? std::vector<int>{2, 4, 2, 4}
                      : std::vector<int>{2, 4, 2, 4, 2});
        uint16_t sel, off; a.FarPtr(1, sel, off);
        std::vector<HANDLE> handles;
        for (int i = 0; i < a.Word(0) && i < 64; ++i) {
            uint16_t g = g_mem.Read16(sel, (uint16_t)(off + i * 2));
            HANDLE h = HostWin32Handle(g);
            if (h) handles.push_back(h);
        }
        if (handles.empty()) { out = WAIT_FAILED; return true; }
        out = name == "WaitForMultipleObjects"
                  ? WaitForMultipleObjects((DWORD)handles.size(),
                                           handles.data(), a.Word(2),
                                           a.Dword(3))
                  : MsgWaitForMultipleObjects((DWORD)handles.size(),
                                              handles.data(), a.Word(2),
                                              a.Dword(3), a.Word(4));
        return true;
    }
    if (name == "CreateEvent" || name == "CreateMutex" ||
        name == "CreateSemaphore") {
        HANDLE h = nullptr;
        const char* kind = "event";
        if (name == "CreateEvent") {
            ApiArgs a({4, 2, 2, 4});
            std::string nm = a.Str(3);
            h = CreateEventW(nullptr, a.Word(1), a.Word(2),
                             nm.empty() ? nullptr : ToWide(nm).c_str());
        } else if (name == "CreateMutex") {
            ApiArgs a({4, 2, 4});
            std::string nm = a.Str(2);
            h = CreateMutexW(nullptr, a.Word(1),
                             nm.empty() ? nullptr : ToWide(nm).c_str());
            kind = "mutex";
        } else {
            ApiArgs a({4, 4, 4, 4});
            std::string nm = a.Str(3);
            h = CreateSemaphoreW(nullptr, (LONG)a.Dword(1), (LONG)a.Dword(2),
                                 nm.empty() ? nullptr : ToWide(nm).c_str());
            kind = "semaphore";
        }
        if (!h) g_lastError8 = GetLastError();
        out = h ? GuestWin32Handle(h, kind) : 0;
        return true;
    }
    if (name == "SetEvent" || name == "ResetEvent" || name == "PulseEvent" ||
        name == "ReleaseMutex") {
        ApiArgs a({2});
        HANDLE h = HostWin32Handle(a.Word(0));
        out = !h ? 0
                 : name == "SetEvent" ? SetEvent(h)
                 : name == "ResetEvent" ? ResetEvent(h)
                 : name == "PulseEvent" ? PulseEvent(h)
                                        : ReleaseMutex(h);
        return true;
    }
    if (name == "ReleaseSemaphore") {
        ApiArgs a({2, 4, 4});
        HANDLE h = HostWin32Handle(a.Word(0));
        LONG prev = 0;
        BOOL ok = h && ReleaseSemaphore(h, (LONG)a.Dword(1), &prev);
        uint16_t sel, off; a.FarPtr(2, sel, off);
        WriteGuestDword(sel, off, (uint32_t)prev);
        out = ok;
        return true;
    }
    if (name == "InitializeCriticalSection" ||
        name == "EnterCriticalSection" || name == "LeaveCriticalSection" ||
        name == "DeleteCriticalSection") {
        ApiArgs a({4});
        uint16_t sel, off; a.FarPtr(0, sel, off);
        uint16_t key = (uint16_t)(off ^ (sel << 1));
        if (name == "InitializeCriticalSection") {
            auto* cs = new CRITICAL_SECTION;
            InitializeCriticalSection(cs);
            g_critSecs[key] = cs;
        } else {
            auto it = g_critSecs.find(key);
            if (it != g_critSecs.end()) {
                if (name == "EnterCriticalSection")
                    EnterCriticalSection(it->second);
                else if (name == "LeaveCriticalSection")
                    LeaveCriticalSection(it->second);
                else {
                    DeleteCriticalSection(it->second);
                    delete it->second;
                    g_critSecs.erase(it);
                }
            }
        }
        out = 0;
        return true;
    }
    if (name == "TlsAlloc") {
        out = g_nextTls++;
        g_tlsValues[out] = 0;
        return true;
    }
    if (name == "TlsFree") {
        ApiArgs a({4});
        out = g_tlsValues.erase(a.Dword(0)) ? 1 : 0;
        return true;
    }
    if (name == "TlsGetValue" || name == "TlsSetValue") {
        ApiArgs a(name == "TlsGetValue" ? std::vector<int>{4}
                                        : std::vector<int>{4, 4});
        if (name == "TlsGetValue") {
            auto it = g_tlsValues.find(a.Dword(0));
            out = it == g_tlsValues.end() ? 0 : it->second;
        } else {
            g_tlsValues[a.Dword(0)] = a.Dword(1);
            out = 1;
        }
        return true;
    }
    if (name == "GetCurrentProcessId") {
        out = GetCurrentProcessId();
        return true;
    }
    if (name == "GetCurrentThreadId") {
        out = GetCurrentThreadId();
        return true;
    }
    if (name == "GetCurrentProcess" || name == "GetCurrentThread") {
        HANDLE h = name == "GetCurrentProcess" ? GetCurrentProcess()
                                               : GetCurrentThread();
        out = GuestWin32Handle(h, "pseudo");
        return true;
    }
    if (name == "ExitProcess" || name == "ExitThread") {
        ApiArgs a({4});
        Logf("[KERNEL] guest %s(%u)，停機（部分實作）\n", name.c_str(),
             a.Dword(0));
        g_cpu.halted = true;
        g_cpu.fault = name;
        out = 0;
        return true;
    }
    if (name == "TerminateProcess") {
        ApiArgs a({2, 4});
        HANDLE h = HostWin32Handle(a.Word(0));
        // 不終止宿主自身（guest 偽 handle 指向宿主程序時拒絕）
        out = h && h != GetCurrentProcess()
                  ? TerminateProcess(h, a.Dword(1))
                  : 0;
        return true;
    }
    if (name == "GetExitCodeProcess") {
        ApiArgs a({2, 4});
        HANDLE h = HostWin32Handle(a.Word(0));
        DWORD code = STILL_ACTIVE;
        BOOL ok = h && GetExitCodeProcess(h, &code);
        uint16_t sel, off; a.FarPtr(1, sel, off);
        WriteGuestDword(sel, off, code);
        out = ok;
        return true;
    }
    if (name == "OpenProcess") {
        ApiArgs a({4, 2, 4});
        HANDLE h = OpenProcess(a.Dword(0), a.Word(1), a.Dword(2));
        if (!h) g_lastError8 = GetLastError();
        out = h ? GuestWin32Handle(h, "process") : 0;
        return true;
    }
    if (name == "CreateProcess") {
        ApiArgs a({4, 4, 4, 4, 2, 4, 4, 4, 4, 4});
        // 部分實作：轉 WinExec 啟動，PROCESS_INFORMATION 回填假 handle/pid
        std::string app = a.Str(0), cmd = a.Str(1);
        std::string full = app.empty() ? cmd : app + " " + cmd;
        UINT r = WinExec(full.c_str(), SW_SHOWNORMAL);
        Logf("[KERNEL] CreateProcess \"%s\" -> WinExec %u（部分實作）\n",
             full.c_str(), r);
        uint16_t sel, off; a.FarPtr(9, sel, off);
        if (sel && r > 31) {
            g_mem.Write16(sel, off, 0x7F01);        // hProcess 假 handle
            g_mem.Write16(sel, (uint16_t)(off + 2), 0x7F02);
            WriteGuestDword(sel, (uint16_t)(off + 4), 0);
            WriteGuestDword(sel, (uint16_t)(off + 8), 0);
        }
        out = r > 31 ? 1 : 0;
        return true;
    }
    if (name == "CreateThread") {
        ApiArgs a({4, 4, 4, 4, 4, 4});
        // 部分實作：guest 執行緒無法與宿主執行緒安全共用模擬器，記錄回失敗
        Logf("[KERNEL] CreateThread 未支援（單執行緒模擬器，部分實作）\n");
        g_lastError8 = ERROR_NOT_SUPPORTED;
        out = 0;
        return true;
    }
    if (name == "GetThreadPriority" || name == "SetThreadPriority" ||
        name == "SuspendThread" || name == "ResumeThread") {
        ApiArgs a(name == "SetThreadPriority" ? std::vector<int>{2, 2}
                                              : std::vector<int>{2});
        HANDLE h = HostWin32Handle(a.Word(0));
        if (!h) h = GetCurrentThread();
        if (name == "GetThreadPriority") out = (uint32_t)GetThreadPriority(h);
        else if (name == "SetThreadPriority")
            out = SetThreadPriority(h, (int16_t)a.Word(1));
        else if (name == "SuspendThread") out = SuspendThread(h);
        else out = ResumeThread(h);
        return true;
    }
    if (name == "GetCommandLine") {
        // 回傳指向 guest 資料段空字串的 far ptr（近似）
        static uint16_t cmdSel = 0;
        if (!cmdSel) {
            cmdSel = g_mem.Alloc(256);
            WriteGuestStr(cmdSel, 0, "", 256);
        }
        out = ((uint32_t)cmdSel << 16) | 0;
        return true;
    }
    if (name == "GetEnvironmentStrings") {
        static uint16_t envSel = 0;
        if (!envSel) {
            envSel = g_mem.Alloc(0x4000);
            LPWCH env = GetEnvironmentStringsW();
            std::string result;
            if (env) {
                for (LPWCH p = env; *p; p += wcslen(p) + 1) {
                    result += FromWide(p);
                    result.push_back('\0');
                }
                result.push_back('\0');
                FreeEnvironmentStringsW(env);
            }
            size_t n = std::min<size_t>(result.size(), 0x3FFF);
            for (size_t i = 0; i < n; ++i)
                g_mem.Write8(envSel, (uint16_t)i, result[i]);
        }
        out = ((uint32_t)envSel << 16) | 0;
        return true;
    }
    if (name == "FreeEnvironmentStrings") {
        ApiArgs a({4});
        out = 1;  // 靜態緩衝，不釋放
        return true;
    }
    if (name == "GetEnvironmentVariable") {
        ApiArgs a({4, 4, 2});
        uint16_t sel, off; a.FarPtr(1, sel, off);
        wchar_t buf[1024] = {};
        DWORD n = GetEnvironmentVariableW(ToWide(a.Str(0)).c_str(), buf,
                                          1024);
        std::string s = FromWide(buf);
        if (sel && a.Word(2) > s.size())
            WriteGuestStr(sel, off, s, a.Word(2));
        if (!n) g_lastError8 = GetLastError();
        out = n;
        return true;
    }
    if (name == "SetEnvironmentVariable") {
        ApiArgs a({4, 4});
        std::string val = a.Str(1);
        uint16_t vSel, vOff; a.FarPtr(1, vSel, vOff);
        out = SetEnvironmentVariableW(
            ToWide(a.Str(0)).c_str(),
            vSel ? ToWide(val).c_str() : nullptr);
        return true;
    }
    if (name == "ExpandEnvironmentStrings") {
        ApiArgs a({4, 4, 2});
        uint16_t sel, off; a.FarPtr(1, sel, off);
        wchar_t buf[2048] = {};
        DWORD n = ExpandEnvironmentStringsW(ToWide(a.Str(0)).c_str(), buf,
                                            2048);
        std::string s = FromWide(buf);
        if (sel && a.Word(2) > s.size())
            WriteGuestStr(sel, off, s, a.Word(2));
        out = n;
        return true;
    }
    if (name == "GetStartupInfo") {
        ApiArgs a({4});
        uint16_t sel, off; a.FarPtr(0, sel, off);
        if (sel) {
            // STARTUPINFO guest 近似：cb(d) lpReserved(far) lpDesktop(far)
            // lpTitle(far) dwX dwY dwXSize dwYSize dwXCountChars
            // dwYCountChars dwFillAttribute dwFlags wShowWindow(w)
            // cbReserved2(w) lpReserved2(far) hStdInput(w) hStdOutput(w)
            // hStdError(w)
            for (int i = 0; i < 64; ++i)
                g_mem.Write8(sel, (uint16_t)(off + i), 0);
            WriteGuestDword(sel, off, 64);
            g_mem.Write16(sel, (uint16_t)(off + 44), SW_SHOWNORMAL);
        }
        out = 0;
        return true;
    }
    if (name == "FormatMessage") {
        ApiArgs a({4, 4, 4, 4, 4, 2, 4});
        uint16_t sel, off; a.FarPtr(4, sel, off);
        wchar_t buf[1024] = {};
        DWORD flags = a.Dword(0) & ~FORMAT_MESSAGE_ALLOCATE_BUFFER;
        DWORD n = FormatMessageW(flags | FORMAT_MESSAGE_IGNORE_INSERTS,
                                 nullptr, a.Dword(2), a.Dword(3), buf,
                                 1024, nullptr);
        std::string s = FromWide(buf);
        if (sel && a.Word(5))
            WriteGuestStr(sel, off, s, a.Word(5));
        out = n;
        return true;
    }
    if (name == "HeapCreate" || name == "HeapDestroy") {
        ApiArgs a(name == "HeapCreate" ? std::vector<int>{4, 4, 4}
                                       : std::vector<int>{2});
        if (name == "HeapCreate") {
            uint16_t g = g_nextHandle++;
            out = g;
        } else {
            for (auto it = g_heapBlocks.begin();
                 it != g_heapBlocks.end();) {
                if (g_heapOwner[it->first] == a.Word(0)) {
                    g_heapOwner.erase(it->first);
                    it = g_heapBlocks.erase(it);
                } else ++it;
            }
            out = 1;
        }
        return true;
    }
    if (name == "HeapAlloc" || name == "HeapFree" || name == "HeapReAlloc" ||
        name == "HeapSize") {
        if (name == "HeapAlloc") {
            ApiArgs a({2, 4, 4});
            uint32_t size = std::min<uint32_t>(a.Dword(2), 0x10000);
            uint16_t sel = g_mem.Alloc(std::max<uint32_t>(size, 16));
            g_heapBlocks[sel] = std::vector<uint8_t>(size);
            g_heapOwner[sel] = a.Word(0);
            out = ((uint32_t)sel << 16) | 0;
        } else if (name == "HeapFree") {
            ApiArgs a({2, 4, 4});
            uint16_t sel = (uint16_t)(a.Dword(2) >> 16);
            bool ok = g_heapBlocks.erase(sel) > 0;
            g_heapOwner.erase(sel);
            if (ok) g_mem.Free(sel);
            out = ok;
        } else if (name == "HeapReAlloc") {
            ApiArgs a({2, 4, 4, 4});
            uint16_t sel = (uint16_t)(a.Dword(2) >> 16);
            uint32_t size = std::min<uint32_t>(a.Dword(3), 0x10000);
            if (!g_heapBlocks.count(sel)) { out = 0; return true; }
            g_heapBlocks[sel].resize(size);
            g_mem.Resize(sel, std::max<uint32_t>(size, 16));
            out = ((uint32_t)sel << 16) | 0;
        } else {
            ApiArgs a({2, 4, 4});
            uint16_t sel = (uint16_t)(a.Dword(2) >> 16);
            auto it = g_heapBlocks.find(sel);
            out = it == g_heapBlocks.end() ? 0xFFFFFFFF
                                           : (uint32_t)it->second.size();
        }
        return true;
    }
    if (name == "VirtualAlloc" || name == "VirtualFree" ||
        name == "VirtualProtect" || name == "VirtualQuery") {
        if (name == "VirtualAlloc") {
            ApiArgs a({4, 4, 4, 4});
            uint32_t size = std::min<uint32_t>(a.Dword(1), 0x10000);
            uint16_t sel = g_mem.Alloc(std::max<uint32_t>(size, 16));
            uint16_t g = g_nextHandle++;
            g_virtualBlocks[g] = sel;
            out = ((uint32_t)sel << 16) | 0;
        } else if (name == "VirtualFree") {
            ApiArgs a({4, 4, 4});
            uint16_t sel = (uint16_t)(a.Dword(0) >> 16);
            for (auto it = g_virtualBlocks.begin();
                 it != g_virtualBlocks.end(); ++it)
                if (it->second == sel) {
                    g_virtualBlocks.erase(it);
                    break;
                }
            g_mem.Free(sel);
            out = 1;
        } else if (name == "VirtualProtect") {
            ApiArgs a({4, 4, 4, 4});
            uint16_t sel, off; a.FarPtr(3, sel, off);
            WriteGuestDword(sel, off, PAGE_READWRITE);
            out = 1;  // 模擬記憶體無保護，記錄成功
        } else {
            ApiArgs a({4, 4, 4});
            uint16_t sel, off; a.FarPtr(1, sel, off);
            uint16_t baseSel = (uint16_t)(a.Dword(0) >> 16);
            size_t size = g_mem.Size(baseSel);
            if (sel) {
                // MEMORY_BASIC_INFORMATION guest：BaseAddress(d)
                // AllocationBase(d) AllocationProtect(d) RegionSize(d)
                // State(d) Protect(d) Type(d)
                WriteGuestDword(sel, off, a.Dword(0));
                WriteGuestDword(sel, (uint16_t)(off + 4), a.Dword(0));
                WriteGuestDword(sel, (uint16_t)(off + 8), PAGE_READWRITE);
                WriteGuestDword(sel, (uint16_t)(off + 12), (uint32_t)size);
                WriteGuestDword(sel, (uint16_t)(off + 16),
                                size ? MEM_COMMIT : MEM_FREE);
                WriteGuestDword(sel, (uint16_t)(off + 20), PAGE_READWRITE);
                WriteGuestDword(sel, (uint16_t)(off + 24), MEM_PRIVATE);
            }
            out = 28;
        }
        return true;
    }
    if (name == "IsBadReadPtr" || name == "IsBadWritePtr" ||
        name == "IsBadStringPtr" || name == "IsBadCodePtr") {
        ApiArgs a(name == "IsBadCodePtr" ? std::vector<int>{4}
                                         : std::vector<int>{4, 2});
        uint16_t sel, off; a.FarPtr(0, sel, off);
        bool bad = !sel || !g_mem.Valid(sel) ||
                   (name != "IsBadCodePtr" &&
                    (uint32_t)off + a.Word(1) > g_mem.Size(sel) + 0x10000);
        out = bad ? 1 : 0;
        return true;
    }
    if (name == "SetLastError") {
        ApiArgs a({4});
        g_lastError8 = a.Dword(0);
        SetLastError(g_lastError8);
        out = 0;
        return true;
    }
    if (name == "GetLastError") {
        out = g_lastError8 ? g_lastError8 : GetLastError();
        return true;
    }
    if (name == "GetShortPathName" || name == "GetLongPathName" ||
        name == "GetFullPathName" || name == "SearchPath") {
        std::wstring result;
        uint16_t sel = 0, off = 0;
        uint32_t bufSize = 0;
        if (name == "SearchPath") {
            ApiArgs a({4, 4, 4, 2, 4, 4});
            wchar_t buf[MAX_PATH] = {};
            LPWSTR filePart = nullptr;
            DWORD n = SearchPathW(
                a.Str(0).empty() ? nullptr : GuestWidePath(a.Str(0)).c_str(),
                GuestWidePath(a.Str(1)).c_str(),
                a.Str(2).empty() ? nullptr : ToWide(a.Str(2)).c_str(),
                MAX_PATH, buf, &filePart);
            result = buf;
            a.FarPtr(4, sel, off);
            bufSize = a.Word(3);
            if (sel && bufSize > result.size())
                WriteGuestStr(sel, off, FromWide(result), bufSize);
            out = n;
            return true;
        }
        ApiArgs a(name == "GetFullPathName" ? std::vector<int>{4, 2, 4, 4}
                                            : std::vector<int>{4, 4, 2});
        wchar_t buf[MAX_PATH] = {};
        DWORD n = 0;
        if (name == "GetShortPathName")
            n = GetShortPathNameW(GuestWidePath(a.Str(0)).c_str(), buf,
                                  MAX_PATH);
        else if (name == "GetLongPathName")
            n = GetLongPathNameW(GuestWidePath(a.Str(0)).c_str(), buf,
                                 MAX_PATH);
        else {
            LPWSTR filePart = nullptr;
            n = GetFullPathNameW(GuestWidePath(a.Str(0)).c_str(), MAX_PATH,
                                 buf, &filePart);
            uint16_t fSel, fOff; a.FarPtr(3, fSel, fOff);
            if (fSel && filePart) {
                // filePart guest 指標近似指向緩衝內偏移
                uint16_t bufSel, bufOff; a.FarPtr(2, bufSel, bufOff);
                g_mem.Write16(fSel, fOff,
                              (uint16_t)(bufOff + (filePart - buf)));
                g_mem.Write16(fSel, (uint16_t)(fOff + 2), bufSel);
            }
        }
        result = buf;
        if (name == "GetFullPathName") {
            a.FarPtr(2, sel, off);
            bufSize = a.Word(1);
        } else {
            a.FarPtr(1, sel, off);
            bufSize = a.Word(2);
        }
        if (sel && bufSize > result.size())
            WriteGuestStr(sel, off, FromWide(result), bufSize);
        out = n;
        return true;
    }
    if (name == "CreatePipe") {
        ApiArgs a({4, 4, 4, 2});
        HANDLE readPipe = nullptr, writePipe = nullptr;
        BOOL ok = CreatePipe(&readPipe, &writePipe, nullptr, a.Word(3));
        uint16_t sel, off;
        a.FarPtr(0, sel, off);
        if (sel) g_mem.Write16(sel, off,
                               ok ? GuestWin32Handle(readPipe, "pipe") : 0);
        a.FarPtr(1, sel, off);
        if (sel) g_mem.Write16(sel, off,
                               ok ? GuestWin32Handle(writePipe, "pipe") : 0);
        out = ok;
        return true;
    }
    if (name == "DuplicateHandle") {
        ApiArgs a({2, 2, 2, 4, 4, 2, 4});
        HANDLE src = HostWin32Handle(a.Word(1));
        HANDLE dup = nullptr;
        BOOL ok = src && DuplicateHandle(GetCurrentProcess(), src,
                                         GetCurrentProcess(), &dup,
                                         a.Dword(4), a.Word(5), a.Dword(6));
        uint16_t sel, off; a.FarPtr(3, sel, off);
        if (sel)
            g_mem.Write16(sel, off, ok ? GuestWin32Handle(dup, "dup") : 0);
        out = ok;
        return true;
    }
    if (name == "GetHandleInformation" || name == "SetHandleInformation") {
        ApiArgs a(name == "GetHandleInformation"
                      ? std::vector<int>{2, 4}
                      : std::vector<int>{2, 2, 2});
        HANDLE h = HostWin32Handle(a.Word(0));
        if (!h) { out = 0; return true; }
        if (name == "GetHandleInformation") {
            DWORD flags = 0;
            BOOL ok = GetHandleInformation(h, &flags);
            uint16_t sel, off; a.FarPtr(1, sel, off);
            WriteGuestDword(sel, off, flags);
            out = ok;
        } else out = SetHandleInformation(h, a.Word(1), a.Word(2));
        return true;
    }
    if (name == "GetProcessVersion") {
        ApiArgs a({4});
        out = 0x030A;  // 3.10
        return true;
    }
    if (name == "GetSystemDefaultLangID" || name == "GetUserDefaultLangID") {
        out = name == "GetSystemDefaultLangID" ? GetSystemDefaultLangID()
                                               : GetUserDefaultLangID();
        return true;
    }
    if (name == "GetACP" || name == "GetOEMCP") {
        out = name == "GetACP" ? 950 : GetOEMCP();
        return true;
    }
    if (name == "IsDBCSLeadByte") {
        ApiArgs a({2});
        out = IsDBCSLeadByteEx(950, (BYTE)a.Word(0));
        return true;
    }
    if (name == "GetCPInfo") {
        ApiArgs a({2, 4});
        uint16_t sel, off; a.FarPtr(1, sel, off);
        CPINFO info{};
        BOOL ok = GetCPInfo(a.Word(0) == CP_ACP ? 950 : a.Word(0), &info);
        if (ok && sel) {
            WriteGuestDword(sel, off, info.MaxCharSize);
            GuestWriteBytes(sel, (uint16_t)(off + 4), info.DefaultChar, 2);
            GuestWriteBytes(sel, (uint16_t)(off + 6), info.LeadByte, 12);
        }
        out = ok;
        return true;
    }
    if (name == "MultiByteToWideChar" || name == "WideCharToMultiByte") {
        // guest 寬字串以 UTF-16LE 存於 guest 記憶體
        if (name == "MultiByteToWideChar") {
            ApiArgs a({2, 4, 4, 2, 4, 2});
            uint16_t sSel, sOff, dSel, dOff;
            a.FarPtr(2, sSel, sOff);
            a.FarPtr(4, dSel, dOff);
            std::string s;
            int srcLen = (int16_t)a.Word(3);
            if (srcLen < 0) s = g_mem.ReadStr(sSel, sOff);
            else
                for (int i = 0; i < srcLen; ++i)
                    s.push_back((char)g_mem.Read8(sSel, (uint16_t)(sOff + i)));
            UINT cp = a.Word(0) == CP_ACP ? 950 : a.Word(0);
            int need = MultiByteToWideChar(cp, a.Dword(1), s.data(),
                                           (int)s.size(), nullptr, 0);
            if (dSel && a.Word(5) >= need && need > 0) {
                std::wstring w(need, 0);
                MultiByteToWideChar(cp, a.Dword(1), s.data(),
                                    (int)s.size(), w.data(), need);
                for (int i = 0; i < need; ++i)
                    g_mem.Write16(dSel, (uint16_t)(dOff + i * 2), w[i]);
            }
            out = need;
        } else {
            ApiArgs a({2, 4, 4, 2, 4, 2, 4, 4});
            uint16_t sSel, sOff, dSel, dOff;
            a.FarPtr(2, sSel, sOff);
            a.FarPtr(4, dSel, dOff);
            std::wstring w;
            int srcLen = (int16_t)a.Word(3);
            if (srcLen < 0) {
                for (int i = 0;; ++i) {
                    uint16_t ch =
                        g_mem.Read16(sSel, (uint16_t)(sOff + i * 2));
                    if (!ch) break;
                    w.push_back(ch);
                }
            } else
                for (int i = 0; i < srcLen; ++i)
                    w.push_back(g_mem.Read16(sSel, (uint16_t)(sOff + i * 2)));
            UINT cp = a.Word(0) == CP_ACP ? 950 : a.Word(0);
            int need = WideCharToMultiByte(cp, a.Dword(1), w.data(),
                                           (int)w.size(), nullptr, 0,
                                           nullptr, nullptr);
            if (dSel && a.Word(5) >= need && need > 0) {
                std::string s(need, 0);
                WideCharToMultiByte(cp, a.Dword(1), w.data(),
                                    (int)w.size(), s.data(), need,
                                    nullptr, nullptr);
                GuestWriteBytes(dSel, dOff, s.data(), need);
            }
            out = need;
        }
        return true;
    }
    if (name == "LCMapString") {
        ApiArgs a({4, 4, 4, 2, 4, 2});
        uint16_t sSel, sOff, dSel, dOff;
        a.FarPtr(2, sSel, sOff);
        a.FarPtr(4, dSel, dOff);
        std::string s;
        int srcLen = (int16_t)a.Word(3);
        if (srcLen < 0) s = g_mem.ReadStr(sSel, sOff);
        else
            for (int i = 0; i < srcLen; ++i)
                s.push_back((char)g_mem.Read8(sSel, (uint16_t)(sOff + i)));
        std::wstring w = ToWide(s);
        int need = LCMapStringW(a.Dword(0), a.Dword(1), w.c_str(),
                                (int)w.size(), nullptr, 0);
        if (dSel && a.Word(5) > 0 && need > 0) {
            std::wstring result(need, 0);
            LCMapStringW(a.Dword(0), a.Dword(1), w.c_str(), (int)w.size(),
                         result.data(), need);
            WriteGuestStr(dSel, dOff, FromWide(result), a.Word(5));
        }
        out = need;
        return true;
    }
    if (name == "GetStringTypeA") {
        ApiArgs a({4, 4, 4, 2, 4});
        uint16_t sSel, sOff, dSel, dOff;
        a.FarPtr(2, sSel, sOff);
        a.FarPtr(4, dSel, dOff);
        std::string s;
        int srcLen = (int16_t)a.Word(3);
        if (srcLen < 0) s = g_mem.ReadStr(sSel, sOff);
        else
            for (int i = 0; i < srcLen; ++i)
                s.push_back((char)g_mem.Read8(sSel, (uint16_t)(sOff + i)));
        std::wstring w = ToWide(s);
        std::vector<WORD> types(w.size());
        BOOL ok = GetStringTypeW(a.Dword(0), w.c_str(), (int)w.size(),
                                 types.data());
        if (ok && dSel)
            for (size_t i = 0; i < types.size(); ++i)
                g_mem.Write16(dSel, (uint16_t)(dOff + i * 2), types[i]);
        out = ok;
        return true;
    }
    if (name == "CompareString") {
        ApiArgs a({4, 4, 4, 2, 4, 2});
        std::wstring w1 = ToWide(a.Str(2)), w2 = ToWide(a.Str(4));
        out = CompareStringW(a.Dword(0), a.Dword(1), w1.c_str(),
                             (int16_t)a.Word(3) < 0 ? -1 : (int)w1.size(),
                             w2.c_str(),
                             (int16_t)a.Word(5) < 0 ? -1 : (int)w2.size());
        return true;
    }
    if (name == "GetLocaleInfo" || name == "SetLocaleInfo") {
        ApiArgs a(name == "GetLocaleInfo" ? std::vector<int>{4, 4, 4, 2}
                                          : std::vector<int>{4, 4, 4});
        if (name == "GetLocaleInfo") {
            uint16_t sel, off; a.FarPtr(2, sel, off);
            wchar_t buf[512] = {};
            int n = GetLocaleInfoW(a.Dword(0), a.Dword(1), buf, 512);
            if (sel && a.Word(3))
                WriteGuestStr(sel, off, FromWide(buf), a.Word(3));
            out = n;
        } else
            out = SetLocaleInfoW(a.Dword(0), a.Dword(1),
                                 ToWide(a.Str(2)).c_str());
        return true;
    }
    if (name == "GetDateFormat" || name == "GetTimeFormat" ||
        name == "GetNumberFormat" || name == "GetCurrencyFormat") {
        ApiArgs a({4, 4, 4, 4, 4, 2});
        uint16_t dSel, dOff; a.FarPtr(4, dSel, dOff);
        wchar_t buf[512] = {};
        int n = 0;
        if (name == "GetDateFormat" || name == "GetTimeFormat") {
            uint16_t sSel, sOff; a.FarPtr(2, sSel, sOff);
            SYSTEMTIME st{};
            const SYSTEMTIME* pst = nullptr;
            if (sSel) {
                st = ReadGuestSystemTime(sSel, sOff);
                pst = &st;
            }
            std::wstring fmt = ToWide(a.Str(3));
            n = name == "GetDateFormat"
                    ? GetDateFormatW(a.Dword(0), a.Dword(1), pst,
                                     fmt.empty() ? nullptr : fmt.c_str(),
                                     buf, 512)
                    : GetTimeFormatW(a.Dword(0), a.Dword(1), pst,
                                     fmt.empty() ? nullptr : fmt.c_str(),
                                     buf, 512);
        } else {
            std::wstring value = ToWide(a.Str(2));
            n = name == "GetNumberFormat"
                    ? GetNumberFormatW(a.Dword(0), a.Dword(1), value.c_str(),
                                       nullptr, buf, 512)
                    : GetCurrencyFormatW(a.Dword(0), a.Dword(1),
                                         value.c_str(), nullptr, buf, 512);
        }
        if (dSel && a.Word(5))
            WriteGuestStr(dSel, dOff, FromWide(buf), a.Word(5));
        out = n;
        return true;
    }
    if (name == "EnumSystemLocales" || name == "EnumCalendarInfo" ||
        name == "IsValidLocale" || name == "GetCalendarInfo" ||
        name == "SetCalendarInfo") {
        if (name == "IsValidLocale") {
            ApiArgs a({4, 4});
            out = IsValidLocale(a.Dword(0), a.Dword(1));
            return true;
        }
        if (name == "GetCalendarInfo" || name == "SetCalendarInfo") {
            ApiArgs a(name == "GetCalendarInfo"
                          ? std::vector<int>{4, 4, 4, 4, 2, 4}
                          : std::vector<int>{4, 4, 4, 4});
            if (name == "GetCalendarInfo") {
                uint16_t sel, off; a.FarPtr(3, sel, off);
                wchar_t buf[512] = {};
                DWORD value = 0;
                int n = GetCalendarInfoW(a.Dword(0), a.Dword(1), a.Dword(2),
                                         buf, 512, &value);
                if (sel && a.Word(4))
                    WriteGuestStr(sel, off, FromWide(buf), a.Word(4));
                uint16_t vSel, vOff; a.FarPtr(5, vSel, vOff);
                WriteGuestDword(vSel, vOff, value);
                out = n;
            } else
                out = SetCalendarInfoW(a.Dword(0), a.Dword(1), a.Dword(2),
                                       ToWide(a.Str(3)).c_str());
            return true;
        }
        // Enum*：guest 回呼逐筆（locale 字串 / calendar 字串）
        ApiArgs a(name == "EnumSystemLocales" ? std::vector<int>{4, 4}
                                              : std::vector<int>{4, 4, 4, 4});
        uint32_t proc = a.Dword(0);
        if (!proc) { out = 0; return true; }
        std::vector<std::wstring> items;
        if (name == "EnumSystemLocales") {
            struct Ctx { std::vector<std::wstring>* items; };
            Ctx ctx{&items};
            EnumSystemLocalesEx(
                [](LPWSTR locale, DWORD, LPARAM param) -> BOOL {
                    ((Ctx*)param)->items->push_back(locale);
                    return TRUE;
                },
                LOCALE_ALL, (LPARAM)&ctx, nullptr);
            if (items.empty()) items.push_back(L"00000404");
        } else {
            items = {L"1", L"2"};
        }
        uint16_t bufSel = g_mem.Alloc(512);
        int count = 0;
        for (auto& item : items) {
            WriteGuestStr(bufSel, 0, FromWide(item), 512);
            uint32_t r = CallGuest((uint16_t)(proc >> 16),
                                   (uint16_t)(proc & 0xFFFF),
                                   {bufSel, 0});
            ++count;
            if (!r) break;
            if (count >= 64) break;
        }
        g_mem.Free(bufSel);
        out = 1;
        return true;
    }
    if (name == "GetTempPath") {
        ApiArgs a({2, 4});
        uint16_t sel, off; a.FarPtr(1, sel, off);
        wchar_t buf[MAX_PATH] = {};
        DWORD n = GetTempPathW(MAX_PATH, buf);
        if (sel && a.Word(0))
            WriteGuestStr(sel, off, FromWide(buf), a.Word(0));
        out = n;
        return true;
    }
    if (name == "GetSystemWindowsDirectory" ||
        name == "GetSystemDirectoryA" || name == "GetWindowsDirectoryA") {
        ApiArgs a({4, 2});
        uint16_t sel, off; a.FarPtr(0, sel, off);
        wchar_t buf[MAX_PATH] = {};
        UINT n = name == "GetSystemWindowsDirectory"
                     ? GetSystemWindowsDirectoryW(buf, MAX_PATH)
                     : name == "GetSystemDirectoryA"
                           ? GetSystemDirectoryW(buf, MAX_PATH)
                           : GetWindowsDirectoryW(buf, MAX_PATH);
        if (sel && a.Word(1))
            WriteGuestStr(sel, off, FromWide(buf), a.Word(1));
        out = n;
        return true;
    }
    return false;
}


// ================= OLE 基本（第八輪） =================
// 最小路徑：初始化計數、GUID 字串轉換、版本、剪貼簿狀態、
// server/client 文件登錄記錄。物件建立/載入（OleCreate/OleLoad/
// CoCreateInstance/Stg* 等）回傳 E_NOTIMPL 並記錄（部分實作），
// 不假裝建立成功。HRESULT 以 DX:AX 回傳。
static const uint32_t OLE_E_NOTIMPL = 0x80004001;
static const uint32_t OLE_E_INVALIDARG = 0x80070057;
static std::map<uint16_t, std::string> g_oleServerDocs;
static std::map<uint16_t, std::string> g_oleClientDocs;
static uint16_t g_nextOleDoc = 0x6000;
static bool g_oleClipboardSet = false;

struct GuestGuid {
    uint32_t d1;
    uint16_t d2, d3;
    uint8_t d4[8];
};
static GuestGuid ReadGuestGuid(uint16_t sel, uint16_t off) {
    GuestGuid g{};
    g.d1 = ReadGuestDword(sel, off);
    g.d2 = g_mem.Read16(sel, (uint16_t)(off + 4));
    g.d3 = g_mem.Read16(sel, (uint16_t)(off + 6));
    for (int i = 0; i < 8; ++i)
        g.d4[i] = g_mem.Read8(sel, (uint16_t)(off + 8 + i));
    return g;
}
static void WriteGuestGuid(uint16_t sel, uint16_t off, const GuestGuid& g) {
    if (!sel) return;
    WriteGuestDword(sel, off, g.d1);
    g_mem.Write16(sel, (uint16_t)(off + 4), g.d2);
    g_mem.Write16(sel, (uint16_t)(off + 6), g.d3);
    for (int i = 0; i < 8; ++i)
        g_mem.Write8(sel, (uint16_t)(off + 8 + i), g.d4[i]);
}
static std::string GuidToString(const GuestGuid& g) {
    char buf[64];
    snprintf(buf, sizeof(buf),
             "{%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}", g.d1,
             g.d2, g.d3, g.d4[0], g.d4[1], g.d4[2], g.d4[3], g.d4[4],
             g.d4[5], g.d4[6], g.d4[7]);
    return buf;
}
static bool GuidFromString(const std::string& s, GuestGuid& g) {
    unsigned int d1, d2, d3, b[8];
    const char* p = s.c_str();
    if (*p == '{') ++p;
    int n = sscanf(p, "%8x-%4x-%4x-%2x%2x-%2x%2x%2x%2x%2x%2x", &d1, &d2,
                   &d3, &b[0], &b[1], &b[2], &b[3], &b[4], &b[5], &b[6],
                   &b[7]);
    if (n != 11) return false;
    g.d1 = d1;
    g.d2 = (uint16_t)d2;
    g.d3 = (uint16_t)d3;
    for (int i = 0; i < 8; ++i) g.d4[i] = (uint8_t)b[i];
    return true;
}

static bool DispatchApi8Ole(const std::string& name, const Import& im,
                            uint32_t& out) {
    (void)im;
    if (name == "OleBuildVersion" || name == "CoBuildVersion") {
        out = (2u << 16) | 1;  // OLE 2.01
        return true;
    }
    if (name == "OleInitialize" || name == "CoInitialize") {
        ApiArgs a({4});
        if (name == "OleInitialize") ++g_oleInitCount;
        else ++g_coInitCount;
        out = 0;  // S_OK
        return true;
    }
    if (name == "OleUninitialize" || name == "CoUninitialize") {
        if (name == "OleUninitialize" && g_oleInitCount > 0)
            --g_oleInitCount;
        if (name == "CoUninitialize" && g_coInitCount > 0) --g_coInitCount;
        out = 0;
        return true;
    }
    if (name == "CoGetMalloc" || name == "OleGetMalloc") {
        ApiArgs a(name == "CoGetMalloc" ? std::vector<int>{4, 4}
                                        : std::vector<int>{4, 4});
        uint16_t sel, off; a.FarPtr(1, sel, off);
        // IMalloc 介面指標近似：回傳假 far ptr（呼叫 vtable 未支援）
        if (sel) {
            g_mem.Write16(sel, off, 0);
            g_mem.Write16(sel, (uint16_t)(off + 2), 0xE100);
        }
        out = 0;
        return true;
    }
    if (name == "CoCreateGuid") {
        ApiArgs a({4});
        uint16_t sel, off; a.FarPtr(0, sel, off);
        GuestGuid g{};
        // 以時間+計數產生近似 GUID（非密碼學隨機，明標）
        static uint32_t counter = 0;
        DWORD tick = GetTickCount();
        g.d1 = tick ^ (++counter * 2654435761u);
        g.d2 = (uint16_t)(tick >> 16);
        g.d3 = (uint16_t)(0x4000 | (counter & 0x0FFF));
        for (int i = 0; i < 8; ++i)
            g.d4[i] = (uint8_t)((tick >> (i * 4)) ^ (counter * (i + 7)));
        g.d4[0] = (g.d4[0] & 0x3F) | 0x80;
        WriteGuestGuid(sel, off, g);
        out = 0;
        return true;
    }
    if (name == "StringFromGUID2") {
        ApiArgs a({4, 4, 2});
        uint16_t gSel, gOff, sSel, sOff;
        a.FarPtr(0, gSel, gOff);
        a.FarPtr(1, sSel, sOff);
        std::string s = GuidToString(ReadGuestGuid(gSel, gOff));
        if (sSel && a.Word(2) > (int)s.size())
            WriteGuestStr(sSel, sOff, s, a.Word(2));
        out = (uint32_t)s.size() + 1;
        return true;
    }
    if (name == "CLSIDFromString" || name == "IIDFromString" ||
        name == "GUIDFromString") {
        ApiArgs a({4, 4});
        uint16_t sel, off; a.FarPtr(1, sel, off);
        GuestGuid g{};
        if (!GuidFromString(a.Str(0), g)) {
            out = OLE_E_INVALIDARG;
            return true;
        }
        WriteGuestGuid(sel, off, g);
        out = 0;
        return true;
    }
    if (name == "StringFromCLSID" || name == "ProgIDFromCLSID") {
        ApiArgs a({4, 4});
        uint16_t gSel, gOff, sSel, sOff;
        a.FarPtr(0, gSel, gOff);
        a.FarPtr(1, sSel, sOff);
        // 回傳指向 guest 靜態緩衝的字串 far ptr（CoTaskMem 近似）
        static uint16_t strSel = 0;
        if (!strSel) strSel = g_mem.Alloc(512);
        std::string s = name == "StringFromCLSID"
                            ? GuidToString(ReadGuestGuid(gSel, gOff))
                            : "Win16Layer.Object";
        WriteGuestStr(strSel, 0, s, 512);
        if (sSel) {
            g_mem.Write16(sSel, sOff, 0);
            g_mem.Write16(sSel, (uint16_t)(sOff + 2), strSel);
        }
        out = 0;
        return true;
    }
    if (name == "CLSIDFromProgID") {
        ApiArgs a({4, 4});
        uint16_t sel, off; a.FarPtr(1, sel, off);
        // 未知 ProgID：回傳零 CLSID + REGDB_E_CLASSNOTREG
        GuestGuid g{};
        WriteGuestGuid(sel, off, g);
        Logf("[OLE] CLSIDFromProgID \"%s\" 未登錄\n", a.Str(0).c_str());
        out = 0x80040154;
        return true;
    }
    if (name == "IsEqualGUID") {
        ApiArgs a({4, 4});
        uint16_t s1, o1, s2, o2;
        a.FarPtr(0, s1, o1);
        a.FarPtr(1, s2, o2);
        GuestGuid g1 = ReadGuestGuid(s1, o1), g2 = ReadGuestGuid(s2, o2);
        out = memcmp(&g1, &g2, sizeof(GuestGuid)) == 0 ? 1 : 0;
        return true;
    }
    if (name == "CoFileTimeToDosDateTime" ||
        name == "CoDosDateTimeToFileTime") {
        if (name == "CoFileTimeToDosDateTime") {
            ApiArgs a({4, 4, 4});
            uint16_t sSel, sOff, dSel, dOff, tSel, tOff;
            a.FarPtr(0, sSel, sOff);
            a.FarPtr(1, dSel, dOff);
            a.FarPtr(2, tSel, tOff);
            FILETIME ft = ReadGuestFileTime(sSel, sOff);
            WORD date = 0, time = 0;
            BOOL ok = FileTimeToDosDateTime(&ft, &date, &time);
            if (dSel) g_mem.Write16(dSel, dOff, date);
            if (tSel) g_mem.Write16(tSel, tOff, time);
            out = ok ? 0 : OLE_E_INVALIDARG;
        } else {
            ApiArgs a({2, 2, 4});
            uint16_t sel, off; a.FarPtr(2, sel, off);
            FILETIME ft{};
            BOOL ok = DosDateTimeToFileTime(a.Word(0), a.Word(1), &ft);
            if (ok) WriteGuestFileTime(sel, off, ft);
            out = ok ? 0 : OLE_E_INVALIDARG;
        }
        return true;
    }
    if (name == "CoFileTimeNow") {
        ApiArgs a({4});
        uint16_t sel, off; a.FarPtr(0, sel, off);
        FILETIME ft{};
        GetSystemTimeAsFileTime(&ft);
        WriteGuestFileTime(sel, off, ft);
        out = 0;
        return true;
    }
    if (name == "CoGetCurrentProcess") {
        out = GetCurrentProcessId();
        return true;
    }
    if (name == "CoIsOle1Class") {
        ApiArgs a({4});
        out = 0;
        return true;
    }
    if (name == "CoGetTreatAsClass" || name == "CoTreatAsClass") {
        ApiArgs a({4, 4});
        uint16_t sel, off; a.FarPtr(1, sel, off);
        GuestGuid g{};
        WriteGuestGuid(sel, off, g);
        out = name == "CoTreatAsClass" ? 0 : 0x80040154;
        return true;
    }
    if (name == "CoLockObjectExternal" || name == "CoRegisterMessageFilter" ||
        name == "CoDisconnectObject") {
        out = 0;
        return true;
    }
    if (name == "CoIsHandlerConnected") {
        ApiArgs a({4});
        out = 0;
        return true;
    }
    if (name == "CoFreeUnusedLibraries" || name == "CoFreeAllLibraries") {
        out = 0;
        return true;
    }
    if (name == "CoLoadLibrary") {
        ApiArgs a({4, 2});
        std::string err;
        NeModule* dll = LoadGuestDll(a.Str(0), err);
        out = dll ? dll->handle : 0;
        return true;
    }
    if (name == "CoFreeLibrary") {
        ApiArgs a({2});
        out = 0;
        return true;
    }
    if (name == "IsValidPtrIn" || name == "IsValidPtrOut" ||
        name == "IsValidInterface" || name == "IsValidIid") {
        ApiArgs a(name == "IsValidInterface" || name == "IsValidIid"
                      ? std::vector<int>{4}
                      : std::vector<int>{4, 2});
        uint16_t sel, off; a.FarPtr(0, sel, off);
        out = sel && g_mem.Valid(sel) ? 1 : 0;
        return true;
    }
    if (name == "ResultFromScode" || name == "GetScode") {
        ApiArgs a({4});
        out = a.Dword(0);
        return true;
    }
    if (name == "CoCreateStandardMalloc") {
        ApiArgs a({4, 4});
        uint16_t sel, off; a.FarPtr(1, sel, off);
        if (sel) {
            g_mem.Write16(sel, off, 0);
            g_mem.Write16(sel, (uint16_t)(off + 2), 0xE100);
        }
        out = 0;
        return true;
    }
    if (name == "CoGetStandardMarshal" || name == "CoMarshalInterface" ||
        name == "CoUnmarshalInterface" || name == "CoReleaseMarshalData" ||
        name == "CoRegisterClassObject" || name == "CoRevokeClassObject" ||
        name == "CoGetClassObject" || name == "CoCreateInstance") {
        Logf("[OLE] %s 未實作物件建立/封送，回傳 E_NOTIMPL（部分實作）\n",
             name.c_str());
        out = OLE_E_NOTIMPL;
        return true;
    }
    // ---- OLE2 物件/剪貼簿/登錄 ----
    if (name == "OleQueryCreateFromData" ||
        name == "OleQueryLinkFromData") {
        ApiArgs a({4});
        out = 1;  // S_OK 近似（資料物件存在時）
        return true;
    }
    if (name == "OleSetClipboard" || name == "OleGetClipboard" ||
        name == "OleFlushClipboard" || name == "OleIsCurrentClipboard") {
        if (name == "OleSetClipboard") {
            ApiArgs a({4});
            g_oleClipboardSet = a.Dword(0) != 0;
            out = 0;
        } else if (name == "OleGetClipboard") {
            ApiArgs a({4});
            uint16_t sel, off; a.FarPtr(0, sel, off);
            if (sel) WriteGuestDword(sel, off, 0);
            out = g_oleClipboardSet ? 0 : 0x800401D0;  // CLIPBRD_E_CANT_OPEN 近似
        } else if (name == "OleFlushClipboard") {
            out = 0;
        } else {
            ApiArgs a({4});
            out = g_oleClipboardSet ? 0 : 1;  // S_OK / S_FALSE
        }
        return true;
    }
    if (name == "OleTranslateAccelerator") {
        ApiArgs a({4, 4, 4});
        out = 1;  // S_FALSE：未處理
        return true;
    }
    if (name == "IsAccelerator") {
        ApiArgs a({2, 2, 4, 4});
        out = 0;
        return true;
    }
    if (name == "OleSetContainedObject" || name == "OleNoteObjectVisible") {
        ApiArgs a({4, 2});
        out = 0;
        return true;
    }
    if (name == "OleDuplicateData") {
        ApiArgs a({2, 2, 2});
        out = a.Word(0);
        return true;
    }
    if (name == "OleGetIconOfFile" || name == "OleGetIconOfClass") {
        ApiArgs a(name == "OleGetIconOfFile" ? std::vector<int>{4, 2}
                                             : std::vector<int>{4, 4, 2});
        out = 0;
        return true;
    }
    if (name == "GetClassFile") {
        ApiArgs a({4, 4});
        uint16_t sel, off; a.FarPtr(1, sel, off);
        GuestGuid g{};
        WriteGuestGuid(sel, off, g);
        out = 0x80040154;  // REGDB_E_CLASSNOTREG
        return true;
    }
    if (name == "OleRegGetUserType") {
        ApiArgs a({4, 2, 4});
        uint16_t sel, off; a.FarPtr(2, sel, off);
        static uint16_t strSel = 0;
        if (!strSel) strSel = g_mem.Alloc(256);
        WriteGuestStr(strSel, 0, "OLE 物件", 256);
        if (sel) {
            g_mem.Write16(sel, off, 0);
            g_mem.Write16(sel, (uint16_t)(off + 2), strSel);
        }
        out = 0;
        return true;
    }
    if (name == "OleRegGetMiscStatus") {
        ApiArgs a({4, 4, 4});
        uint16_t sel, off; a.FarPtr(2, sel, off);
        WriteGuestDword(sel, off, 0);
        out = 0;
        return true;
    }
    if (name == "ReadClassStg" || name == "ReadClassStm") {
        ApiArgs a({4, 4});
        uint16_t sel, off; a.FarPtr(1, sel, off);
        GuestGuid g{};
        WriteGuestGuid(sel, off, g);
        out = OLE_E_NOTIMPL;
        return true;
    }
    if (name == "WriteClassStg" || name == "WriteClassStm") {
        ApiArgs a({4, 4});
        out = OLE_E_NOTIMPL;
        return true;
    }
    if (name == "CreateDataAdviseHolder" ||
        name == "CreateOleAdviseHolder") {
        ApiArgs a({4});
        uint16_t sel, off; a.FarPtr(0, sel, off);
        if (sel) {
            g_mem.Write16(sel, off, 0);
            g_mem.Write16(sel, (uint16_t)(off + 2), 0xE110);
        }
        out = 0;
        return true;
    }
    if (name == "OleCreateMenuDescriptor") {
        ApiArgs a({2, 4});
        out = a.Word(0);  // 回傳原選單 handle 近似
        return true;
    }
    if (name == "OleSetMenuDescriptor") {
        ApiArgs a({2, 2, 2, 2, 2});
        out = 0;
        return true;
    }
    if (name == "OleDestroyMenuDescriptor") {
        ApiArgs a({2});
        out = 0;
        return true;
    }
    if (name == "RegisterDragDrop" || name == "RevokeDragDrop") {
        ApiArgs a(name == "RegisterDragDrop" ? std::vector<int>{2, 4}
                                             : std::vector<int>{2});
        out = 0;  // 記錄成功，實際拖放未接（明標部分）
        return true;
    }
    if (name == "OleRun" || name == "OleIsRunning" ||
        name == "OleLockRunning") {
        ApiArgs a(name == "OleLockRunning" ? std::vector<int>{4, 2, 2}
                                           : std::vector<int>{4});
        out = name == "OleIsRunning" ? 0 : 0;
        return true;
    }
    if (name == "ReleaseStgMedium") {
        ApiArgs a({4});
        out = 0;
        return true;
    }
    if (name == "CreateStreamOnHGlobal" ||
        name == "CreateILockBytesOnHGlobal") {
        ApiArgs a({2, 2, 4});
        uint16_t sel, off; a.FarPtr(2, sel, off);
        if (sel) {
            g_mem.Write16(sel, off, 0);
            g_mem.Write16(sel, (uint16_t)(off + 2), 0xE120);
        }
        out = 0;
        return true;
    }
    if (name == "GetHGlobalFromStream" ||
        name == "GetHGlobalFromILockBytes") {
        ApiArgs a({4, 4});
        uint16_t sel, off; a.FarPtr(1, sel, off);
        if (sel) g_mem.Write16(sel, off, 0);
        out = OLE_E_NOTIMPL;
        return true;
    }
    if (name == "OleGetAutoConvert" || name == "OleSetAutoConvert" ||
        name == "GetConvertStg" || name == "SetConvertStg" ||
        name == "OleDoAutoConvert") {
        ApiArgs a({4, 4});
        out = name == "OleSetAutoConvert" || name == "SetConvertStg" ||
                      name == "OleDoAutoConvert"
                  ? 0
                  : 1;  // S_FALSE
        return true;
    }
    if (name == "WriteFmtUserTypeStg" || name == "ReadFmtUserTypeStg" ||
        name == "WriteOleStg" || name == "ReadOleStg" ||
        name == "SetDocumentBitStg" || name == "GetDocumentBitStg" ||
        name == "OleConvertIStorageToOLESTREAM" ||
        name == "OleConvertOLESTREAMToIStorage" ||
        name == "OleConvertIStorageToOLESTREAMEx" ||
        name == "OleConvertOLESTREAMToIStorageEx") {
        Logf("[OLE] %s 未實作儲存轉換，回傳 E_NOTIMPL（部分實作）\n",
             name.c_str());
        out = OLE_E_NOTIMPL;
        return true;
    }
    if (name == "BindMoniker" || name == "MkParseDisplayName" ||
        name == "CreateBindCtx" || name == "CreateItemMoniker" ||
        name == "CreateFileMoniker" || name == "CreateGenericComposite" ||
        name == "CreateAntiMoniker" || name == "CreatePointerMoniker" ||
        name == "MonikerRelativePathTo" ||
        name == "MonikerCommonPrefixWith" || name == "GetRunningObjectTable" ||
        name == "ReadStringStream" || name == "WriteStringStream" ||
        name == "OpenOrCreateStream" || name == "OleCreateStaticFromData" ||
        name == "OleCreateDefaultHandler" ||
        name == "OleCreateEmbeddingHelper" || name == "CreateDataCache" ||
        name == "OleRegEnumFormatEtc" || name == "OleRegEnumVerbs" ||
        name == "OleGetEnumFormatEtc" ||
        name == "OleMetafilePictFromIconAndLabel") {
        Logf("[OLE] %s 最小路徑未建立物件，回傳 E_NOTIMPL（部分實作）\n",
             name.c_str());
        out = OLE_E_NOTIMPL;
        return true;
    }
    if (name == "OleCreateFromFile" || name == "OleCreateLinkToFile" ||
        name == "OleCreate" || name == "OleCreateLink" ||
        name == "OleCreateFromData" || name == "OleCreateLinkFromData" ||
        name == "OleLoad" || name == "OleSave" || name == "OleDraw" ||
        name == "DoDragDrop" || name == "OleSaveToStream" ||
        name == "OleLoadFromStream") {
        Logf("[OLE] %s 未實作物件建立/載入，回傳 E_NOTIMPL（部分實作）\n",
             name.c_str());
        out = OLE_E_NOTIMPL;
        return true;
    }
    if (name == "StgCreateDocfile" || name == "StgCreateDocfileOnILockBytes" ||
        name == "StgOpenStorage" || name == "StgOpenStorageOnILockBytes" ||
        name == "StgIsStorageFile" || name == "StgIsStorageILockBytes" ||
        name == "StgSetTimes") {
        if (name == "StgIsStorageFile") {
            ApiArgs a({4});
            std::wstring path = GuestWidePath(a.Str(0));
            DWORD attr = GetFileAttributesW(path.c_str());
            out = attr == INVALID_FILE_ATTRIBUTES ? 0x80030002 : 1;
            return true;
        }
        Logf("[OLE] %s 未實作複合文件，回傳 E_NOTIMPL（部分實作）\n",
             name.c_str());
        out = OLE_E_NOTIMPL;
        return true;
    }
    // ---- OLECLI（OLE 1.0 client）----
    if (name == "OleQueryClientVersion") {
        out = (1u << 16) | 0;  // 1.00
        return true;
    }
    if (name == "OleIsDcMeta") {
        ApiArgs a({2});
        out = 0;
        return true;
    }
    if (name == "OleQueryCreateFromClip" ||
        name == "OleQueryLinkFromClip") {
        out = 1;  // OLE_OK 近似
        return true;
    }
    if (name == "OleRegisterClientDoc") {
        ApiArgs a({4, 4, 4, 4});  // LPCSTR, LPCSTR, LONG reserved, LHANDLE FAR*
        uint16_t doc = g_nextOleDoc++;
        g_oleClientDocs[doc] = a.Str(1);
        uint16_t sel, off; a.FarPtr(3, sel, off);
        if (sel) g_mem.Write16(sel, off, doc);
        out = 0;  // OLE_OK
        return true;
    }
    if (name == "OleRevokeClientDoc" || name == "OleRevertClientDoc" ||
        name == "OleSavedClientDoc") {
        ApiArgs a({4});  // LHANDLE (LONG)
        if (name == "OleRevokeClientDoc")
            g_oleClientDocs.erase(a.Word(0));
        out = 0;
        return true;
    }
    if (name == "OleRenameClientDoc") {
        ApiArgs a({4, 4});  // LHANDLE, LPCSTR
        g_oleClientDocs[a.Word(0)] = a.Str(1);
        out = 0;
        return true;
    }
    if (name == "OleLockServer" || name == "OleUnlockServer") {
        out = 0;
        return true;
    }
    if (name == "OleDelete" || name == "OleClone" ||
        name == "OleCopyFromLink" || name == "OleEqual" ||
        name == "OleCreateLinkFromClip" || name == "OleCreateFromClip" ||
        name == "OleCopyToClipboard" || name == "OleQueryType" ||
        name == "OleSetHostNames" || name == "OleSetTargetDevice" ||
        name == "OleSetBounds" || name == "OleQueryBounds" ||
        name == "OleQueryOpen" || name == "OleActivate" ||
        name == "OleUpdate" || name == "OleReconnect" ||
        name == "OleGetLinkUpdateOptions" ||
        name == "OleSetLinkUpdateOptions" || name == "OleEnumFormats" ||
        name == "OleClose" || name == "OleGetData" || name == "OleSetData" ||
        name == "OleQueryProtocol" || name == "OleQueryOutOfDate" ||
        name == "OleObjectConvert" || name == "OleCreateFromTemplate" ||
        name == "OleQueryReleaseStatus" || name == "OleQueryReleaseError" ||
        name == "OleQueryReleaseMethod" || name == "OleRelease" ||
        name == "OleRename" || name == "OleEnumObjects" ||
        name == "OleQueryName" || name == "OleSetColorScheme" ||
        name == "OleRequestData" || name == "OleQuerySize" ||
        name == "OleExecute" || name == "OleCreateInvisible") {
        Logf("[OLECLI] %s 未實作 OLE1 物件操作，回傳 OLE_ERROR_OBJECT"
             "（部分實作）\n", name.c_str());
        out = 3;  // OLE_ERROR_OBJECT
        return true;
    }
    // ---- OLESVR（OLE 1.0 server）----
    if (name == "OleQueryServerVersion") {
        out = (1u << 16) | 0;
        return true;
    }
    if (name == "OleRegisterServer") {
        // (LPCSTR, LPOLESERVER, LHANDLE FAR*, HINSTANCE, OLE_SERVER_USE)
        // LHANDLE 為 LONG；第十三輪修正舊 {4,4,4,2,4}/FarPtr(4) 佈局錯誤
        ApiArgs a({4, 4, 4, 2, 2});
        uint16_t sel, off; a.FarPtr(2, sel, off);
        if (sel) g_mem.Write16(sel, off, 0x6100);
        out = 0;  // OLE_OK
        return true;
    }
    if (name == "OleRevokeServer" || name == "OleBlockServer" ||
        name == "OleUnblockServer") {
        ApiArgs a({4});  // LHANDLE (LONG)
        out = 0;
        return true;
    }
    if (name == "OleRegisterServerDoc") {
        ApiArgs a({4, 4, 4, 4});  // LHANDLE, LPCSTR, LPOLESERVERDOC, LHANDLE FAR*
        uint16_t doc = g_nextOleDoc++;
        g_oleServerDocs[doc] = a.Str(1);
        uint16_t sel, off; a.FarPtr(3, sel, off);
        if (sel) g_mem.Write16(sel, off, doc);
        out = 0;
        return true;
    }
    if (name == "OleRevokeServerDoc" || name == "OleRevertServerDoc" ||
        name == "OleSavedServerDoc") {
        ApiArgs a({4});  // LHANDLE (LONG)，低 word 為 doc id
        if (name == "OleRevokeServerDoc")
            g_oleServerDocs.erase(a.Word(0));
        out = 0;
        return true;
    }
    if (name == "OleRenameServerDoc") {
        ApiArgs a({4, 4});  // LHANDLE, LPCSTR
        g_oleServerDocs[a.Word(0)] = a.Str(1);
        out = 0;
        return true;
    }
    if (name == "OleRevokeObject") {
        ApiArgs a({4});
        out = 0;
        return true;
    }
    return false;
}


// ================= WinSock 1.1（第八輪） =================
// WINSOCK.DLL 攔截轉宿主 Winsock。socket handle 對映 guest uint16；
// sockaddr_in 16 bytes 佈局相同；hostent/servent/protoent 在 guest
// 靜態段組裝（far ptr 欄位指向 guest 字串）。
static std::map<uint16_t, SOCKET> g_sockets;
static std::map<SOCKET, uint16_t> g_socketsRev;
static int g_wsaLastError = 0;
static bool g_wsaStarted = false;
static uint16_t GuestSocket(SOCKET s) {
    if (s == INVALID_SOCKET) return 0xFFFF;
    auto it = g_socketsRev.find(s);
    if (it != g_socketsRev.end()) return it->second;
    uint16_t g = g_nextHandle++;
    g_sockets[g] = s;
    g_socketsRev[s] = g;
    return g;
}
static SOCKET HostSocket(uint16_t g) {
    auto it = g_sockets.find(g);
    return it == g_sockets.end() ? INVALID_SOCKET : it->second;
}
static int SockResult(int r) {
    if (r == SOCKET_ERROR) g_wsaLastError = WSAGetLastError();
    return r;
}
static void ReadGuestSockaddr(uint16_t sel, uint16_t off, sockaddr_in& addr) {
    memset(&addr, 0, sizeof(addr));
    GuestReadBytes(sel, off, &addr, 16);
}
static void WriteGuestSockaddr(uint16_t sel, uint16_t off,
                               const sockaddr_in& addr) {
    if (sel) GuestWriteBytes(sel, off, &addr, 16);
}
// guest hostent 組裝段（靜態重用）
static uint16_t g_hostentSel = 0;
static uint32_t BuildGuestHostent(const hostent* he) {
    if (!he) return 0;
    if (!g_hostentSel) g_hostentSel = g_mem.Alloc(0x1000);
    uint16_t sel = g_hostentSel;
    for (int i = 0; i < 0x1000; ++i) g_mem.Write8(sel, (uint16_t)i, 0);
    // hostent16: h_name(far) h_aliases(far) h_addrtype(w) h_length(w)
    // h_addr_list(far)
    WriteGuestStr(sel, 0x100, he->h_name ? he->h_name : "", 256);
    g_mem.Write16(sel, 0, 0x100);
    g_mem.Write16(sel, 2, sel);
    g_mem.Write16(sel, 4, 0x300);       // aliases 陣列（空，NULL 結尾）
    g_mem.Write16(sel, 6, sel);
    g_mem.Write16(sel, 8, (uint16_t)he->h_addrtype);
    g_mem.Write16(sel, 10, (uint16_t)he->h_length);
    g_mem.Write16(sel, 12, 0x200);      // addr_list 陣列
    g_mem.Write16(sel, 14, sel);
    int count = 0;
    if (he->h_addr_list)
        for (; he->h_addr_list[count] && count < 8; ++count) {
            uint16_t addrOff = (uint16_t)(0x220 + count * 16);
            GuestWriteBytes(sel, addrOff, he->h_addr_list[count],
                            he->h_length);
            g_mem.Write16(sel, (uint16_t)(0x200 + count * 4), addrOff);
            g_mem.Write16(sel, (uint16_t)(0x202 + count * 4), sel);
        }
    return ((uint32_t)sel << 16) | 0;
}
static uint32_t BuildGuestServent(const servent* se) {
    if (!se) return 0;
    if (!g_hostentSel) g_hostentSel = g_mem.Alloc(0x1000);
    uint16_t sel = g_hostentSel;
    for (int i = 0; i < 0x1000; ++i) g_mem.Write8(sel, (uint16_t)i, 0);
    // servent16: s_name(far) s_aliases(far) s_port(w) s_proto(far)
    WriteGuestStr(sel, 0x100, se->s_name ? se->s_name : "", 128);
    WriteGuestStr(sel, 0x180, se->s_proto ? se->s_proto : "", 64);
    g_mem.Write16(sel, 0, 0x100);
    g_mem.Write16(sel, 2, sel);
    g_mem.Write16(sel, 4, 0x300);
    g_mem.Write16(sel, 6, sel);
    g_mem.Write16(sel, 8, (uint16_t)se->s_port);
    g_mem.Write16(sel, 10, 0x180);
    g_mem.Write16(sel, 12, sel);
    return ((uint32_t)sel << 16) | 0;
}
static uint32_t BuildGuestProtoent(const protoent* pe) {
    if (!pe) return 0;
    if (!g_hostentSel) g_hostentSel = g_mem.Alloc(0x1000);
    uint16_t sel = g_hostentSel;
    for (int i = 0; i < 0x1000; ++i) g_mem.Write8(sel, (uint16_t)i, 0);
    // protoent16: p_name(far) p_aliases(far) p_proto(w)
    WriteGuestStr(sel, 0x100, pe->p_name ? pe->p_name : "", 128);
    g_mem.Write16(sel, 0, 0x100);
    g_mem.Write16(sel, 2, sel);
    g_mem.Write16(sel, 4, 0x300);
    g_mem.Write16(sel, 6, sel);
    g_mem.Write16(sel, 8, (uint16_t)pe->p_proto);
    return ((uint32_t)sel << 16) | 0;
}

static bool DispatchApi8SockTool(const std::string& name, const Import& im,
                                 uint32_t& out) {
    (void)im;
    // ================= WINSOCK =================
    if (name == "WSAStartup") {
        ApiArgs a({2, 4});
        WSADATA wsa{};
        int r = WSAStartup(a.Word(0), &wsa);
        uint16_t sel, off; a.FarPtr(1, sel, off);
        if (sel) {
            // WSADATA16: wVersion(w) wHighVersion(w) szDescription[257]
            // szSystemStatus[129] iMaxSockets(w) iMaxUdpDg(w) lpVendorInfo(far)
            g_mem.Write16(sel, off, wsa.wVersion);
            g_mem.Write16(sel, (uint16_t)(off + 2), wsa.wHighVersion);
            WriteGuestStr(sel, (uint16_t)(off + 4), wsa.szDescription, 257);
            WriteGuestStr(sel, (uint16_t)(off + 261), wsa.szSystemStatus,
                          129);
            g_mem.Write16(sel, (uint16_t)(off + 390), wsa.iMaxSockets);
            g_mem.Write16(sel, (uint16_t)(off + 392), wsa.iMaxUdpDg);
            g_mem.Write16(sel, (uint16_t)(off + 394), 0);
            g_mem.Write16(sel, (uint16_t)(off + 396), 0);
        }
        g_wsaStarted = r == 0;
        out = r;
        return true;
    }
    if (name == "WSACleanup") {
        out = WSACleanup();
        g_wsaStarted = false;
        return true;
    }
    if (name == "WSAGetLastError") {
        out = g_wsaLastError;
        return true;
    }
    if (name == "WSASetLastError") {
        ApiArgs a({2});
        g_wsaLastError = (int16_t)a.Word(0);
        WSASetLastError(g_wsaLastError);
        out = 0;
        return true;
    }
    if (name == "WSAIsBlocking") {
        out = 0;
        return true;
    }
    if (name == "WSACancelBlockingCall" || name == "WSAUnhookBlockingHook") {
        out = 0;
        return true;
    }
    if (name == "socket") {
        ApiArgs a({2, 2, 2});
        SOCKET s = socket((int16_t)a.Word(0), (int16_t)a.Word(1),
                          (int16_t)a.Word(2));
        if (s == INVALID_SOCKET) g_wsaLastError = WSAGetLastError();
        out = GuestSocket(s);
        return true;
    }
    if (name == "closesocket") {
        ApiArgs a({2});
        SOCKET s = HostSocket(a.Word(0));
        int r = s == INVALID_SOCKET ? SOCKET_ERROR : closesocket(s);
        if (r == 0) {
            g_sockets.erase(a.Word(0));
            g_socketsRev.erase(s);
        }
        out = SockResult(r);
        return true;
    }
    if (name == "bind" || name == "connect") {
        ApiArgs a({2, 4, 2});
        uint16_t sel, off; a.FarPtr(1, sel, off);
        sockaddr_in addr;
        ReadGuestSockaddr(sel, off, addr);
        SOCKET s = HostSocket(a.Word(0));
        int r = s == INVALID_SOCKET
                    ? SOCKET_ERROR
                    : name == "bind"
                          ? bind(s, (sockaddr*)&addr, sizeof(addr))
                          : connect(s, (sockaddr*)&addr, sizeof(addr));
        out = SockResult(r);
        return true;
    }
    if (name == "listen" || name == "shutdown") {
        ApiArgs a({2, 2});
        SOCKET s = HostSocket(a.Word(0));
        int r = s == INVALID_SOCKET
                    ? SOCKET_ERROR
                    : name == "listen" ? listen(s, (int16_t)a.Word(1))
                                       : shutdown(s, (int16_t)a.Word(1));
        out = SockResult(r);
        return true;
    }
    if (name == "accept") {
        ApiArgs a({2, 4, 4});
        uint16_t aSel, aOff, lSel, lOff;
        a.FarPtr(1, aSel, aOff);
        a.FarPtr(2, lSel, lOff);
        sockaddr_in addr{};
        int addrLen = sizeof(addr);
        SOCKET s = HostSocket(a.Word(0));
        SOCKET accepted = s == INVALID_SOCKET
                              ? INVALID_SOCKET
                              : accept(s, aSel ? (sockaddr*)&addr : nullptr,
                                       aSel ? &addrLen : nullptr);
        if (accepted == INVALID_SOCKET) g_wsaLastError = WSAGetLastError();
        else {
            WriteGuestSockaddr(aSel, aOff, addr);
            if (lSel) g_mem.Write16(lSel, lOff, (uint16_t)addrLen);
        }
        out = GuestSocket(accepted);
        return true;
    }
    if (name == "send" || name == "recv") {
        ApiArgs a({2, 4, 2, 2});
        uint16_t sel, off; a.FarPtr(1, sel, off);
        int len = (int16_t)a.Word(2);
        std::vector<char> buf(std::max(len, 0));
        SOCKET s = HostSocket(a.Word(0));
        int r = SOCKET_ERROR;
        if (s != INVALID_SOCKET && len >= 0) {
            if (name == "send") {
                GuestReadBytes(sel, off, buf.data(), len);
                r = send(s, buf.data(), len, (int16_t)a.Word(3));
            } else {
                r = recv(s, buf.data(), len, (int16_t)a.Word(3));
                if (r > 0) GuestWriteBytes(sel, off, buf.data(), r);
            }
        }
        out = SockResult(r);
        return true;
    }
    if (name == "sendto" || name == "recvfrom") {
        ApiArgs a(name == "sendto" ? std::vector<int>{2, 4, 2, 2, 4, 2}
                                   : std::vector<int>{2, 4, 2, 2, 4, 4});
        uint16_t bSel, bOff, aSel, aOff;
        a.FarPtr(1, bSel, bOff);
        a.FarPtr(4, aSel, aOff);
        int len = (int16_t)a.Word(2);
        std::vector<char> buf(std::max(len, 0));
        sockaddr_in addr{};
        SOCKET s = HostSocket(a.Word(0));
        int r = SOCKET_ERROR;
        if (s != INVALID_SOCKET && len >= 0) {
            if (name == "sendto") {
                GuestReadBytes(bSel, bOff, buf.data(), len);
                ReadGuestSockaddr(aSel, aOff, addr);
                r = sendto(s, buf.data(), len, (int16_t)a.Word(3),
                           aSel ? (sockaddr*)&addr : nullptr,
                           aSel ? (int)sizeof(addr) : 0);
            } else {
                uint16_t lSel, lOff; a.FarPtr(5, lSel, lOff);
                int addrLen = sizeof(addr);
                r = recvfrom(s, buf.data(), len, (int16_t)a.Word(3),
                             aSel ? (sockaddr*)&addr : nullptr,
                             aSel ? &addrLen : nullptr);
                if (r >= 0) {
                    GuestWriteBytes(bSel, bOff, buf.data(), r);
                    WriteGuestSockaddr(aSel, aOff, addr);
                    if (lSel) g_mem.Write16(lSel, lOff, (uint16_t)addrLen);
                }
            }
        }
        out = SockResult(r);
        return true;
    }
    if (name == "getpeername" || name == "getsockname") {
        ApiArgs a({2, 4, 4});
        uint16_t aSel, aOff, lSel, lOff;
        a.FarPtr(1, aSel, aOff);
        a.FarPtr(2, lSel, lOff);
        sockaddr_in addr{};
        int addrLen = sizeof(addr);
        SOCKET s = HostSocket(a.Word(0));
        int r = s == INVALID_SOCKET
                    ? SOCKET_ERROR
                    : name == "getpeername"
                          ? getpeername(s, (sockaddr*)&addr, &addrLen)
                          : getsockname(s, (sockaddr*)&addr, &addrLen);
        if (r == 0) {
            WriteGuestSockaddr(aSel, aOff, addr);
            if (lSel) g_mem.Write16(lSel, lOff, (uint16_t)addrLen);
        }
        out = SockResult(r);
        return true;
    }
    if (name == "getsockopt" || name == "setsockopt") {
        ApiArgs a(name == "getsockopt" ? std::vector<int>{2, 2, 2, 4, 4}
                                       : std::vector<int>{2, 2, 2, 4, 2});
        uint16_t vSel, vOff; a.FarPtr(3, vSel, vOff);
        SOCKET s = HostSocket(a.Word(0));
        int r = SOCKET_ERROR;
        if (s != INVALID_SOCKET && name == "getsockopt") {
            uint16_t lSel, lOff; a.FarPtr(4, lSel, lOff);
            int optLen = lSel ? (int16_t)g_mem.Read16(lSel, lOff) : 4;
            std::vector<char> buf(std::max(optLen, 0));
            r = getsockopt(s, (int16_t)a.Word(1), (int16_t)a.Word(2),
                           buf.data(), &optLen);
            if (r == 0) {
                GuestWriteBytes(vSel, vOff, buf.data(), optLen);
                if (lSel) g_mem.Write16(lSel, lOff, (uint16_t)optLen);
            }
        } else if (s != INVALID_SOCKET) {
            int optLen = (int16_t)a.Word(4);
            std::vector<char> buf(std::max(optLen, 0));
            GuestReadBytes(vSel, vOff, buf.data(), buf.size());
            r = setsockopt(s, (int16_t)a.Word(1), (int16_t)a.Word(2),
                           buf.data(), optLen);
        }
        out = SockResult(r);
        return true;
    }
    if (name == "ioctlsocket") {
        ApiArgs a({2, 4, 4});
        uint16_t sel, off; a.FarPtr(2, sel, off);
        u_long arg = ReadGuestDword(sel, off);
        SOCKET s = HostSocket(a.Word(0));
        int r = s == INVALID_SOCKET
                    ? SOCKET_ERROR
                    : ioctlsocket(s, (long)a.Dword(1), &arg);
        WriteGuestDword(sel, off, arg);
        out = SockResult(r);
        return true;
    }
    if (name == "select") {
        ApiArgs a({2, 4, 4, 4, 4});
        // fd_set16: fd_count(w) + fd_array[64](w)
        auto readSet = [&](int idx, fd_set& set) {
            FD_ZERO(&set);
            uint16_t sel, off; a.FarPtr(idx, sel, off);
            if (!sel) return false;
            int count = g_mem.Read16(sel, off);
            for (int i = 0; i < count && i < 64; ++i) {
                uint16_t g =
                    g_mem.Read16(sel, (uint16_t)(off + 2 + i * 2));
                SOCKET s = HostSocket(g);
                if (s != INVALID_SOCKET) FD_SET(s, &set);
            }
            return true;
        };
        auto writeSet = [&](int idx, const fd_set& set) {
            uint16_t sel, off; a.FarPtr(idx, sel, off);
            if (!sel) return;
            int count = 0;
            for (auto& kv : g_sockets) {
                if (FD_ISSET(kv.second, &set) && count < 64) {
                    g_mem.Write16(sel, (uint16_t)(off + 2 + count * 2),
                                  kv.first);
                    ++count;
                }
            }
            g_mem.Write16(sel, off, (uint16_t)count);
        };
        fd_set readSetFd, writeSetFd, exceptSetFd;
        bool hasRead = readSet(1, readSetFd);
        bool hasWrite = readSet(2, writeSetFd);
        bool hasExcept = readSet(3, exceptSetFd);
        uint16_t tSel, tOff; a.FarPtr(4, tSel, tOff);
        timeval tv{};
        if (tSel) {
            tv.tv_sec = (long)ReadGuestDword(tSel, tOff);
            tv.tv_usec = (long)ReadGuestDword(tSel, (uint16_t)(tOff + 4));
        }
        int r = select(0, hasRead ? &readSetFd : nullptr,
                       hasWrite ? &writeSetFd : nullptr,
                       hasExcept ? &exceptSetFd : nullptr,
                       tSel ? &tv : nullptr);
        if (r >= 0) {
            if (hasRead) writeSet(1, readSetFd);
            if (hasWrite) writeSet(2, writeSetFd);
            if (hasExcept) writeSet(3, exceptSetFd);
        }
        out = SockResult(r);
        return true;
    }
    if (name == "__WSAFDIsSet") {
        ApiArgs a({2, 4});
        uint16_t sel, off; a.FarPtr(1, sel, off);
        int count = sel ? g_mem.Read16(sel, off) : 0;
        out = 0;
        for (int i = 0; i < count && i < 64; ++i)
            if (g_mem.Read16(sel, (uint16_t)(off + 2 + i * 2)) ==
                a.Word(0))
                out = 1;
        return true;
    }
    if (name == "htonl" || name == "ntohl") {
        ApiArgs a({4});
        out = name == "htonl" ? htonl(a.Dword(0)) : ntohl(a.Dword(0));
        return true;
    }
    if (name == "htons" || name == "ntohs") {
        ApiArgs a({2});
        out = name == "htons" ? htons(a.Word(0)) : ntohs(a.Word(0));
        return true;
    }
    if (name == "inet_addr") {
        ApiArgs a({4});
        out = inet_addr(a.Str(0).c_str());
        return true;
    }
    if (name == "inet_ntoa") {
        ApiArgs a({4});
        in_addr addr;
        addr.s_addr = a.Dword(0);
        const char* s = inet_ntoa(addr);
        static uint16_t strSel = 0;
        if (!strSel) strSel = g_mem.Alloc(64);
        WriteGuestStr(strSel, 0, s ? s : "", 64);
        out = ((uint32_t)strSel << 16) | 0;
        return true;
    }
    if (name == "gethostbyname") {
        ApiArgs a({4});
        hostent* he = gethostbyname(a.Str(0).c_str());
        if (!he) g_wsaLastError = WSAGetLastError();
        out = BuildGuestHostent(he);
        return true;
    }
    if (name == "gethostbyaddr") {
        ApiArgs a({4, 2, 2});
        uint16_t sel, off; a.FarPtr(0, sel, off);
        std::vector<char> addr(a.Word(1));
        GuestReadBytes(sel, off, addr.data(), addr.size());
        hostent* he = gethostbyaddr(addr.data(), a.Word(1),
                                    (int16_t)a.Word(2));
        if (!he) g_wsaLastError = WSAGetLastError();
        out = BuildGuestHostent(he);
        return true;
    }
    if (name == "getprotobyname" || name == "getprotobynumber") {
        protoent* pe = nullptr;
        if (name == "getprotobyname") {
            ApiArgs a({4});
            pe = getprotobyname(a.Str(0).c_str());
        } else {
            ApiArgs a({2});
            pe = getprotobynumber((int16_t)a.Word(0));
        }
        if (!pe) g_wsaLastError = WSAGetLastError();
        out = BuildGuestProtoent(pe);
        return true;
    }
    if (name == "getservbyname" || name == "getservbyport") {
        servent* se = nullptr;
        if (name == "getservbyname") {
            ApiArgs a({4, 4});
            std::string proto = a.Str(1);
            se = getservbyname(a.Str(0).c_str(),
                               proto.empty() ? nullptr : proto.c_str());
        } else {
            ApiArgs a({2, 4});
            std::string proto = a.Str(1);
            se = getservbyport((int16_t)a.Word(0),
                               proto.empty() ? nullptr : proto.c_str());
        }
        if (!se) g_wsaLastError = WSAGetLastError();
        out = BuildGuestServent(se);
        return true;
    }
    if (name == "gethostname") {
        ApiArgs a({4, 2});
        uint16_t sel, off; a.FarPtr(0, sel, off);
        char buf[256] = {};
        int r = gethostname(buf, sizeof(buf));
        if (r == 0 && sel) WriteGuestStr(sel, off, buf, a.Word(1));
        out = SockResult(r);
        return true;
    }
    if (name == "WSAAsyncSelect" || name == "WSAAsyncGetHostByAddr" ||
        name == "WSAAsyncGetHostByName" ||
        name == "WSAAsyncGetProtoByNumber" ||
        name == "WSAAsyncGetProtoByName" ||
        name == "WSAAsyncGetServByPort" ||
        name == "WSAAsyncGetServByName" || name == "WSACancelAsyncRequest" ||
        name == "WSASetBlockingHook") {
        // 部分實作：非同步查詢未接宿主事件，記錄並回傳假 task handle；
        // guest 不會收到完成訊息（明標）
        static uint16_t nextTask = 0x7000;
        Logf("[WINSOCK] %s 非同步路徑未實作，回傳假 task（部分實作）\n",
             name.c_str());
        out = name == "WSACancelAsyncRequest" ? 0 : nextTask++;
        return true;
    }
    // ================= TOOLHELP =================
    if (name == "TimerCount") {
        ApiArgs a({4});
        uint16_t sel, off; a.FarPtr(0, sel, off);
        // TIMERINFO: dwSize(d) dwmsSinceStart(d) dwmsThisVM(d)
        if (sel) {
            WriteGuestDword(sel, off, 12);
            WriteGuestDword(sel, (uint16_t)(off + 4), GetTickCount());
            WriteGuestDword(sel, (uint16_t)(off + 8), GetTickCount());
        }
        out = 1;
        return true;
    }
    if (name == "MemoryRead" || name == "MemoryWrite") {
        ApiArgs a({2, 4, 4, 4});
        // MemoryRead(hTask, lpBuffer, dwAddress, dwCount) 近似：
        // dwAddress 以 sel:off far ptr 形式解讀模擬記憶體
        uint16_t bSel, bOff;
        a.FarPtr(1, bSel, bOff);
        uint32_t addr = a.Dword(2);
        uint16_t srcSel = (uint16_t)(addr >> 16);
        uint16_t srcOff = (uint16_t)(addr & 0xFFFF);
        uint32_t count = std::min<uint32_t>(a.Dword(3), 0x8000);
        if (!g_mem.Valid(srcSel)) { out = 0; return true; }
        for (uint32_t i = 0; i < count; ++i) {
            if (name == "MemoryRead")
                g_mem.Write8(bSel, (uint16_t)(bOff + i),
                             g_mem.Read8(srcSel, (uint16_t)(srcOff + i)));
            else
                g_mem.Write8(srcSel, (uint16_t)(srcOff + i),
                             g_mem.Read8(bSel, (uint16_t)(bOff + i)));
        }
        out = count;
        return true;
    }
    if (name == "GlobalHandleToSel") {
        ApiArgs a({2});
        out = a.Word(0);  // handle 即 selector
        return true;
    }
    if (name == "TaskGetCSIP") {
        ApiArgs a({2, 4, 4});
        uint16_t cSel, cOff, iSel, iOff;
        a.FarPtr(1, cSel, cOff);
        a.FarPtr(2, iSel, iOff);
        if (cSel) g_mem.Write16(cSel, cOff, g_cpu.CS());
        if (iSel) g_mem.Write16(iSel, iOff, g_cpu.ip);
        out = 1;
        return true;
    }
    if (name == "GlobalFirst" || name == "GlobalNext" ||
        name == "GlobalInfo" || name == "GlobalEntryHandle" ||
        name == "GlobalEntryModule" || name == "LocalInfo" ||
        name == "LocalFirst" || name == "LocalNext" ||
        name == "ModuleFirst" || name == "ModuleNext" ||
        name == "ModuleFindName" || name == "ModuleFindHandle" ||
        name == "TaskFirst" || name == "TaskNext" ||
        name == "TaskFindHandle" || name == "StackTraceFirst" ||
        name == "StackTraceCSIPFirst" || name == "StackTraceNext" ||
        name == "ClassFirst" || name == "ClassNext" ||
        name == "SystemHeapInfo" || name == "MemManInfo" ||
        name == "NotifyRegister" || name == "NotifyUnRegister" ||
        name == "InterruptRegister" || name == "InterruptUnRegister" ||
        name == "TerminateApp" || name == "TaskSetCSIP" ||
        name == "TaskSwitch" || name == "ToolHelpHook") {
        // 部分實作：列舉結構填入目前 guest 模組/任務近似資料，
        // Next 系列回傳 0（無下一筆）。結構佈局為近似（明標）。
        Logf("[TOOLHELP] %s 近似列舉（部分實作）\n", name.c_str());
        bool isNext = name.find("Next") != std::string::npos;
        if (name == "NotifyRegister" || name == "NotifyUnRegister" ||
            name == "InterruptRegister" || name == "InterruptUnRegister" ||
            name == "ToolHelpHook") {
            out = 1;
            return true;
        }
        if (name == "TerminateApp" || name == "TaskSetCSIP" ||
            name == "TaskSwitch") {
            out = 0;  // 不終止/不切換宿主（誠實回失敗）
            return true;
        }
        // 第一個參數多為結構 far ptr
        uint16_t sel = 0, off = 0;
        {
            // 由 stack 直接讀第一個 far ptr 參數（Pascal 左至右）
            // 用 ApiArgs 需要知道總長；改讀 stack 頂端附近：
            // 這裡以已知簽名近似：結構指標為第一參數
            int total = 0;
            if (name == "GlobalEntryModule") total = 8;
            else if (name == "StackTraceCSIPFirst") total = 10;
            else if (name == "ModuleFindName") total = 8;
            else if (name == "ModuleFindHandle" || name == "TaskFindHandle" ||
                     name == "GlobalFirst" || name == "GlobalNext" ||
                     name == "GlobalInfo" || name == "GlobalEntryHandle" ||
                     name == "LocalInfo" || name == "LocalFirst" ||
                     name == "LocalNext" || name == "StackTraceFirst")
                total = 6;
            else total = 4;
            int stackOff = 4 + (total - 4);
            off = g_mem.Read16(g_cpu.SS(),
                               (uint16_t)(g_cpu.SP() + stackOff));
            sel = g_mem.Read16(g_cpu.SS(),
                               (uint16_t)(g_cpu.SP() + stackOff + 2));
        }
        if (sel && !isNext) {
            // 通用近似填寫：dwSize, handle/task/module, 名稱字串區
            WriteGuestDword(sel, off, 64);
            g_mem.Write16(sel, (uint16_t)(off + 4), FAKE_HINSTANCE);
            g_mem.Write16(sel, (uint16_t)(off + 6), FAKE_HINSTANCE);
            WriteGuestStr(sel, (uint16_t)(off + 16),
                          ModuleBaseName(g_ne.path), 32);
        }
        out = isNext ? 0 : 1;
        return true;
    }
    return false;
}

// ---------------------------------------------------------------------------
// VB2/VB1 runtime 攔截子集（第十二輪）：缺 VBRUN100/200 時解析 guest
// exe 的 RCDATA 表單資源（caption、表單尺寸 twips、控制項名稱與座標、
// 選單項目），以宿主視窗渲染表單外觀。p-code 不執行、事件不觸發、
// 自訂控制項（VBX）以佔位框繪製——明標為表單渲染子集，非完整 runtime。
// 表單二進位格式由樣本靜態分析歸納：
//   FF 00 <len> caption 03 00 80 80 00 05 <L32><T32><W32><H32>（twips）
//   控制項：FF <len> name FF 01 <idx16> 02 <L16><T16><W16><H16>
//   選單：13 FF 03 <len> caption（07 FF FF=頂層子選單，FF 01=葉項目）
// ---------------------------------------------------------------------------
struct VbControl { std::string name; int x, y, w, h; };
struct VbMenuItem {
    std::string text;
    bool top = false;    // 頂層
    bool popup = false;  // 子選單（07 FF FF）
    bool separator = false;
    bool checked = false;
    int depth = 0;       // 第十八輪 stack parser
};
struct VbForm {
    std::string caption;
    int w = 640, h = 480;
    uint32_t bgColor = 0xC0C0C0;  // BGR，無 BackColor 預設 VB button face 灰
    std::vector<VbControl> controls;
    std::vector<VbMenuItem> menuItems;   // 選單樹（檔案順序）
    std::vector<std::string> labels;     // FF 00 文字（標題等）
};
static bool VbPrintable(const uint8_t* p, int n) {
    if (n < 1 || n > 60) return false;
    for (int i = 0; i < n; ++i)
        if (p[i] < 0x20 || p[i] > 0x7E) return false;
    return true;
}
static bool ParseVbForm(const std::vector<uint8_t>& d, VbForm& f) {
    // 表單表頭（VB2/VB3 property stream，第十四輪通用化）：
    // [FF 00 len caption] [03 <BackColor32>] 05 <L32><T32><W32><H32>
    // caption 與 BackColor 皆可省略；舊版寫死 GOLF 的深青綠
    // 0x00808000，DUCKHUNT/CHINASOL 全部表單因此解析失敗。
    bool found = false;
    for (size_t i = 0; i + 24 < d.size() && i < 256 && !found; ++i) {
        std::string caption;
        uint32_t bg = 0xC0C0C0;
        size_t q = i;
        if (d[q] == 0xFF && d[q + 1] == 0x00) {
            int len = d[q + 2];
            if (!VbPrintable(&d[q + 3], len)) continue;
            caption.assign((const char*)&d[q + 3], len);
            q += 3 + len;
        }
        if (q + 6 <= d.size() && d[q] == 0x03) {
            uint32_t c = Rd32(d, q + 1);
            // 高位元組 0x80=系統色編碼，近似銀灰；否則 BGR 原值
            bg = (c >> 24) == 0x80 ? 0xC0C0C0 : (c & 0xFFFFFF);
            q += 5;
        }
        if (q + 17 > d.size() || d[q] != 0x05) continue;
        int32_t tl = (int32_t)Rd32(d, q + 1), tt = (int32_t)Rd32(d, q + 5);
        int32_t tw = (int32_t)Rd32(d, q + 9), th = (int32_t)Rd32(d, q + 13);
        if (tw < 1500 || tw > 30000 || th < 1500 || th > 30000) continue;
        if (tl < -5000 || tl > 30000 || tt < -5000 || tt > 30000) continue;
        // 無 caption 時要求表頭在檔案前段，避免誤認控制項 rect
        if (caption.empty() && i > 64) continue;
        f.caption = caption;
        f.bgColor = bg;
        f.w = tw / 15; f.h = th / 15;
        found = true;
    }
    if (!found) return false;
    // 控制項與選單/標籤掃描
    // 選單 stack parser（第十八輪）：記錄 13 FF 03 len caption /
    // 13 FF 01 idx16 03 len caption（陣列項目）/ 13 FF 06 分隔線；
    // caption 後屬性 07 FF FF=popup、04 FF FF=checked、
    // 06 FF FF=separator；trailing 中 02 前連續 03 個數=dedent
    // 層數（Scribble/Russpad/GOLF 原始 bytes 對照證實）
    {
        int container = 0;
        for (size_t i = 0; i + 6 < d.size(); ++i) {
            if (d[i] != 0x13 || d[i + 1] != 0xFF) continue;
            size_t capPos = 0;
            int len = 0;
            bool isSepRec = false;
            if (d[i + 2] == 0x03) {
                len = d[i + 3];
                capPos = i + 4;
            } else if (d[i + 2] == 0x01 && i + 7 < d.size() &&
                       d[i + 5] == 0x03) {
                len = d[i + 6];
                capPos = i + 7;
            } else if (d[i + 2] == 0x06) {
                isSepRec = true;
                capPos = i + 3;
            } else continue;
            if (!isSepRec &&
                (!VbPrintable(&d[capPos], len) ||
                 capPos + len + 3 > d.size()))
                continue;
            size_t q = capPos + len;
            VbMenuItem mi;
            if (!isSepRec) mi.text.assign((const char*)&d[capPos], len);
            mi.popup = q + 2 < d.size() && d[q] == 0x07 &&
                       d[q + 1] == 0xFF && d[q + 2] == 0xFF;
            mi.checked = q + 2 < d.size() && d[q] == 0x04 &&
                         d[q + 1] == 0xFF && d[q + 2] == 0xFF;
            mi.separator = isSepRec || mi.text == "-" ||
                           (q + 2 < d.size() && d[q] == 0x06 &&
                            d[q + 1] == 0xFF && d[q + 2] == 0xFF);
            mi.depth = container;
            mi.top = container == 0;
            f.menuItems.push_back(mi);
            if (mi.popup) container++;
            // dedent：先解析屬性串流（07/04/06 FF FF、05 00、
            // FF 01 xx xx、08 xx 00、FF xx），其後連續 03 個數
            // 為 dedent 層數（第十八輪原始 bytes 對照）
            int dedent = 0;
            {
                size_t k = q;
                for (int attr = 0; attr < 4 && k + 1 < d.size(); ++attr) {
                    if ((d[k] == 0x07 || d[k] == 0x04 || d[k] == 0x06) &&
                        d[k + 1] == 0xFF && k + 2 < d.size() &&
                        d[k + 2] == 0xFF) { k += 3; continue; }
                    if (d[k] == 0x05 && d[k + 1] == 0x00) { k += 2; continue; }
                    if (d[k] == 0x08 && k + 2 < d.size() &&
                        d[k + 2] == 0x00) { k += 3; continue; }
                    if (d[k] == 0xFF && d[k + 1] == 0x01 &&
                        k + 3 < d.size()) { k += 4; continue; }
                    if (d[k] == 0xFF && d[k + 1] != 0x03) { k += 2; continue; }
                    break;
                }
                while (k < d.size() && d[k] == 0x03) { dedent++; k++; }
            }
            container = std::max(0, container - dedent);
            i = q;  // 跳過本記錄 caption，避免重複命中
        }
    }
    for (size_t i = 0; i + 24 < d.size(); ++i) {
        if (d[i] != 0xFF) continue;
        int len = d[i + 1];
        if (len < 3 || len > 30 || i + 2 + len + 12 > d.size()) continue;
        if (!VbPrintable(&d[i + 2], len)) continue;
        size_t q = i + 2 + len;
        // 控制項 rect（依 VBX 類別 tag 不同，第十四輪通用化）：
        // MhCardDeck: FF 01 idx16 02 rect；SS*: tag16 FF 03 color32
        // 04 rect；SSCheck: tag16 FF 04 rect。啟發式：名稱後 24
        // bytes 內找 02/04 後接合理 rect（twips int16 x4）。
        for (size_t k = q; k + 9 <= d.size() && k < q + 24; ++k) {
            if (d[k] != 0x02 && d[k] != 0x04) continue;
            int x = (int16_t)Rd16(d, k + 1), y = (int16_t)Rd16(d, k + 3);
            int w = (int16_t)Rd16(d, k + 5), h = (int16_t)Rd16(d, k + 7);
            if (x >= 0 && x < 20000 && y >= 0 && y < 20000 &&
                w >= 100 && w < 8000 && h >= 100 && h < 8000) {
                VbControl c{std::string((const char*)&d[i + 2], len),
                            x / 15, y / 15, w / 15, h / 15};
                bool dup = false;
                for (auto& e : f.controls)
                    if (e.x == c.x && e.y == c.y && e.name == c.name) dup = true;
                if (!dup) f.controls.push_back(c);
                break;
            }
        }
    }
    // 標籤文字：FF 00 len text（排除 caption 本身與檔名）
    for (size_t i = 128; i + 4 < d.size(); ++i) {
        if (d[i] != 0xFF || d[i + 1] != 0x00) continue;
        int len = d[i + 2];
        if (len < 4 || i + 3 + len > d.size()) continue;
        if (!VbPrintable(&d[i + 3], len)) continue;
        std::string s((const char*)&d[i + 3], len);
        if (s == f.caption) continue;
        if (s.find(".FRM") != std::string::npos ||
            s.find(".VBX") != std::string::npos) continue;
        bool dup = false;
        for (auto& e : f.labels) if (e == s) dup = true;
        if (!dup && f.labels.size() < 8) f.labels.push_back(s);
    }
    return true;
}
static VbForm g_vbForm;
static HBITMAP g_vbBg = nullptr;  // 表單內嵌 Picture 背景（第十五輪）
static int g_vbSelected = -1;  // 點選的控制項（子集互動）
static LRESULT CALLBACK VbFormWndProc(HWND hwnd, UINT msg, WPARAM wp,
                                      LPARAM lp) {
    if (msg == WM_PAINT) {
        PAINTSTRUCT ps;
        HDC dc = BeginPaint(hwnd, &ps);
        RECT rc; GetClientRect(hwnd, &rc);
        HBRUSH felt = CreateSolidBrush(
            RGB(g_vbForm.bgColor & 0xFF, (g_vbForm.bgColor >> 8) & 0xFF,
                (g_vbForm.bgColor >> 16) & 0xFF));
        FillRect(dc, &rc, felt);
        DeleteObject(felt);
        SetBkMode(dc, TRANSPARENT);
        // 控制項佔位框（牌面等自訂控制項以白框繪製）
        HPEN pen = CreatePen(PS_SOLID, 1, RGB(0, 0, 0));
        HBRUSH white = CreateSolidBrush(RGB(255, 255, 255));
        HGDIOBJ oldPen = SelectObject(dc, pen);
        HGDIOBJ oldBrush = SelectObject(dc, white);
        for (size_t i = 0; i < g_vbForm.controls.size(); ++i) {
            auto& c = g_vbForm.controls[i];
            RoundRect(dc, c.x, c.y, c.x + c.w, c.y + c.h, 8, 8);
            if ((int)i == g_vbSelected) {
                HPEN red = CreatePen(PS_SOLID, 3, RGB(255, 0, 0));
                HGDIOBJ op = SelectObject(dc, red);
                HGDIOBJ ob = SelectObject(dc, GetStockObject(NULL_BRUSH));
                RoundRect(dc, c.x, c.y, c.x + c.w, c.y + c.h, 8, 8);
                SelectObject(dc, op);
                SelectObject(dc, ob);
                DeleteObject(red);
            }
        }
        SelectObject(dc, oldPen);
        SelectObject(dc, oldBrush);
        DeleteObject(pen);
        DeleteObject(white);
        if (g_vbBg) {
            // 內嵌 Picture 背景圖（Duck Hunt 背景圖）：
            // 第十六輪：畫在控制項佔位框之後，Image 佔位白框不再蓋圖，明標子集
            HDC mdc = CreateCompatibleDC(dc);
            HGDIOBJ ob = SelectObject(mdc, g_vbBg);
            BITMAP bm{};
            GetObjectW(g_vbBg, sizeof(bm), &bm);
            BitBlt(dc, 0, 0, bm.bmWidth, bm.bmHeight, mdc, 0, 0, SRCCOPY);
            SelectObject(mdc, ob);
            DeleteDC(mdc);
        }

        // 標題標籤（置頂置中，畫在控制項之後避免遮擋）
        SetBkMode(dc, TRANSPARENT);
        SetTextColor(dc, RGB(255, 255, 0));
        HFONT font = CreateFontW(-20, 0, 0, 0, FW_BOLD, 0, 0, 0,
                                 DEFAULT_CHARSET, 0, 0, 0, 0, L"Arial");
        HGDIOBJ oldFont = SelectObject(dc, font);
        for (size_t i = 0; i < g_vbForm.labels.size() && i < 2; ++i) {
            std::wstring t = ToWide(g_vbForm.labels[i]);
            // 標籤座標未解析：放表單底部空白區，避免壓住牌列
            RECT tr{0, rc.bottom - 76 + (int)i * 24, rc.right,
                    rc.bottom - 52 + (int)i * 24};
            DrawTextW(dc, t.c_str(), -1, &tr,
                      DT_CENTER | DT_SINGLELINE | DT_VCENTER);
        }
        SelectObject(dc, oldFont);
        DeleteObject(font);
        // 底部明標子集狀態（點選控制項顯示名稱，事件不執行）
        SetTextColor(dc, RGB(255, 255, 255));
        std::wstring note =
            L"VB runtime subset: form rendering (p-code not executed)";
        if (g_vbSelected >= 0 &&
            g_vbSelected < (int)g_vbForm.controls.size())
            note = L"Selected: " +
                   ToWide(g_vbForm.controls[g_vbSelected].name) +
                   L" (event p-code not executed)";
        RECT nr{4, rc.bottom - 22, rc.right - 4, rc.bottom - 2};
        DrawTextW(dc, note.c_str(), -1, &nr, DT_LEFT | DT_SINGLELINE);
        EndPaint(hwnd, &ps);
        return 0;
    }
    if (msg == WM_LBUTTONDOWN) {
        int x = GET_X_LPARAM(lp), y = GET_Y_LPARAM(lp);
        g_vbSelected = -1;
        for (int i = (int)g_vbForm.controls.size() - 1; i >= 0; --i) {
            auto& c = g_vbForm.controls[i];
            if (x >= c.x && x < c.x + c.w && y >= c.y && y < c.y + c.h) {
                g_vbSelected = i;
                break;
            }
        }
        InvalidateRect(hwnd, nullptr, FALSE);
        return 0;
    }
    if (msg == WM_COMMAND) {
        int id = LOWORD(wp) - 1000;
        if (id >= 0 && id < (int)g_vbForm.menuItems.size()) {
            auto& mi = g_vbForm.menuItems[id];
            Logf("[VB] 選單點選 \"%s\"（p-code 未執行）\n", mi.text.c_str());
            if (mi.text == "Exit") {
                DestroyWindow(hwnd);  // 宿主視窗關閉，非 guest 事件
                return 0;
            }
            std::wstring m = L"選單「" + ToWide(mi.text) +
                L"」的 VB 事件 p-code 未執行（表單渲染子集，不可玩）。";
            MessageBoxW(hwnd, m.c_str(), L"VB runtime subset",
                        MB_OK | MB_ICONINFORMATION);
        }
        return 0;
    }
    if (msg == WM_DESTROY) { PostQuitMessage(0); return 0; }
    return DefWindowProcW(hwnd, msg, wp, lp);
}
// 缺 VB runtime 時以表單渲染子集開窗；成功回 true
static bool RunVbFormSubset(const std::string& module) {
    VbForm best;
    bool have = false;
    size_t bestResIdx = 0;
    for (size_t ri = 0; ri < g_ne.resources.size(); ++ri) {
        auto& r = g_ne.resources[ri];
        if (r.type != 10 || r.data.size() < 512) continue;  // RT_RCDATA
        VbForm f;
        if (!ParseVbForm(r.data, f)) continue;
        Logf("[VB] 表單 \"%s\" %dx%d 控制項 %d 選單 %d\n",
             f.caption.c_str(), f.w, f.h, (int)f.controls.size(),
             (int)f.menuItems.size());
        for (auto& c : f.controls)
            Logf("[VB] 控制項 %s %d,%d %dx%d\n", c.name.c_str(),
                 c.x, c.y, c.w, c.h);
        for (auto& mi : f.menuItems)
            Logf("[VB] 選單 %s top=%d popup=%d sep=%d\n", mi.text.c_str(),
                 (int)mi.top, (int)mi.popup, (int)mi.separator);
        // 選啟動表單：RCDATA 第一張表單（第十六輪靜態證實
        // GOLF/DUCKHUNT 皆第一張為啟動表單；舊面積最大選到
        // DUCK 主遊戲表單而非 Startup）
        if (!have) { best = f; have = true; bestResIdx = ri; }
    }
    if (!have) return false;
    g_vbForm = best;
    // 內嵌背景圖：掃 RT_BITMAP 與 RCDATA 內 BM，選面積最大且
    // 不超過表單 1.2 倍者；僅在控制項少（背景即主畫面）時繪製，
    // 避免 Golf 標題圖蓋住牌列
    g_vbBg = nullptr;
    if (best.controls.size() < 4) {
        long bestArea = 0;
        for (size_t ri = 0; ri < g_ne.resources.size(); ++ri) {
            auto& r = g_ne.resources[ri];
            std::vector<std::vector<uint8_t>> cands;
            if (r.type == 2) cands.push_back(r.data);
            // 背景圖限選中表單自己的 RCDATA（第十八輪 Russpad：
            // About 表單教堂圖被誤選為主表單背景）
            if (r.type == 10 && ri == bestResIdx) {
                for (size_t i = 0; i + 54 < r.data.size(); ++i) {
                    if (r.data[i] != 'B' || r.data[i + 1] != 'M') continue;
                    uint32_t fsize = Rd32(r.data, i + 2);
                    if (fsize < 1000 || i + fsize > r.data.size() + 64)
                        continue;
                    cands.emplace_back(r.data.begin() + i,
                                       r.data.begin() +
                                           std::min(r.data.size(), i + fsize));
                }
            }
            for (auto& cand : cands) {
                HBITMAP bmp = BitmapFromResource(cand);
                if (!bmp) continue;
                BITMAP bm{};
                GetObjectW(bmp, sizeof(bm), &bm);
                long area = (long)bm.bmWidth * bm.bmHeight;
                if (bm.bmWidth >= 200 && bm.bmHeight >= 150 &&
                    area > bestArea &&
                    area <= (long)best.w * best.h * 6 / 5) {
                    if (g_vbBg) DeleteObject(g_vbBg);
                    g_vbBg = bmp;
                    bestArea = area;
                    Logf("[VB] 背景圖 %dx%d\n", bm.bmWidth, bm.bmHeight);
                } else DeleteObject(bmp);
            }
        }
    }
    WNDCLASSW wc{};
    wc.lpfnWndProc = VbFormWndProc;
    wc.hInstance = g_inst;
    wc.lpszClassName = L"Win16VbForm";
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    RegisterClassW(&wc);
    HMENU menu = nullptr;
    if (!best.menuItems.empty()) {
        menu = CreateMenu();
        std::vector<HMENU> stack{menu};
        for (size_t i = 0; i < best.menuItems.size(); ++i) {
            auto& mi = best.menuItems[i];
            int depth = std::min<int>(mi.depth, (int)stack.size() - 1);
            stack.resize(depth + 1);
            HMENU parentMenu = stack[depth];
            if (mi.popup) {
                HMENU sub = CreatePopupMenu();
                AppendMenuW(parentMenu, MF_POPUP, (UINT_PTR)sub,
                            ToWide(mi.text).c_str());
                stack.push_back(sub);
            } else if (mi.separator) {
                if (depth > 0) AppendMenuW(parentMenu, MF_SEPARATOR, 0, nullptr);
            } else {
                AppendMenuW(parentMenu,
                            MF_STRING | (mi.checked ? MF_CHECKED : 0),
                            1000 + i, ToWide(mi.text).c_str());
            }
        }
    }
    RECT wr{0, 0, best.w, best.h};
    AdjustWindowRect(&wr, WS_OVERLAPPEDWINDOW, menu != nullptr);
    HWND hwnd = CreateWindowExW(
        0, L"Win16VbForm", ToWide(best.caption).c_str(),
        WS_OVERLAPPEDWINDOW | WS_VISIBLE, CW_USEDEFAULT, CW_USEDEFAULT,
        wr.right - wr.left, wr.bottom - wr.top, nullptr, menu, g_inst,
        nullptr);
    if (!hwnd) return false;
    Logf("[VB] %s 缺失，表單渲染子集開窗 \"%s\"（p-code 未執行）\n",
         module.c_str(), best.caption.c_str());
    MSG msg;
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    return true;
}

static uint32_t DispatchApi(const Import& im) {
    std::string name = im.name;
    if (name.empty() && im.ordinal >= 0) name = OrdinalName(im.module, im.ordinal);
    if (g_logApi) {
        if (im.ordinal >= 0 && im.name.empty())
            Logf("[API] %s.#%d (%s)\n", im.module.c_str(), im.ordinal,
                 name.empty() ? "未實作" : name.c_str());
        else
            Logf("[API] %s.%s\n", im.module.c_str(), name.c_str());
    }
    auto& c = g_cpu;
    // BWCC 攔截子集（第十七輪）：Borland 對話框/MessageBox 轉
    // USER 等效（控制項維持標準外觀，明標降級）
    if (name.rfind("BWCC", 0) == 0) {
        if (name == "BWCCGetPattern") {
            ApiArgs a({2}); (void)a;
            return GuestGdiObj(GetStockObject(LTGRAY_BRUSH), true);
        }
        if (name == "BWCCGetVersion") { ApiArgs a({}); (void)a; return 0x0200; }
        if (name == "BWCCMangleDialog" ||
            name == "BWCCSpecialLoadDialog") {
            ApiArgs a({4, 4, 4, 4}); (void)a; return 0;
        }
        if (name == "BWCCDialogBox") name = "DialogBox";
        else if (name == "BWCCDialogBoxParam") name = "DialogBoxParam";
        else if (name == "BWCCCreateDialog") name = "CreateDialog";
        else if (name == "BWCCCreateDialogParam") name = "CreateDialogParam";
        else if (name == "BWCCMessageBox") name = "MessageBox";
        else if (name == "BWCCDefDlgProc") name = "DefDlgProc";
        else if (name == "BWCCDefWindowProc" ||
                 name == "BWCCDefMDIChildProc") name = "DefWindowProc";
    }
    // Shrinker self-load kernel thunk（loader table 填入）
    if (name == "MyAlloc") {
        // 簽名 MyAlloc(wFlags, dwSize)：loader 反組譯證實
        // push flags|0x4010, push 0, push 0（第十一輪修正前輪讀反）
        ApiArgs a({2, 4});
        uint32_t size = a.Dword(1);
        uint16_t sel = g_mem.Alloc(size && size < 0x10000 ? size : 0x10000);
        g_mem.segs[(uint16_t)(sel + 1)] = g_mem.segs[sel];  // handle+1 alias
        // 登記 global block，否則 LoadAppSeg 的 GlobalReAlloc
        // 查不到 handle 會配新 handle，loader 比較不等判定失敗
        g_globalBlocks[sel] = {size ? size : 0x10000, 0, a.Word(0)};
        Logf("[SHRINKER] MyAlloc flags=%04X size=%u -> handle=%04X\n",
             a.Word(0), size, sel);
        return ((uint32_t)sel << 16) | sel;  // handle 在 DX
    }
    if (name == "EntryAddrProc") {
        ApiArgs a({2, 2});  // hModule, ordinal
        uint16_t mh = a.Word(0);
        int ord = a.Word(1);
        auto it = g_shrinkerModHandles.find(mh);
        std::string mname = it != g_shrinkerModHandles.end()
                                ? it->second : "";
        uint32_t target = 0;
        if (mh == g_ne.handle) {
            auto eit = g_ne.exportsByOrdinal.find(ord);
            if (eit != g_ne.exportsByOrdinal.end()) target = eit->second;
        } else if (!mname.empty() && IsSystemModule(mname)) {
            target = SystemProcThunk(mname, "", ord);
        } else {
            NeModule* dll = ModuleByHandle(mh);
            if (dll) {
                auto eit = dll->exportsByOrdinal.find(ord);
                if (eit != dll->exportsByOrdinal.end())
                    target = eit->second;
            }
        }
        Logf("[SHRINKER] EntryAddrProc hModule=%04X(%s) ord=%d -> %04X:%04X\n",
             mh, mname.c_str(), ord, (uint16_t)(target >> 16),
             (uint16_t)target);
        return target;
    }
    if (name == "SetOwner") {
        ApiArgs a({2, 2});
        return a.Word(0);
    }
    if (name == "PatchCodeHandle") {
        ApiArgs a({2});
        return a.Word(0);
    }
    // 第七輪批次分派（KERNEL/USER/GDI/MMSYSTEM/SHELL/VER/LZEXPAND）
    {
        uint32_t out7 = 0;
        if (DispatchApi7(name, im, out7)) return out7;
    }
    // 第八輪批次分派（USER/GDI/KERNEL/OLE/WINSOCK/TOOLHELP）
    {
        uint32_t out8 = 0;
        if (DispatchApi8(name, im, out8)) return out8;
    }
    // --- KERNEL ---
    if (name == "GetVersion") { ApiArgs a({}); (void)a; return 0x0A03; }
    if (name == "GetModuleHandle") {
        ApiArgs a({4});
        uint16_t sel, off; a.FarPtr(0, sel, off);
        if (!sel && !off) return FAKE_HINSTANCE;
        std::string mname = a.Str(0);
        if (IsSystemModule(mname)) return SystemModuleHandle(mname);
        std::string base = ModuleBaseName(mname);
        if (ModuleBaseName(g_ne.moduleName) == base ||
            ModuleBaseName(g_ne.path) == base)
            return FAKE_HINSTANCE;
        for (auto& dll : g_dlls)
            if (ModuleBaseName(dll->moduleName) == base ||
                ModuleBaseName(dll->path) == base)
                return dll->handle;
        return 0;
    }
    if (name == "WaitEvent") return 1;
    if (name == "InitTask") {
        // C 啟動段靠暫存器取參數（REVERSI 反組譯證實）：
        // AX=hInstance BX=cmdline offset CX=heap DX=nCmdShow
        // SI=hPrevInstance DI=hInstance ES=PSP segment
        if (!g_mem.Valid(0x0AB0)) {
            g_mem.Set(0x0AB0, 0x100);  // 假 PSP
            g_mem.Write8(0x0AB0, 0x80, 0);
            g_mem.Write8(0x0AB0, 0x81, 0);  // 空 command tail（長度 0，NUL 結尾；寫 CR 會被 CRT 當檔名）
        }
        // PSP:2C 環境 segment：空環境（雙零結尾），CRT 掃描不致誤讀
        if (!g_mem.Valid(0x0AB8)) g_mem.Set(0x0AB8, 0x100);
        g_mem.Write16(0x0AB0, 0x2C, 0x0AB8);
        // SS:[000Ah]/[000Ch] stack bottom/min（_chkstk 讀取）：
        // DGROUP 佈局 data|heap|stack，bottom=minAlloc+heap
        if (c.SS()) {
            uint16_t bottom = (uint16_t)(g_ne.autoDataMinAlloc +
                                         g_ne.heapSize);
            g_mem.Write16(c.SS(), 0x0A, bottom ? bottom : 0x0200);
            g_mem.Write16(c.SS(), 0x0C, c.SP());
        }
        c.BX() = 0x81;
        c.CX() = g_ne.heapSize;
        c.SI() = 0;
        c.DI() = FAKE_HINSTANCE;
        c.ES() = 0x0AB0;
        return (1u << 16) | FAKE_HINSTANCE;  // DX=1 SW_SHOWNORMAL
    }
    if (name == "InitApp") return 1;  // USER.#5 未公開，C 啟動段呼叫，回 TRUE
    if (name == "SetMessageQueue") { ApiArgs a({2}); (void)a; return 1; }
    // SOUND.DRV 攔截子集：無聲 stub（明標），OpenSound 回 voice 數
    if (UpperStr(im.module) == "SOUND") {
        Logf("[SOUND] %s stub（無聲）\n", name.c_str());
        return name == "OpenSound" ? 1 : 0;
    }
    if (name == "MulDiv") {
        ApiArgs a({2, 2, 2});
        int32_t n = (int16_t)a.Word(0), d = (int16_t)a.Word(1),
                m = (int16_t)a.Word(2);
        if (!m) return 0xFFFF;
        return (uint16_t)(int16_t)((n * d + (m > 0 ? m / 2 : -m / 2)) / m);
    }
    // CTL3D 攔截子集：註冊/子類化回 TRUE，控制項維持標準外觀
    if (name.rfind("Ctl3d", 0) == 0) {
        Logf("[CTL3D] %s 攔截回 1\n", name.c_str());
        return name == "Ctl3dGetVer" ? 0x0200 : 1;
    }
    // WIN87EM.#1 _fpMath：register 呼叫，BX=功能碼（Wine win87em.spec
    // 與公開文件）：0 安裝(AX=0 成功) 1 FINIT 2 終止 3 設錯誤處理
    // DS:AX 4 載入控制字 AX 5 存控制字 6 TOS 截斷 7 TOS pop 整數
    // DX:AX 11 回 1=有 80x87。無 stack 參數。
    if (name == "_fpMath") {
        uint16_t fn = c.BX();
        Logf("[WIN87EM] _fpMath BX=%u AX=%04X DX=%04X DS=%04X\n",
             fn, c.AX(), c.DX(), c.DS());
        switch (fn) {
        case 0:  // 安裝：回 1=硬體 80x87（GetWinFlags 已宣告 WF_80x87）
            c.fpuDepth = 0; c.fpuCw = 0x037F; c.fpuSw = 0;
            c.cf = false;
            return 1;
        case 1:  // FINIT
            c.fpuDepth = 0; c.fpuCw = 0x037F; c.fpuSw = 0;
            return 0;
        case 9: c.fpuSw = 0; return 0;  // 清例外
        case 10: return c.fpuDepth;    // FPU stack 深度
        case 12: return 0;
        case 2: case 3:  // 終止/設錯誤處理位址（記錄不呼叫）
            return 0;
        case 4: c.fpuCw = c.AX(); return 0;
        case 5: return c.fpuCw;
        case 6:  // TOS 截斷為整數（留在 TOS）
            if (c.fpuDepth > 0) c.fpu[0] = std::trunc(c.fpu[0]);
            return 0;
        case 7: {  // TOS pop 為 32 位元整數 DX:AX
            double v = c.fpuDepth > 0 ? c.FpuPop() : 0.0;
            return (uint32_t)(int32_t)v;
        }
        case 11: return 1;  // 有 80x87（CPU FPU 子集）
        default: return 0xFFFF;
        }
    }
    if (name == "__WinEm87Info" || name == "__WinEm87Restore" ||
        name == "__WinEm87Save") {
        ApiArgs a({4, 2}); (void)a; return 0;  // 狀態存取近似
    }
    if (name == "GetModuleFileName") {
        ApiArgs a({2, 4, 2});
        uint16_t sel, off; a.FarPtr(1, sel, off);
        NeModule* owner = ModuleByHandle(a.Word(0));
        std::string p = owner ? owner->path : g_ne.path;
        std::string sysName = SystemModuleName(a.Word(0));
        if (!sysName.empty()) p = sysName + ".DLL";
        int n = std::min<int>(a.Word(2) - 1, (int)p.size());
        for (int i = 0; i < n; ++i) g_mem.Write8(sel, off + i, p[i]);
        g_mem.Write8(sel, off + n, 0);
        return n;
    }
    // --- USER ---
    if (name == "RegisterClass") {
        ApiArgs a({4});
        uint16_t sel, off; a.FarPtr(0, sel, off);
        // WNDCLASS16: style, lpfn(4), cbCls, cbWnd, hInst, hIcon, hCursor,
        //             hbrBackground, menuName(4), className(4) = 26 bytes
        uint16_t style = g_mem.Read16(sel, off);
        uint16_t procOff = g_mem.Read16(sel, off + 2);
        uint16_t procSel = g_mem.Read16(sel, off + 4);
        uint16_t hIcon = g_mem.Read16(sel, off + 12);
        uint16_t hCursor = g_mem.Read16(sel, off + 14);
        uint16_t hbr = g_mem.Read16(sel, off + 16);
        uint16_t nameOff = g_mem.Read16(sel, off + 22);
        uint16_t nameSel = g_mem.Read16(sel, off + 24);
        std::string cls = g_mem.ReadStr(nameSel, nameOff);
        std::wstring wcls = ToWide(cls);
        GuestClass gc;
        gc.wndProcSel = procSel;
        gc.wndProcOff = procOff;
        gc.name = wcls;
        gc.icon = g_icons.count(hIcon) ? hIcon : 0;
        gc.cursor = g_cursors.count(hCursor) ? hCursor : 0;
        gc.hbrBackground = hbr;
        gc.classStyle = style;
        gc.cbClsExtra = (int16_t)g_mem.Read16(sel, off + 6);
        gc.cbWndExtra = (int16_t)g_mem.Read16(sel, off + 8);
        gc.menuOff = g_mem.Read16(sel, off + 18);
        gc.menuSel = g_mem.Read16(sel, off + 20);
        Logf("[API] RegisterClass %ls proc=%04X:%04X menu=%04X:%04X\n",
             wcls.c_str(), procSel, procOff, gc.menuSel, gc.menuOff);
        { char hex[96]; int hp = 0;
          for (int i = 0; i < 26; ++i)
              hp += snprintf(hex + hp, sizeof(hex) - hp, "%02X ",
                             g_mem.Read8(sel, (uint16_t)(off + i)));
          Logf("[API] WNDCLASS raw @%04X:%04X %s\n", sel, off, hex); }
        g_classes[wcls] = gc;
        WNDCLASSW wc{};
        wc.style = style;
        wc.lpfnWndProc = HostWndProc;
        wc.hInstance = g_inst;
        wc.hIcon = gc.icon ? g_icons[gc.icon]
                           : LoadIconW(nullptr, IDI_APPLICATION);
        wc.hCursor = gc.cursor ? g_cursors[gc.cursor]
                               : LoadCursorW(nullptr, IDC_ARROW);
        if (hbr >= 1 && hbr <= 30 && !HostGdiObj(hbr))
            wc.hbrBackground = (HBRUSH)(UINT_PTR)hbr;  // COLOR_x+1
        else if (HostGdiObj(hbr))
            wc.hbrBackground = (HBRUSH)HostGdiObj(hbr);  // guest 自建 brush
        else
            // 第十五輪：null class brush 宿主也給 null，erase
            // 交 guest fErase 自填（WNEKO 隨機背景色拖影根因：
            // 舊碼假填白/灰使 fErase=FALSE，guest 永遠不填底）
            wc.hbrBackground = nullptr;
        std::wstring hostClsName = HostClassName(wcls);
        wc.lpszClassName = hostClsName.c_str();
        ATOM atom = RegisterClassW(&wc);
        if (!atom && GetLastError() != ERROR_CLASS_ALREADY_EXISTS)
            Logf("[API] RegisterClass 失敗 err=%lu\n", GetLastError());
        return atom ? atom : 1;
    }
    if (name == "CreateWindow") {
        // class, title, style(dword), x,y,w,h, parent, menu, inst, param
        ApiArgs a({4, 4, 4, 2, 2, 2, 2, 2, 2, 2, 4});
        std::wstring wcls = ToWide(a.Str(0));
        std::wstring title = ToWide(a.Str(1));
        DWORD style = a.Dword(2);
        int x = (int16_t)a.Word(3), y = (int16_t)a.Word(4);
        int w = (int16_t)a.Word(5), h = (int16_t)a.Word(6);
        HWND parent = HostHwnd(a.Word(7));
        if (x == (int16_t)0x8000) x = CW_USEDEFAULT;
        if (y == (int16_t)0x8000) y = CW_USEDEFAULT;
        if (w == (int16_t)0x8000) w = CW_USEDEFAULT;
        if (h == (int16_t)0x8000) h = CW_USEDEFAULT;
        Logf("[API] CreateWindow class=%ls title=%ls style=%08lX x=%d y=%d w=%d h=%d parent=%04X\n",
             wcls.c_str(), title.c_str(), style, x, y, w, h, a.Word(7));
        // CW 慣用法（第十八輪 atimer）：x=CW 時 y 忽略、w=CW 時
        // h 忽略，系統給預設；不處理則 h=0 幾何塌陷只剩一線
        if (!parent && !(style & WS_CHILD)) {
            if (x == CW_USEDEFAULT) y = CW_USEDEFAULT;
            if (w == CW_USEDEFAULT) h = CW_USEDEFAULT;
        }
        if (!parent) {  // CW_USEDEFAULT 在 Wine popup 會放到畫面外，給固定位置
            if (x == CW_USEDEFAULT) x = 60;
            if (y == CW_USEDEFAULT) y = 40;
        }
        // MDICLIENT 預定義類別（第五輪 MDI）
        if (UpperWide(wcls) == L"MDICLIENT") {
            // lParam 指向 CLIENTCREATESTRUCT16: hWindowMenu, idFirstChild
            uint16_t pSel, pOff; a.FarPtr(10, pSel, pOff);
            uint16_t firstId = pSel ? g_mem.Read16(pSel, (uint16_t)(pOff + 2))
                                    : 0xFF00;
            static bool mdiClassReg = false;
            if (!mdiClassReg) {
                WNDCLASSW mc{};
                mc.lpfnWndProc = DefWindowProcW;
                mc.hInstance = g_inst;
                mc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
                mc.hbrBackground = CreateSolidBrush(RGB(128, 128, 128));
                mc.lpszClassName = L"Win16MdiClient";
                RegisterClassW(&mc);
                mdiClassReg = true;
            }
            DWORD clientStyle = WS_CHILD | WS_VISIBLE | WS_CLIPCHILDREN |
                                (style & (WS_HSCROLL | WS_VSCROLL));
            HWND client = CreateWindowExW(
                0, L"Win16MdiClient", L"", clientStyle,
                x == CW_USEDEFAULT ? 0 : x, y == CW_USEDEFAULT ? 0 : y,
                w == CW_USEDEFAULT ? 400 : w, h == CW_USEDEFAULT ? 300 : h,
                parent, nullptr, g_inst, nullptr);
            if (!client) return 0;
            MdiClientInfo info;
            info.frame = parent;
            info.firstChildId = firstId ? firstId : 0xFF00;
            g_mdiClients[client] = info;
            if (parent) g_mdiFrameClient[parent] = client;
            Logf("[MDI] MDICLIENT 建立 guest=%04X firstChildId=%04X\n",
                 GuestHwnd(client), info.firstChildId);
            return GuestHwnd(client);
        }
        // 預定義控制項類別
        if (IsControlClass(wcls)) {
            int ctlId = (int16_t)a.Word(8);
            if (!parent && (style & WS_CHILD) && g_lastTopClient)
                parent = g_lastTopClient;  // guest 在 WM_CREATE 用未賦值全域當 parent
            HWND ctl = CreateGuestControl(
                UpperWide(wcls), title, style, x, y, w, h, parent, ctlId);
            if (!ctl) {
                Logf("[API] CreateWindow(control %ls) 失敗 err=%lu\n",
                     wcls.c_str(), GetLastError());
                return 0;
            }
            return GuestHwnd(ctl);
        }
        GuestClass* gc = nullptr;
        auto it = g_classes.find(wcls);
        if (it != g_classes.end()) gc = &it->second;
        EnsureHostClass(wcls);
        HWND hwnd = nullptr;
        if (g_win31Frame && !parent && (style & WS_CAPTION) == WS_CAPTION) {
            // Win3.1 框：frame 視窗包住 guest 子視窗
            static bool frameClassReg = false;
            if (!frameClassReg) {
                WNDCLASSW fc{};
                fc.style = CS_DBLCLKS;
                fc.lpfnWndProc = FrameWndProc;
                fc.hInstance = g_inst;
                fc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
                fc.hbrBackground = (HBRUSH)(COLOR_WINDOW + 1);
                fc.lpszClassName = L"Win31Frame";
                ATOM fa = RegisterClassW(&fc);
                Logf("[API] Win31Frame class atom=%u err=%lu\n", fa,
                     GetLastError());
                frameClassReg = true;
            }
            int fw = (w == CW_USEDEFAULT) ? 560 : w;
            int fh = (h == CW_USEDEFAULT || w == CW_USEDEFAULT || h <= 0) ? 400 : h;
            if (style & WS_MAXIMIZE) {
                // CreateWindow 帶 WS_MAXIMIZE：虛擬顯示 800x600
                // （LANDER 地形 y=564 被 560x400 預設尺寸裁掉，
                // 第十四輪）
                x = 0; y = 0; fw = 800; fh = 600;
            }
            HWND frame = CreateWindowExW(0, L"Win31Frame", title.c_str(),
                                         WS_POPUP |
                                             (style & WS_VISIBLE),
                                         x, y, fw, fh, nullptr, nullptr,
                                         g_inst, nullptr);
            for (int retry = 0; !frame && retry < 30; ++retry) {
                // Wine 桌面偶發建立失敗（err=2）：重試數次，後段淨化參數
                Sleep(400); PumpHostMessages();
                DWORD fs = retry < 4 ? (WS_POPUP |
                                        (style & WS_VISIBLE))
                                     : WS_POPUP;
                frame = CreateWindowExW(0, L"Win31Frame",
                                        retry < 6 ? title.c_str() : L"",
                                        fs, x, y, fw, fh, nullptr, nullptr,
                                        g_inst, nullptr);
                Logf("[API] CreateWindow(frame) 重試 %d -> %p err=%lu\n",
                     retry, (void*)frame, GetLastError());
            }
            if (!frame) {
                Logf("[API] CreateWindow(frame) 失敗 err=%lu，改原生框\n",
                     GetLastError());
                hwnd = CreateWindowExW(0, HostClassName(wcls).c_str(), title.c_str(),
                                       style, x, y, fw, fh, parent,
                                       nullptr, g_inst, gc);
                if (!hwnd) return 0;
                if (gc) g_windowClass[hwnd] = gc;
                g_lastTopClient = hwnd;
                uint16_t g2 = GuestHwnd(hwnd);
                if (gc && gc->wndProcSel)
                    SendWmCreate(gc->wndProcSel, gc->wndProcOff, g2, style,
                                 x, y, w, h, a.Word(7), a.Word(8),
                                 a.Dword(10), wcls, title, hwnd);
                return g2;
            }
            DWORD childStyle = WS_CHILD | WS_VISIBLE | WS_CLIPCHILDREN |
                                   (style & (WS_CLIPSIBLINGS | WS_HSCROLL |
                                             WS_VSCROLL));
            hwnd = CreateWindowExW(0, HostClassName(wcls).c_str(), title.c_str(), childStyle,
                                   FrameBorderForStyle(style),
                                   FrameBorderForStyle(style) + FRAME_CAPTION,
                                   std::max(0, fw - 2 * FrameBorderForStyle(style)),
                                   std::max(0, fh - 2 * FrameBorderForStyle(style) - FRAME_CAPTION),
                                   frame, nullptr, g_inst, gc);
            if (!hwnd) {
                Logf("[API] CreateWindow(child) 失敗 err=%lu\n", GetLastError());
                DestroyWindow(frame);
                return 0;
            }
            FrameInfo fi;
            fi.child = hwnd;
            fi.guestStyle = style;
            g_frames[frame] = fi;
            g_childToFrame[hwnd] = frame;
        } else {
            hwnd = CreateWindowExW(0, HostClassName(wcls).c_str(), title.c_str(), style,
                                   x, y,
                                   w == CW_USEDEFAULT ? 560 : w,
                                   h == CW_USEDEFAULT ? 400 : h,
                                   parent, nullptr, g_inst, gc);
            if (!hwnd) {
                // Wine 對部分 style 組合（OWL 隱藏視窗 0x940A0000
                // 0x0）建立失敗：以淨化 style 重試
                DWORD safe = (style & WS_CHILD) ? WS_CHILD | WS_VISIBLE
                                                : WS_POPUP;
                if (style & WS_VISIBLE) safe |= WS_VISIBLE;
                hwnd = CreateWindowExW(0, HostClassName(wcls).c_str(), title.c_str(),
                                       safe, x, y,
                                       std::max(w == CW_USEDEFAULT ? 560 : w, 1),
                                       std::max(h == CW_USEDEFAULT ? 400 : h, 1),
                                       parent, nullptr, g_inst, gc);
                Logf("[API] CreateWindow 淨化重試 style=%08lX -> %p err=%lu\n",
                     safe, (void*)hwnd, GetLastError());
                for (int retry = 0; !hwnd && retry < 30; ++retry) {
                    // 最後手段：隱藏 popup 小視窗（OWL/Delphi 隱藏
                    // 應用程式視窗不需要真的顯示），Wine err=2 重試
                    Sleep(400); PumpHostMessages();
                    hwnd = CreateWindowExW(0, HostClassName(wcls).c_str(), L"",
                                           WS_POPUP, 0, 0, 10, 10,
                                           nullptr, nullptr, g_inst, gc);
                    Logf("[API] CreateWindow 隱藏重試 %d -> %p err=%lu\n",
                         retry, (void*)hwnd, GetLastError());
                }
            }
            if (!hwnd) {
                Logf("[API] CreateWindow 失敗 err=%lu\n", GetLastError());
                return 0;
            }
        }
        if (gc) g_windowClass[hwnd] = gc;
        uint16_t guest = GuestHwnd(hwnd);
        uint16_t menuParam = a.Word(8);
        if (!menuParam && gc && (gc->menuSel || gc->menuOff)) {
            int mid; std::string mname;
            ResNameArg(gc->menuSel, gc->menuOff, mid, mname);
            const NeResource* r = FindResIn(g_ne, 4, mid, mname);
            if (!r && !mname.empty())  // 名稱找不到時退回第一個選單資源
                r = FindResIn(g_ne, 4, 1, "");
            if (r) menuParam = ParseMenuTemplate(r->data);
            Logf("[API] CreateWindow 類別選單 id=%d name=%s -> menu=%04X\n",
                 mid, mname.c_str(), menuParam);
        }
        if (menuParam && g_menus.count(menuParam)) {
            auto fit = g_childToFrame.find(hwnd);
            if (fit != g_childToFrame.end()) {
                g_frames[fit->second].menu = menuParam;
                LayoutFrameChild(fit->second);
                InvalidateRect(fit->second, nullptr, FALSE);
            } else {
                SetMenu(hwnd, BuildHostMenu(menuParam));
            }
        }
        if (!parent) g_lastTopClient = hwnd;
        // 回呼 WM_NCCREATE + WM_CREATE（CREATESTRUCT16 lParam）
        if (gc && gc->wndProcSel)
            SendWmCreate(gc->wndProcSel, gc->wndProcOff, guest, style,
                         x, y, w, h, a.Word(7), a.Word(8), a.Dword(10),
                         wcls, title, hwnd);
        { RECT rc{}; GetWindowRect(hwnd, &rc);
          Logf("[API] CreateWindow 完成 guest=%04X rect=%ld,%ld-%ld,%ld visible=%d\n",
               guest, rc.left, rc.top, rc.right, rc.bottom,
               (int)IsWindowVisible(hwnd)); }
        return guest;
    }
    if (name == "ShowWindow") {
        ApiArgs a({2, 2});
        HWND h = HostHwnd(a.Word(0));
        Logf("[API] ShowWindow guest=%04X cmd=%u host=%p\n",
             a.Word(0), a.Word(1), (void*)h);
        if (!h) return 0;
        auto fit = g_childToFrame.find(h);
        // virtual iconic proxy（第十八輪 WinPong）：無 WS_CAPTION
        // 的頂層視窗最小化時宿主真最小化、Wine 無圖示區且不送
        // paint，guest 永遠等不到 iconic 通知啟動 timer。最小化
        // 當下才包 Win31Frame 並登記，之後走 frame iconic 路徑。
        if (fit == g_childToFrame.end() && g_win31Frame &&
            (a.Word(1) == SW_MINIMIZE || a.Word(1) == SW_SHOWMINIMIZED ||
             a.Word(1) == SW_SHOWMINNOACTIVE) &&
            !GetParent(h) &&
            !(GetWindowLongW(h, GWL_STYLE) & WS_CHILD) &&
            GetWindowTextLengthW(h) > 0) {
            wchar_t title[128] = {};
            GetWindowTextW(h, title, 127);
            WNDCLASSW fc{};
            fc.style = CS_DBLCLKS;
            fc.lpfnWndProc = FrameWndProc;
            fc.hInstance = g_inst;
            fc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
            fc.hbrBackground = (HBRUSH)(COLOR_WINDOW + 1);
            fc.lpszClassName = L"Win31Frame";
            RegisterClassW(&fc);
            HWND frame = CreateWindowExW(0, L"Win31Frame", title,
                                         WS_POPUP, 0, 0, 160, 64, nullptr,
                                         nullptr, g_inst, nullptr);
            if (frame) {
                SetParent(h, frame);
                SetWindowLongW(h, GWL_STYLE,
                               (GetWindowLongW(h, GWL_STYLE) &
                                ~WS_POPUP) | WS_CHILD | WS_VISIBLE);
                FrameInfo fi;
                fi.child = h;
                fi.guestStyle = WS_SYSMENU;
                g_frames[frame] = fi;
                g_childToFrame[h] = frame;
                fit = g_childToFrame.find(h);
                Logf("[FRAME] virtual iconic proxy 建立 guest=%04X\n",
                     a.Word(0));
            }
        }
        BOOL r;
        if (fit != g_childToFrame.end()) {
            ShowWindow(h, SW_SHOW);
            r = FrameShowWindow(fit->second, a.Word(1));
            if (a.Word(1) == SW_MINIMIZE ||
                a.Word(1) == SW_SHOWMINIMIZED ||
                a.Word(1) == SW_SHOWMINNOACTIVE) {
                // iconic 通知（第十八輪）：桌面型程式靠此啟動
                SendMessageW(h, WM_SIZE, SIZEICONIC, 0);
                SendMessageW(h, WM_PAINTICON, 0, 0);
                InvalidateRect(h, nullptr, TRUE);
            }
            // 第十五輪：首次顯示補送 WM_SIZE+WM_ACTIVATE。
            // SendWmCreate 的早期 WM_SIZE 在 guest CreateWindow
            // 回傳前、全域 HWND 未存入，幾何算成 0（SPIRO 全黑）；
            // 真 Windows 首次顯示會再送 WM_SIZE。
            static std::set<HWND> shownOnce;
            if (!shownOnce.count(h) && a.Word(1) != SW_HIDE &&
                a.Word(1) != SW_MINIMIZE) {
                shownOnce.insert(h);
                RECT crc{}; GetClientRect(h, &crc);
                SendMessageW(h, WM_SIZE, SIZE_RESTORED,
                             MAKELONG(crc.right, crc.bottom));
                SendMessageW(h, WM_ACTIVATE, WA_ACTIVE, 0);
            }
            RECT rc{}; GetWindowRect(fit->second, &rc);
            Logf("[API] ShowWindow frame rect=%ld,%ld-%ld,%ld visible=%d\n",
                 rc.left, rc.top, rc.right, rc.bottom,
                 (int)IsWindowVisible(fit->second));
        } else if ((a.Word(1) == SW_MAXIMIZE || a.Word(1) == 3) &&
                   (GetWindowLongW(h, GWL_STYLE) & WS_POPUP) &&
                   !(GetWindowLongW(h, GWL_STYLE) & WS_CHILD)) {
            // 第十五輪：owned WS_POPUP 最大化=虛擬螢幕 800x600
            // （Castle Startup placeholder y=800 靠 maximize 填滿，
            // 按鈕 y=566；填父 client 800x564 會裁掉按鈕）
            r = IsWindowVisible(h);
            ShowWindow(h, SW_SHOW);
            MoveWindow(h, 0, 0, 800, 600, TRUE);
            RedrawWindow(h, nullptr, nullptr,
                         RDW_INVALIDATE | RDW_ALLCHILDREN | RDW_UPDATENOW);
            Logf("[API] ShowWindow popup 最大化至虛擬螢幕 800x600\n");
        } else if ((a.Word(1) == SW_MAXIMIZE || a.Word(1) == 3) &&
                   GetParent(h)) {
            // 子視窗最大化=填滿父視窗 client（Win3.1 語意）；
            // 宿主 ShowWindow 會放大到整個螢幕，guest 以 1280x900
            // 排版（Castle Startup 按鈕 y=868 實測，第十三輪）
            RECT prc{}; GetClientRect(GetParent(h), &prc);
            r = IsWindowVisible(h);
            ShowWindow(h, SW_SHOW);
            MoveWindow(h, 0, 0, prc.right, prc.bottom, TRUE);
            RedrawWindow(h, nullptr, nullptr,
                         RDW_INVALIDATE | RDW_ALLCHILDREN | RDW_UPDATENOW);
            Logf("[API] ShowWindow 子視窗最大化至父 client %ldx%ld\n",
                 prc.right, prc.bottom);
        } else r = ShowWindow(h, a.Word(1));
        return r;
    }
    if (name == "UpdateWindow") {
        ApiArgs a({2});
        HWND h = HostHwnd(a.Word(0));
        if (!h) return 0;
        auto fit = g_childToFrame.find(h);
        if (fit != g_childToFrame.end()) UpdateWindow(fit->second);
        return UpdateWindow(h);
    }
    if (name == "DestroyWindow") {
        ApiArgs a({2});
        HWND h = HostHwnd(a.Word(0));
        if (!h) return 0;
        auto fit = g_childToFrame.find(h);
        if (fit != g_childToFrame.end()) {
            HWND frame = fit->second;
            DestroyWindow(h);
            return DestroyWindow(frame);
        }
        return DestroyWindow(h);
    }
    if (name == "SetWindowText") {
        ApiArgs a({2, 4});
        HWND h = HostHwnd(a.Word(0));
        if (!h) return 0;
        std::wstring t = ToWide(a.Str(1));
        auto fit = g_childToFrame.find(h);
        if (fit != g_childToFrame.end()) SetWindowTextW(fit->second, t.c_str());
        return SetWindowTextW(h, t.c_str());
    }
    if (name == "GetClientRect") {
        ApiArgs a({2, 4});
        HWND h = HostHwnd(a.Word(0));
        uint16_t sel, off; a.FarPtr(1, sel, off);
        RECT rc{};
        if (h) GetClientRect(h, &rc);
        g_mem.Write16(sel, off, (uint16_t)rc.left);
        g_mem.Write16(sel, off + 2, (uint16_t)rc.top);
        g_mem.Write16(sel, off + 4, (uint16_t)rc.right);
        g_mem.Write16(sel, off + 6, (uint16_t)rc.bottom);
        return 1;
    }
    if (name == "GetMessage") {
        ApiArgs a({4, 2, 2, 2});
        uint16_t sel, off; a.FarPtr(0, sel, off);
        MSG msg{};
        BOOL r = GetMessageW(&msg, HostHwnd(a.Word(1)), a.Word(2), a.Word(3));
        g_lastMsg = msg;
        g_haveLastMsg = true;
        SnapshotModifiers();
        WriteGuestMsg(sel, off, msg);
        return r ? 1 : 0;
    }
    if (name == "TranslateMessage") {
        if (g_haveLastMsg) return TranslateMessage(&g_lastMsg);
        return 0;
    }
    if (name == "DispatchMessage") {
        ApiArgs a({4});
        if (g_haveLastMsg) {
            LRESULT r = DispatchMessageW(&g_lastMsg);
            g_haveLastMsg = false;
            return (uint32_t)r;
        }
        uint16_t sel, off; a.FarPtr(0, sel, off);
        MSG msg{};
        msg.hwnd = HostHwnd(g_mem.Read16(sel, off));
        msg.message = g_mem.Read16(sel, off + 2);
        msg.wParam = g_mem.Read16(sel, off + 4);
        msg.lParam = (LPARAM)g_mem.Read32(sel, off + 6);
        return (uint32_t)DispatchMessageW(&msg);
    }
    if (name == "PostQuitMessage") {
        ApiArgs a({2});
        PostQuitMessage((int16_t)a.Word(0));
        return 0;
    }
    if (name == "PostMessage") {
        ApiArgs a({2, 2, 2, 4});
        HWND h = HostHwnd(a.Word(0));
        return h ? PostMessageW(h, a.Word(1), a.Word(2), (LPARAM)a.Dword(3)) : 0;
    }
    if (name == "SendMessage") {
        ApiArgs a({2, 2, 2, 4});
        HWND h = HostHwnd(a.Word(0));
        if (!h) return 0;
        return GuestSendMessage(h, a.Word(1), a.Word(2), a.Dword(3));
    }
    if (name == "DefWindowProc") {
        ApiArgs a({2, 2, 2, 4});
        HWND h = HostHwnd(a.Word(0));
        if (!h) return 0;
        if (PaintIconicDefault(h, a.Word(1))) return 0;
        // SC_* 預設處理轉 frame（child 宿主 DefWindowProc 無效）
        if (a.Word(1) == WM_SYSCOMMAND) {
            auto fit = g_childToFrame.find(h);
            if (fit != g_childToFrame.end()) {
                switch (a.Word(2) & 0xFFF0) {
                    case SC_MINIMIZE:
                        FrameShowWindow(fit->second, SW_MINIMIZE); return 0;
                    case SC_MAXIMIZE:
                        FrameShowWindow(fit->second, SW_MAXIMIZE); return 0;
                    case SC_RESTORE:
                        FrameShowWindow(fit->second, SW_RESTORE); return 0;
                    case SC_CLOSE:
                        PostMessageW(fit->second, WM_CLOSE, 0, 0); return 0;
                }
            }
        }
        return (uint32_t)DefWindowProcW(h, a.Word(1), a.Word(2),
                                        (LPARAM)a.Dword(3));
    }
    if (name == "MessageBox") {
        ApiArgs a({2, 4, 4, 2});
        HWND h = HostHwnd(a.Word(0));
        Logf("[API] MessageBox \"%s\" / \"%s\" type=%04X\n",
             a.Str(1).c_str(), a.Str(2).c_str(), a.Word(3));
        return MessageBoxW(h, ToWide(a.Str(1)).c_str(),
                           ToWide(a.Str(2)).c_str(), a.Word(3));
    }
    if (name == "LoadIcon" || name == "LoadCursor") {
        ApiArgs a({2, 4});
        uint16_t sel, off; a.FarPtr(1, sel, off);
        int id; std::string rname;
        ResNameArg(sel, off, id, rname);
        uint16_t guest = g_nextHandle++;
        if (a.Word(0) == 0) {
            // 系統圖示/游標（MAKEINTRESOURCE id）
            if (name == "LoadIcon") {
                LPCWSTR res = IDI_APPLICATION;
                if (id == 32513) res = IDI_HAND;
                else if (id == 32514) res = IDI_QUESTION;
                else if (id == 32515) res = IDI_EXCLAMATION;
                else if (id == 32516) res = IDI_ASTERISK;
                g_icons[guest] = LoadIconW(nullptr, res);
            } else {
                LPCWSTR res = IDC_ARROW;
                if (id == 32513) res = IDC_IBEAM;
                else if (id == 32514) res = IDC_WAIT;
                else if (id == 32515) res = IDC_CROSS;
                else if (id == 32646) res = IDC_SIZEALL;
                g_cursors[guest] = LoadCursorW(nullptr, res);
            }
            return guest;
        }
        NeModule* owner = ModuleByHandle(a.Word(0));
        if (!owner) owner = &g_ne;
        if (name == "LoadIcon") {
            HICON icon = LoadGuestIcon(*owner, id, rname);
            Logf("[API] LoadIcon id=%d name=%s -> %s\n", id,
                 rname.c_str(), icon ? "ok" : "NULL");
            if (!icon) return 0;
            g_icons[guest] = icon;
        } else {
            HCURSOR cur = LoadGuestCursor(*owner, id, rname);
            Logf("[API] LoadCursor id=%d name=%s -> %s\n", id,
                 rname.c_str(), cur ? "ok" : "NULL");
            if (!cur) return 0;
            g_cursors[guest] = cur;
        }
        return guest;
    }
    if (name == "DrawIcon") {
        ApiArgs a({2, 2, 2, 2});
        HDC dc = HostHdc(a.Word(0));
        auto it = g_icons.find(a.Word(3));
        if (!dc || it == g_icons.end()) return 0;
        return DrawIconEx(dc, (int16_t)a.Word(1), (int16_t)a.Word(2),
                          it->second, 32, 32, 0, nullptr, DI_NORMAL);
    }
    if (name == "DestroyIcon") {
        ApiArgs a({2});
        auto it = g_icons.find(a.Word(0));
        if (it == g_icons.end()) return 0;
        DestroyIcon(it->second);
        g_icons.erase(it);
        return 1;
    }
    if (name == "SetCursor") {
        ApiArgs a({2});
        uint16_t prev = g_currentCursor;
        auto it = g_cursors.find(a.Word(0));
        if (it != g_cursors.end()) {
            SetCursor(it->second);
            g_currentCursor = a.Word(0);
        } else if (a.Word(0) == 0) {
            SetCursor(nullptr);
            g_currentCursor = 0;
        }
        return prev;
    }
    if (name == "DestroyCursor") {
        ApiArgs a({2});
        auto it = g_cursors.find(a.Word(0));
        if (it == g_cursors.end()) return 0;
        DestroyCursor(it->second);
        g_cursors.erase(it);
        return 1;
    }
    if (name == "BeginPaint") {
        ApiArgs a({2, 4});
        HWND h = HostHwnd(a.Word(0));
        uint16_t sel, off; a.FarPtr(1, sel, off);
        PAINTSTRUCT ps{};
        HDC dc = h ? BeginPaint(h, &ps) : nullptr;
        if (h) g_paintValidated[h] = true;
        if (h && g_needErase.count(h)) {
            ps.fErase = TRUE;
            g_needErase.erase(h);
        }
        // PAINTSTRUCT16: hdc, fErase, rcPaint(8), fRestore, fIncUpdate, reserved(16)
        uint16_t guestDc = GuestHdc(dc);
        g_mem.Write16(sel, off, guestDc);
        g_mem.Write16(sel, off + 2, ps.fErase);
        g_mem.Write16(sel, off + 4, (uint16_t)ps.rcPaint.left);
        g_mem.Write16(sel, off + 6, (uint16_t)ps.rcPaint.top);
        g_mem.Write16(sel, off + 8, (uint16_t)ps.rcPaint.right);
        g_mem.Write16(sel, off + 10, (uint16_t)ps.rcPaint.bottom);
        // 保存 PAINTSTRUCT 供 EndPaint（以 guest hdc 為鍵存入靜態表）
        static std::map<uint16_t, PAINTSTRUCT> paintMap;
        paintMap[guestDc] = ps;
        // 用全域指標傳遞：存入 hdcMap 旁的 map（簡化：static thread_local）
        extern std::map<uint16_t, PAINTSTRUCT>* g_paintMapPtr;
        g_paintMapPtr = &paintMap;
        return guestDc;
    }
    if (name == "EndPaint") {
        ApiArgs a({2, 4});
        HWND h = HostHwnd(a.Word(0));
        uint16_t sel, off; a.FarPtr(1, sel, off);
        uint16_t guestDc = g_mem.Read16(sel, off);
        extern std::map<uint16_t, PAINTSTRUCT>* g_paintMapPtr;
        if (h && g_paintMapPtr && g_paintMapPtr->count(guestDc)) {
            // 清 DC 選取物件表：宿主 HDC 回收重用會拿到 stale
            // guest handle，guest 還原錯誤 pen/brush（Wintris 邊框）
            g_selectedGdi.erase((*g_paintMapPtr)[guestDc].hdc);
            EndPaint(h, &(*g_paintMapPtr)[guestDc]);
            g_paintMapPtr->erase(guestDc);
        }
        g_hdcMap.erase(guestDc);
        return 1;
    }
    if (name == "GetDC") {
        ApiArgs a({2});
        HWND h = HostHwnd(a.Word(0));
        return GuestHdc(GetDC(h));  // h=NULL 時為螢幕 DC
    }
    if (name == "ReleaseDC") {
        ApiArgs a({2, 2});
        HWND h = HostHwnd(a.Word(0));
        HDC dc = HostHdc(a.Word(1));
        if (dc) g_selectedGdi.erase(dc);
        if (h && dc) ReleaseDC(h, dc);
        g_hdcMap.erase(a.Word(1));
        return 1;
    }
    // --- GDI ---
    if (name == "TextOut") {
        ApiArgs a({2, 2, 2, 4, 2});
        HDC dc = HostHdc(a.Word(0));
        if (!dc) return 0;
        uint16_t sel, off; a.FarPtr(3, sel, off);
        int count = (int16_t)a.Word(4);
        std::string s;
        for (int i = 0; i < count; ++i)
            s.push_back((char)g_mem.Read8(sel, (uint16_t)(off + i)));
        std::wstring w = ToWide(s);
        // guest 有選自建字型就用它；否則 Win3.1 預設字型感：微軟正黑體
        HFONT font = DcHasGuestFont(dc) ? nullptr : DefaultTcFont();
        HGDIOBJ of = font ? SelectObject(dc, font) : nullptr;
        BOOL r = TextOutW(dc, (int16_t)a.Word(1), (int16_t)a.Word(2),
                          w.c_str(), (int)w.size());
        if (font) {
            SelectObject(dc, of);
            DeleteObject(font);
        }
        return r;
    }
    if (name == "GetStockObject") {
        ApiArgs a({2});
        return GuestGdiObj(GetStockObject(a.Word(0)), true);
    }
    // --- KERNEL 記憶體管理 ---
    if (name == "GlobalAlloc") {
        ApiArgs a({2, 4});
        uint16_t h = GuestGlobalAlloc(a.Word(0), a.Dword(1));
        Logf("[MEM] GlobalAlloc flags=%04X size=%u -> %04X\n",
             a.Word(0), a.Dword(1), h);
        return h;
    }
    if (name == "GlobalFree") {
        ApiArgs a({2});
        uint16_t h = GlobalHandleNorm(a.Word(0));
        if (g_globalBlocks.count(h)) {
            g_globalBlocks.erase(h);
            g_mem.FreeBlock(h);
            return 0;
        }
        return a.Word(0);
    }
    if (name == "GlobalLock") {
        ApiArgs a({2});
        uint16_t h = GlobalHandleNorm(a.Word(0));
        auto it = g_globalBlocks.find(h);
        if (it == g_globalBlocks.end()) return 0;
        it->second.lockCount++;
        // 回傳奇數 selector（handle+1，VB GrowHeap parity 檢查）
        if (!g_mem.Valid((uint16_t)(h + 1)) && g_mem.Valid(h))
            g_mem.segs[(uint16_t)(h + 1)] = g_mem.segs[h];
        return (uint32_t)(h | 1) << 16;
    }
    if (name == "GlobalUnlock") {
        ApiArgs a({2});
        auto it = g_globalBlocks.find(GlobalHandleNorm(a.Word(0)));
        if (it == g_globalBlocks.end()) return 0;
        if (it->second.lockCount > 0) it->second.lockCount--;
        return it->second.lockCount > 0 ? 1 : 0;
    }
    if (name == "GlobalSize") {
        ApiArgs a({2});
        auto it = g_globalBlocks.find(GlobalHandleNorm(a.Word(0)));
        Logf("[MEM] GlobalSize h=%04X -> %u\n", a.Word(0),
             it == g_globalBlocks.end() ? 0 : it->second.size);
        return it == g_globalBlocks.end() ? 0 : it->second.size;
    }
    if (name == "GlobalReAlloc") {
        ApiArgs a({2, 4, 2});
        uint16_t h = GlobalHandleNorm(a.Word(0));
        auto it = g_globalBlocks.find(h);
        if (it == g_globalBlocks.end()) {
            // 有效 selector（segment handle 等）原地 resize 回同
            // handle：Shrinker LoadAppSeg 以回傳值==原 handle
            // 判定成功，配新 handle 會被判失敗
            if (g_mem.Valid(h)) {
                g_globalBlocks[h] = {a.Dword(1), 0, a.Word(2)};
                g_mem.Resize(h, a.Dword(1));
                return h;
            }
            return GuestGlobalAlloc(a.Word(2), a.Dword(1));
        }
        it->second.size = a.Dword(1);
        g_mem.Resize(h, a.Dword(1));
        return h;
    }
    if (name == "GlobalHandle") {
        // Win16 GlobalHandle 回 DX:AX = selector:handle，
        // Shrinker LoadAppSeg 靠 DX 取 selector 做 alias
        ApiArgs a({2});
        uint16_t in = a.Word(0);
        uint16_t h = GlobalHandleNorm(in);
        uint16_t sel = (h & 1) ? h
                       : g_mem.Valid((uint16_t)(h + 1)) ? (uint16_t)(h + 1)
                                                        : h;
        Logf("[MEM] GlobalHandle(%04X) -> %04X:%04X\n", in, sel, h);
        return ((uint32_t)sel << 16) | h;
    }
    if (name == "GlobalFlags") {
        ApiArgs a({2});
        auto it = g_globalBlocks.find(GlobalHandleNorm(a.Word(0)));
        return it == g_globalBlocks.end() ? 0
               : (it->second.flags | (it->second.lockCount & 0xFF));
    }
    if (name == "LocalAlloc") {
        ApiArgs a({2, 2});
        return GuestLocalAlloc(a.Word(0), a.Word(1));
    }
    if (name == "LocalFree") {
        ApiArgs a({2});
        auto hit = g_localHeaps.find(g_cpu.DS());
        if (hit != g_localHeaps.end()) {
            auto bit = hit->second.blocks.find(a.Word(0));
            if (bit != hit->second.blocks.end()) {
                bit->second.used = false;
                return 0;
            }
        }
        auto it = g_localBlocks.find(a.Word(0));
        if (it != g_localBlocks.end()) { it->second.used = false; return 0; }
        return a.Word(0);
    }
    if (name == "LocalLock") { ApiArgs a({2}); return a.Word(0); }
    if (name == "LocalUnlock") { ApiArgs a({2}); return 0; }
    if (name == "LocalSize") {
        ApiArgs a({2});
        auto hit = g_localHeaps.find(g_cpu.DS());
        if (hit != g_localHeaps.end()) {
            auto bit = hit->second.blocks.find(a.Word(0));
            if (bit != hit->second.blocks.end()) return bit->second.size;
        }
        auto it = g_localBlocks.find(a.Word(0));
        return it == g_localBlocks.end() ? 0 : it->second.size;
    }
    if (name == "LocalReAlloc") {
        ApiArgs a({2, 2, 2});
        // per-segment heap（VB 型別表陣列）：舊碼只查主 heap，
        // 資料沒複製就搬到清零新塊，registry 鏈成環死迴圈
        // （第十七輪 Chinese Solitaire 根因）
        auto hit = g_localHeaps.find(g_cpu.DS());
        if (hit != g_localHeaps.end()) {
            auto bit = hit->second.blocks.find(a.Word(0));
            if (bit != hit->second.blocks.end()) {
                if (bit->second.size >= a.Word(1)) return a.Word(0);
                uint16_t oldSize = bit->second.size;
                uint16_t nh = GuestLocalAlloc(a.Word(2), a.Word(1));
                if (!nh) return 0;
                int n = std::min<int>(oldSize, a.Word(1));
                for (int i = 0; i < n; ++i)
                    g_mem.Write8(g_cpu.DS(), (uint16_t)(nh + i),
                                 g_mem.Read8(g_cpu.DS(),
                                             (uint16_t)(a.Word(0) + i)));
                hit->second.blocks[a.Word(0)].used = false;
                return nh;
            }
        }
        auto it = g_localBlocks.find(a.Word(0));
        if (it != g_localBlocks.end() && it->second.size >= a.Word(1))
            return a.Word(0);
        uint16_t nh = GuestLocalAlloc(a.Word(2), a.Word(1));
        if (nh && it != g_localBlocks.end()) {
            uint16_t sel = LocalHeapSel();
            int n = std::min<int>(it->second.size, a.Word(1));
            for (int i = 0; i < n; ++i)
                g_mem.Write8(sel, (uint16_t)(nh + i),
                             g_mem.Read8(sel, (uint16_t)(a.Word(0) + i)));
            it->second.used = false;
        }
        return nh;
    }
    if (name == "LocalHandle") { ApiArgs a({2}); return a.Word(0); }
    if (name == "GetFreeSpace") { ApiArgs a({2}); return 0x00800000; }  // 8MB（明標近似）
    if (name == "GetWinFlags") { return 0x00000C25; }  // WF_PMODE|WF_CPU386|WF_ENHANCED|WF_80x87
    if (name == "GetCurrentTask") { return 0x0DEF; }
    // --- KERNEL 字串 ---
    if (name == "lstrlen") {
        ApiArgs a({4});
        return (uint32_t)a.Str(0).size();
    }
    if (name == "lstrcpy" || name == "lstrcat") {
        ApiArgs a({4, 4});
        uint16_t sel, off; a.FarPtr(0, sel, off);
        std::string dst = (name == "lstrcat") ? g_mem.ReadStr(sel, off) : "";
        dst += a.Str(1);
        WriteGuestStr(sel, off, dst, 0x7FFF);
        return a.Dword(0);
    }
    if (name == "lstrcmp" || name == "lstrcmpi") {
        ApiArgs a({4, 4});
        std::string s1 = a.Str(0), s2 = a.Str(1);
        int r = (name == "lstrcmpi") ? _stricmp(s1.c_str(), s2.c_str())
                                     : strcmp(s1.c_str(), s2.c_str());
        static int cmpLog = 0;
        ++cmpLog;
        if (cmpLog <= 30 || cmpLog % 50000 == 0) {
            Logf("[STR] %s \"%s\" vs \"%s\" -> %d\n", name.c_str(),
                 s1.c_str(), s2.c_str(), r); }
        return (uint16_t)(r < 0 ? -1 : (r > 0 ? 1 : 0));
    }
    // --- KERNEL 檔案 I/O ---
    if (name == "_lopen" || name == "_lcreat" || name == "OpenFile") {
        std::string path;
        const char* mode = "rb";
        uint16_t ofSel = 0, ofOff = 0;
        if (name == "OpenFile") {
            ApiArgs a({4, 4, 2});
            path = a.Str(0);
            uint16_t style = a.Word(2);
            if (style & 0x1000) mode = "wb";          // OF_CREATE
            else if ((style & 3) == 1) mode = "r+b";  // OF_WRITE
            else if ((style & 3) == 2) mode = "r+b";  // OF_READWRITE
            uint16_t sel, off; a.FarPtr(1, sel, off);
            ofSel = sel; ofOff = off;
            if (sel) {
                g_mem.Write8(sel, off, 128);       // cBytes
                g_mem.Write8(sel, off + 1, 1);     // fFixedDisk
                g_mem.Write16(sel, off + 2, 0);    // nErrCode
                WriteGuestStr(sel, off + 8, path, 120);  // szPathName
            }
            Logf("[FILE] OpenFile %s style=%04X\n", path.c_str(), style);
        } else if (name == "_lcreat") {
            ApiArgs a({4, 2});
            path = a.Str(0);
            mode = "wb";
        } else {
            ApiArgs a({4, 2});
            path = a.Str(0);
            mode = a.Word(1) == 0 ? "rb" : "r+b";
        }
        for (auto& ch : path) if (ch == '\\') ch = '/';
        // 相對路徑以 guest exe 目錄為準（guest 預期 cwd=程式目錄）；
        // 路徑已含 guest 目錄時不可再前綴（Chinese Solitaire
        // VBRUN300.DLL 探測雙重前綴失敗，第十三輪）
        std::string origPath = path;
        size_t slash = g_ne.path.find_last_of("\\/");
        std::string guestDir = slash == std::string::npos
                                   ? "" : g_ne.path.substr(0, slash + 1);
        for (auto& ch : guestDir) if (ch == '\\') ch = '/';
        bool relative = !path.empty() && path[0] != '/' &&
                        !(path.size() > 1 && path[1] == ':');
        FILE* f = nullptr;
        if (relative && mode[0] == 'r') {
            // 讀取依序試：原名、guest 目錄+原名、guest 目錄+檔名
            f = fopen(path.c_str(), mode);
            if (!f && path.rfind(guestDir, 0) != 0) {
                std::string cand = guestDir + path;
                f = fopen(cand.c_str(), mode);
                if (f) path = cand;
            }
            if (!f) {
                size_t bs = origPath.find_last_of('/');
                std::string cand = guestDir +
                    (bs == std::string::npos ? origPath
                                             : origPath.substr(bs + 1));
                f = fopen(cand.c_str(), mode);
                if (f) path = cand;
            }
            if (!f) {
                // Windows 搜尋順序補 WINDOWS/SYSTEM 目錄：自
                // guest 目錄逐層往上找（第十九輪 SOUNDOLE
                // OpenFile CTRES.DLL 在 C/WINDOWS 找不到）
                size_t bs = origPath.find_last_of('/');
                std::string base = bs == std::string::npos
                                       ? origPath
                                       : origPath.substr(bs + 1);
                std::string dir = guestDir;
                for (int up = 0; up < 6 && !f && dir.size() > 1;
                     ++up) {
                    for (const char* sub :
                         {"WINDOWS/", "windows/", "WINDOWS/SYSTEM/",
                          "windows/system/", "SYSTEM/", "system/"}) {
                        std::string cand = dir + sub + base;
                        f = fopen(cand.c_str(), mode);
                        if (f) { path = cand; break; }
                    }
                    size_t p = dir.find_last_of('/', dir.size() - 2);
                    if (p == std::string::npos) break;
                    dir = dir.substr(0, p + 1);
                }
            }
        } else {
            if (relative && path.rfind(guestDir, 0) != 0)
                path = guestDir + path;
            f = fopen(path.c_str(), mode);
        }
        if (!f && mode[0] == 'r' && mode[1] == '+')
            f = fopen(path.c_str(), "w+b");
        if (!f) g_lastFileFail = origPath;
        Logf("[FILE] open %s mode=%s -> %s\n", path.c_str(), mode,
             f ? "ok" : "fail");
        if (!f && ofSel)  // OFSTRUCT.nErrCode=2 檔案不存在（Klotski）
            g_mem.Write16(ofSel, ofOff + 2, 2);
        return GuestFile(f);
    }
    if (name == "_lread" || name == "_lwrite") {
        ApiArgs a({2, 4, 2});
        auto it = g_files.find(a.Word(0));
        if (it == g_files.end()) return 0xFFFF;
        uint16_t sel, off; a.FarPtr(1, sel, off);
        int count = a.Word(2);
        int done = 0;
        for (int i = 0; i < count; ++i) {
            if (name == "_lread") {
                int ch = fgetc(it->second);
                if (ch == EOF) break;
                g_mem.Write8(sel, (uint16_t)(off + i), (uint8_t)ch);
            } else {
                if (fputc(g_mem.Read8(sel, (uint16_t)(off + i)),
                          it->second) == EOF)
                    break;
            }
            ++done;
        }
        Logf("[FILE] %s sel=%04X off=%04X count=%d done=%d\n",
             name.c_str(), sel, off, count, done);
        return done;
    }
    if (name == "_lclose") {
        ApiArgs a({2});
        auto it = g_files.find(a.Word(0));
        if (it != g_files.end()) {
            fclose(it->second);
            g_files.erase(it);
        }
        return 0;
    }
    if (name == "_llseek") {
        ApiArgs a({2, 4, 2});
        auto it = g_files.find(a.Word(0));
        if (it == g_files.end()) return 0xFFFFFFFF;
        fseek(it->second, (long)(int32_t)a.Dword(1), a.Word(2));
        return (uint32_t)ftell(it->second);
    }
    // --- 資源 ---
    if (name == "FindResource") {
        ApiArgs a({2, 4, 4});
        uint16_t nSel, nOff, tSel, tOff;
        a.FarPtr(1, nSel, nOff);
        a.FarPtr(2, tSel, tOff);
        int id; std::string rname;
        ResNameArg(nSel, nOff, id, rname);
        NeModule* owner = ModuleByHandle(a.Word(0));
        if (!owner) owner = &g_ne;
        const NeResource* r = nullptr;
        if (!tSel) r = FindResIn(*owner, tOff, id, rname);
        else {
            std::string tname = g_mem.ReadStr(tSel, tOff);
            for (auto& res : owner->resources)
                if (_stricmp(res.typeName.c_str(), tname.c_str()) == 0 &&
                    (res.id == id || res.name == rname))
                    r = &res;
            if (!r) {
                // Borland 名稱表自訂 type（HEARTS CARD_DEF ->
                // type 0x7F01，第十五輪）
                for (auto& kv : owner->resNameIds) {
                    if (kv.first.second != UpperStr(tname) &&
                        kv.first.second !=
                            UpperStr(tname) + "#" + std::to_string(id))
                        continue;
                    if (kv.second != id && !rname.empty()) continue;
                    r = FindResIn(*owner, kv.first.first, id);
                    if (r) break;
                }
            }
        }
        Logf("[RES] FindResource owner=%04X type=%s id=%d name=%s -> %s\n",
             a.Word(0), tSel ? g_mem.ReadStr(tSel, tOff).c_str()
                              : std::to_string(tOff).c_str(),
             id, rname.c_str(), r ? "ok" : "NOT FOUND");
        if (!r) return 0;
        uint16_t h = g_nextHandle++;
        g_resHandles[h] = r;
        return h;
    }
    if (name == "LoadResource") { ApiArgs a({2, 2}); return a.Word(1); }
    if (name == "LockResource") {
        ApiArgs a({2});
        auto it = g_resHandles.find(a.Word(0));
        if (it == g_resHandles.end()) return 0;
        uint16_t sel = GuestGlobalAlloc(0, (uint32_t)it->second->data.size());
        for (size_t i = 0; i < it->second->data.size(); ++i)
            g_mem.Write8(sel, (uint16_t)i, it->second->data[i]);
        return (uint32_t)sel << 16;
    }
    if (name == "FreeResource") { ApiArgs a({2}); return 0; }
    if (name == "SizeofResource") {
        ApiArgs a({2, 2});
        auto it = g_resHandles.find(a.Word(1));
        return it == g_resHandles.end() ? 0
               : (uint32_t)it->second->data.size();
    }
    if (name == "LoadString") {
        ApiArgs a({2, 2, 4, 2});
        int id = a.Word(1);
        NeModule* owner = ModuleByHandle(a.Word(0));
        if (!owner) owner = &g_ne;
        const NeResource* r = FindResIn(*owner, 6, (id >> 4) + 1);
        std::string s;
        if (r) {
            size_t p = 0;
            for (int i = 0; i < 16 && p < r->data.size(); ++i) {
                int len = r->data[p++];
                if (i == (id & 15)) {
                    s.assign((char*)&r->data[p],
                             std::min<size_t>(len, r->data.size() - p));
                    break;
                }
                p += len;
            }
        }
        uint16_t sel, off; a.FarPtr(2, sel, off);
        return WriteGuestStr(sel, off, s, a.Word(3));
    }
    if (name == "LoadMenu") {
        ApiArgs a({2, 4});
        uint16_t sel, off; a.FarPtr(1, sel, off);
        int id; std::string rname;
        ResNameArg(sel, off, id, rname);
        NeModule* owner = ModuleByHandle(a.Word(0));
        if (!owner) owner = &g_ne;
        const NeResource* r = FindResIn(*owner, 4, id, rname);
        if (!r) return 0;
        return ParseMenuTemplate(r->data);
    }
    if (name == "LoadBitmap") {
        ApiArgs a({2, 4});
        uint16_t sel, off; a.FarPtr(1, sel, off);
        int id; std::string rname;
        ResNameArg(sel, off, id, rname);
        NeModule* owner = ModuleByHandle(a.Word(0));
        if (!owner) owner = &g_ne;
        const NeResource* r = FindResIn(*owner, 2, id, rname);
        if (!r && !rname.empty()) {
            // named bitmap 找不到但模組有數字 id bitmap 時，
            // 依首次請求順序對映未用過的數字 id（Poker 牌面
            // Back/Templt/J/Q/K 共 15 張對 id 1-15，啟發式明標）
            static std::map<std::string, int> namedBmpMap;
            static std::map<std::string, int> namedBmpNext;
            std::string key = owner->moduleName + ":" + rname;
            auto mit = namedBmpMap.find(key);
            int useId;
            if (mit != namedBmpMap.end()) useId = mit->second;
            else {
                useId = ++namedBmpNext[owner->moduleName];
                namedBmpMap[key] = useId;
            }
            r = FindResIn(*owner, 2, useId, "");
            if (r) Logf("[API] LoadBitmap name=%s 啟發式對映 id=%d\n",
                        rname.c_str(), useId);
        }
        if (!r) {
            // OEM bitmap（OBM_* 32761 起，hInstance=NULL）：
            // 回宿主 OEM 圖（第十九輪 CALENDAR 實測，找不到
            // 會讓 guest 直接結束）
            if (id >= 32761) {
                HBITMAP bmp = LoadBitmapW(nullptr,
                                          MAKEINTRESOURCEW(id));
                if (!bmp) bmp = CreateBitmap(16, 16, 1, 1, nullptr);
                uint16_t gh = GuestGdiObj(bmp);
                Logf("[API] LoadBitmap OEM id=%d -> %04X\n", id, gh);
                return gh;
            }
            Logf("[API] LoadBitmap id=%d name=%s 找不到資源\n",
                 id, rname.c_str());
            return 0;
        }
        HBITMAP bmp = BitmapFromResource(r->data);
        if (!bmp)
            Logf("[API] LoadBitmap id=%d 建立失敗 size=%zu\n",
                 id, r->data.size());
        uint16_t gh = GuestGdiObj(bmp);
        Logf("[API] LoadBitmap id=%d name=%s -> %04X\n", id,
             rname.c_str(), gh);
        return gh;
    }
    // --- USER 選單 ---
    if (name == "CreateMenu" || name == "CreatePopupMenu") {
        return NewGuestMenu();
    }
    if (name == "AppendMenu" || name == "InsertMenu") {
        // AppendMenu(hMenu, flags, id, item); InsertMenu(hMenu, pos, flags, id, item)
        bool insert = name == "InsertMenu";
        ApiArgs a(insert ? std::vector<int>{2, 2, 2, 2, 4}
                         : std::vector<int>{2, 2, 2, 4});
        uint16_t menu = a.Word(0);
        int pos = insert ? (int16_t)a.Word(1) : -1;
        uint16_t flags = a.Word(insert ? 2 : 1);
        uint16_t id = a.Word(insert ? 3 : 2);
        uint16_t sel, off; a.FarPtr(insert ? 4 : 3, sel, off);
        auto it = g_menus.find(menu);
        if (it == g_menus.end()) return 0;
        GuestMenuItem item;
        item.flags = flags;
        item.id = id;
        if (flags & MF_POPUP) item.submenu = id;
        else if (!(flags & MF_SEPARATOR) && sel)
            item.text = ToWide(g_mem.ReadStr(sel, off));
        if (pos < 0 || pos >= (int)it->second.items.size())
            it->second.items.push_back(item);
        else
            it->second.items.insert(it->second.items.begin() + pos, item);
        return 1;
    }
    if (name == "DeleteMenu" || name == "RemoveMenu") {
        ApiArgs a({2, 2, 2});
        auto it = g_menus.find(a.Word(0));
        if (it == g_menus.end()) return 0;
        auto& items = it->second.items;
        if (a.Word(2) & MF_BYPOSITION) {
            int pos = a.Word(1);
            if (pos < (int)items.size()) items.erase(items.begin() + pos);
        } else {
            for (size_t i = 0; i < items.size(); ++i)
                if (items[i].id == a.Word(1)) { items.erase(items.begin() + i); break; }
        }
        return 1;
    }
    if (name == "ChangeMenu") {
        // ChangeMenu(hMenu, cmd, lpNewItem, idInsert, flags) 舊式選單變更
        ApiArgs a({2, 2, 4, 2, 2});
        uint16_t flags = a.Word(4);
        if (flags & MF_APPEND) {
            GuestMenuItem item;
            item.flags = flags & ~(MF_APPEND | MF_CHANGE | MF_DELETE | MF_REMOVE);
            item.id = a.Word(3);
            item.text = (flags & MF_BITMAP) ? L"" : ToWide(a.Str(2));
            if (g_menus.count(a.Word(0)))
                g_menus[a.Word(0)].items.push_back(item);
        } else if (flags & (MF_DELETE | MF_REMOVE)) {
            if (g_menus.count(a.Word(0))) {
                auto& items = g_menus[a.Word(0)].items;
                for (size_t i = 0; i < items.size(); ++i)
                    if (items[i].id == a.Word(1)) {
                        items.erase(items.begin() + i); break;
                    }
            }
        } else {
            GuestMenuItem* item = FindMenuItemRec(a.Word(0), a.Word(1));
            if (item) {
                item->id = a.Word(3);
                if (!(flags & MF_BITMAP)) item->text = ToWide(a.Str(2));
                item->flags = flags & ~(MF_CHANGE | MF_APPEND);
            }
        }
        return 1;
    }
    if (name == "CheckMenuItem" || name == "EnableMenuItem") {
        ApiArgs a({2, 2, 2});
        GuestMenuItem* item = FindMenuItemRec(a.Word(0), a.Word(1));
        if (!item) return 0xFFFFFFFF;
        uint16_t mask = (name == "CheckMenuItem")
                            ? MF_CHECKED
                            : (MF_GRAYED | MF_DISABLED);
        uint16_t prev = item->flags & mask;
        item->flags = (item->flags & ~mask) | (a.Word(2) & mask);
        return prev;
    }
    if (name == "GetSubMenu") {
        ApiArgs a({2, 2});
        auto it = g_menus.find(a.Word(0));
        if (it == g_menus.end() || a.Word(1) >= it->second.items.size())
            return 0;
        return it->second.items[a.Word(1)].submenu;
    }
    if (name == "DestroyMenu") {
        ApiArgs a({2});
        return g_menus.erase(a.Word(0)) ? 1 : 0;
    }
    if (name == "GetMenu") {
        ApiArgs a({2});
        HWND h = HostHwnd(a.Word(0));
        auto fit = g_childToFrame.find(h);
        if (fit != g_childToFrame.end()) return g_frames[fit->second].menu;
        return 0;
    }
    if (name == "SetMenu") {
        ApiArgs a({2, 2});
        HWND h = HostHwnd(a.Word(0));
        if (!h) return 0;
        auto fit = g_childToFrame.find(h);
        if (fit != g_childToFrame.end()) {
            g_frames[fit->second].menu = a.Word(1);
            LayoutFrameChild(fit->second);
            InvalidateRect(fit->second, nullptr, FALSE);
        } else if (a.Word(1) && g_menus.count(a.Word(1))) {
            SetMenu(h, BuildHostMenu(a.Word(1)));
        } else {
            SetMenu(h, nullptr);
        }
        return 1;
    }
    if (name == "TrackPopupMenu") {
        ApiArgs a({2, 2, 2, 2, 2, 2, 4});
        if (!g_menus.count(a.Word(0))) return 0;
        HWND h = HostHwnd(a.Word(4));
        HMENU hm = BuildHostMenu(a.Word(0));
        if (h) SetForegroundWindow(h);
        int cmd = TrackPopupMenu(hm, TPM_RETURNCMD | TPM_LEFTALIGN,
                                 (int16_t)a.Word(2), (int16_t)a.Word(3),
                                 0, h, nullptr);
        DestroyMenu(hm);
        if (cmd && h) PostMessageW(h, WM_COMMAND, cmd, 0);
        return cmd ? 1 : 0;
    }
    if (name == "DrawMenuBar") { ApiArgs a({2}); return 1; }
    // --- USER 對話框 ---
    if (name == "DialogBox" || name == "DialogBoxParam" ||
        name == "CreateDialog" || name == "CreateDialogParam") {
        bool hasParam = name.find("Param") != std::string::npos;
        bool modal = name.find("DialogBox") == 0;
        ApiArgs a(hasParam ? std::vector<int>{2, 4, 2, 4, 4}
                           : std::vector<int>{2, 4, 2, 4});
        uint16_t sel, off; a.FarPtr(1, sel, off);
        int id; std::string rname;
        ResNameArg(sel, off, id, rname);
        const NeResource* r = FindRes(5, id, rname);
        if (!r) {
            Logf("[DLG] 找不到對話框資源 id=%d name=%s\n", id, rname.c_str());
            return 0xFFFF;
        }
        uint16_t procOff, procSel;
        a.FarPtr(3, procSel, procOff);
        Logf("[DLG] %s id=%d name=%s proc=%04X:%04X parent=%04X\n",
             name.c_str(), id, rname.c_str(), procSel, procOff,
             a.Word(2));
        uint32_t initParam = hasParam ? a.Dword(4) : 0;
        HWND parent = HostHwnd(a.Word(2));
        HWND dlg = CreateDialogFromTemplate(r->data, parent, procSel,
                                            procOff, initParam, modal);
        if (!dlg) return 0xFFFF;
        if (!modal) return GuestHwnd(dlg);
        // modal 迴圈
        // 不 disable parent：Wine 會連帶禁用 owned 對話框，
        // 按鈕點不動（第十八輪 TetWin/Kloks）；modal 迴圈已阻擋 guest
        MSG msg;
        while (g_dialogs.count(dlg) && !g_dialogs[dlg].ended) {
            if (!GetMessageW(&msg, nullptr, 0, 0)) {
                PostQuitMessage((int)msg.wParam);
                break;
            }
            // 對話框鍵盤導覽：Enter 預設按鈕/Esc 取消/Tab
            // （第十九輪按鈕檢查 WINVER Enter 無反應）
            if ((msg.message == WM_KEYDOWN || msg.message == WM_SYSKEYDOWN) &&
                msg.hwnd != dlg && !IsChild(dlg, msg.hwnd)) {
                // X11 焦點在 frame 上時鍵盤訊息 hwnd=frame，
                // IsDialogMessage 會略過；改掛 dialog 本體
                Logf("[DLG] modal key redirect wp=%04X hwnd=%p\n",
                     (unsigned)msg.wParam, (void*)msg.hwnd);
                msg.hwnd = dlg;
            }
            // modal 期間暫緩 owner paint（TetWin nag 巢狀重入，
            // 第二十輪）：真 Win3.1 modal disable owner 且
            // CS_SAVEBITS 不失效 update region
            if (msg.message == WM_PAINT && msg.hwnd != dlg &&
                !IsChild(dlg, msg.hwnd)) {
                auto fit2 = g_childToFrame.find(dlg);
                HWND dlgFrame = fit2 == g_childToFrame.end()
                                    ? nullptr : fit2->second;
                if (msg.hwnd != dlgFrame) {
                    ValidateRect(msg.hwnd, nullptr);
                    continue;
                }
            }
            if (IsDialogMessageW(dlg, &msg)) continue;
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        int result = g_dialogs.count(dlg) ? g_dialogs[dlg].result : 0;
        g_dialogs.erase(dlg);
        if (parent) {
            SetForegroundWindow(parent);
            InvalidateRect(parent, nullptr, FALSE);
        }
        return (uint16_t)result;
    }
    if (name == "EndDialog") {
        ApiArgs a({2, 2});
        HWND h = HostHwnd(a.Word(0));
        auto it = g_dialogs.find(h);
        if (it == g_dialogs.end()) return 0;
        it->second.ended = true;
        it->second.result = (int16_t)a.Word(1);
        auto fit = g_childToFrame.find(h);
        HWND frame = fit != g_childToFrame.end() ? fit->second : nullptr;
        DestroyWindow(h);
        if (frame) DestroyWindow(frame);
        if (!it->second.modal) g_dialogs.erase(h);
        return 1;
    }
    if (name == "GetDlgItem") {
        ApiArgs a({2, 2});
        HWND parent = HostHwnd(a.Word(0));
        HWND ctl = parent ? GetDlgItem(parent, (int16_t)a.Word(1)) : nullptr;
        return GuestHwnd(ctl);
    }
    if (name == "SetDlgItemText" || name == "GetDlgItemText") {
        ApiArgs a(name == "SetDlgItemText" ? std::vector<int>{2, 2, 4}
                                           : std::vector<int>{2, 2, 4, 2});
        HWND parent = HostHwnd(a.Word(0));
        HWND ctl = parent ? GetDlgItem(parent, (int16_t)a.Word(1)) : nullptr;
        if (!ctl) return 0;
        uint16_t sel, off; a.FarPtr(2, sel, off);
        if (name == "SetDlgItemText") {
            std::wstring t = ToWide(g_mem.ReadStr(sel, off));
            BOOL r = SetWindowTextW(ctl, t.c_str());
            Logf("[DLG] SetDlgItemText id=%d text=%ls -> %d\n",
                 (int16_t)a.Word(1), t.c_str(), r);
            InvalidateRect(ctl, nullptr, TRUE);
            return r;
        }
        wchar_t buf[512] = {};
        int r = GetWindowTextW(ctl, buf, 512);
        WriteGuestStr(sel, off, FromWide(buf), a.Word(3));
        return r;
    }
    if (name == "SendDlgItemMessage") {
        ApiArgs a({2, 2, 2, 2, 4});
        HWND parent = HostHwnd(a.Word(0));
        HWND ctl = parent ? GetDlgItem(parent, (int16_t)a.Word(1)) : nullptr;
        uint32_t r = GuestSendMessage(ctl, a.Word(2), a.Word(3), a.Dword(4));
        Logf("[DLG] SendDlgItemMessage id=%d msg=%04X ctl=%p -> %u\n",
             (int16_t)a.Word(1), a.Word(2), (void*)ctl, r);
        if (ctl && a.Word(2) == LB_ADDSTRING)
            Logf("[DLG] LB_GETCOUNT=%lld\n",
                 (long long)SendMessageW(ctl, LB_GETCOUNT, 0, 0));
        return r;
    }
    if (name == "CheckDlgButton" || name == "IsDlgButtonChecked") {
        ApiArgs a(name == "CheckDlgButton" ? std::vector<int>{2, 2, 2}
                                           : std::vector<int>{2, 2});
        HWND parent = HostHwnd(a.Word(0));
        HWND ctl = parent ? GetDlgItem(parent, (int16_t)a.Word(1)) : nullptr;
        if (!ctl) return 0;
        if (name == "CheckDlgButton")
            return SendMessageW(ctl, BM_SETCHECK, a.Word(2), 0);
        return (uint32_t)SendMessageW(ctl, BM_GETCHECK, 0, 0);
    }
    if (name == "SetDlgItemInt" || name == "GetDlgItemInt") {
        ApiArgs a(name == "SetDlgItemInt" ? std::vector<int>{2, 2, 2, 2}
                                          : std::vector<int>{2, 2, 4, 2});
        HWND parent = HostHwnd(a.Word(0));
        HWND ctl = parent ? GetDlgItem(parent, (int16_t)a.Word(1)) : nullptr;
        if (!ctl) return 0;
        if (name == "SetDlgItemInt") {
            wchar_t buf[32];
            swprintf(buf, 32, a.Word(3) ? L"%d" : L"%u",
                     (int)(int16_t)a.Word(2));
            return SetWindowTextW(ctl, buf);
        }
        wchar_t buf[64] = {};
        GetWindowTextW(ctl, buf, 64);
        return (uint16_t)wcstol(buf, nullptr, 10);
    }
    // --- USER 視窗雜項 ---
    if (name == "GetWindowText" || name == "GetWindowTextLength") {
        ApiArgs a(name == "GetWindowText" ? std::vector<int>{2, 4, 2}
                                          : std::vector<int>{2});
        HWND h = HostHwnd(a.Word(0));
        if (!h) return 0;
        wchar_t buf[512] = {};
        int r = GetWindowTextW(h, buf, 512);
        if (name == "GetWindowText") {
            uint16_t sel, off; a.FarPtr(1, sel, off);
            WriteGuestStr(sel, off, FromWide(buf), a.Word(2));
        }
        return r;
    }
    if (name == "EnableWindow") {
        ApiArgs a({2, 2});
        HWND h = HostHwnd(a.Word(0));
        return h ? EnableWindow(h, a.Word(1)) : 0;
    }
    if (name == "IsWindowEnabled") {
        ApiArgs a({2});
        HWND h = HostHwnd(a.Word(0));
        return h ? IsWindowEnabled(h) : 0;
    }
    if (name == "SetFocus") {
        ApiArgs a({2});
        HWND h = HostHwnd(a.Word(0));
        return GuestHwnd(h ? SetFocus(h) : nullptr);
    }
    if (name == "GetFocus") { return GuestHwnd(GetFocus()); }
    if (name == "GetActiveWindow") { return GuestHwnd(GetActiveWindow()); }
    if (name == "IsWindow") {
        ApiArgs a({2});
        HWND h = HostHwnd(a.Word(0));
        return h && IsWindow(h) ? 1 : 0;
    }
    if (name == "GetParent") {
        ApiArgs a({2});
        HWND h = HostHwnd(a.Word(0));
        if (!h) return 0;
        auto it = g_controlParent.find(h);
        if (it != g_controlParent.end()) return GuestHwnd(it->second);
        return GuestHwnd(GetParent(h));
    }
    if (name == "GetDlgCtrlID") {
        ApiArgs a({2});
        HWND h = HostHwnd(a.Word(0));
        auto it = g_controlId.find(h);
        return it == g_controlId.end() ? 0 : (uint16_t)it->second;
    }
    if (name == "InvalidateRect") {
        ApiArgs a({2, 4, 2});
        HWND h = HostHwnd(a.Word(0));
        if (!h) return 0;
        uint16_t sel, off; a.FarPtr(1, sel, off);
        if (!sel) return InvalidateRect(h, nullptr, a.Word(2));
        RECT rc{(int16_t)g_mem.Read16(sel, off),
                (int16_t)g_mem.Read16(sel, off + 2),
                (int16_t)g_mem.Read16(sel, off + 4),
                (int16_t)g_mem.Read16(sel, off + 6)};
        return InvalidateRect(h, &rc, a.Word(2));
    }
    if (name == "GetWindowRect") {
        ApiArgs a({2, 4});
        HWND h = HostHwnd(a.Word(0));
        uint16_t sel, off; a.FarPtr(1, sel, off);
        RECT rc{};
        if (h) {
            auto fit = g_childToFrame.find(h);
            GetWindowRect(fit != g_childToFrame.end() ? fit->second : h, &rc);
        }
        g_mem.Write16(sel, off, (uint16_t)rc.left);
        g_mem.Write16(sel, off + 2, (uint16_t)rc.top);
        g_mem.Write16(sel, off + 4, (uint16_t)rc.right);
        g_mem.Write16(sel, off + 6, (uint16_t)rc.bottom);
        return 1;
    }
    if (name == "MoveWindow") {
        ApiArgs a({2, 2, 2, 2, 2, 2});
        HWND h = HostHwnd(a.Word(0));
        if (!h) return 0;
        auto fit = g_childToFrame.find(h);
        HWND target = fit != g_childToFrame.end() ? fit->second : h;
        int nx = (int16_t)a.Word(1), ny = (int16_t)a.Word(2);
        int nw = (int16_t)a.Word(3), nh = (int16_t)a.Word(4);
        Logf("[API] MoveWindow guest=%04X x=%d y=%d w=%d h=%d\n",
             a.Word(0), nx, ny, nw, nh);
        // 尺寸位置未變不呼叫宿主 MoveWindow：比照真實 Windows 不送
        // WM_SIZE，避免 guest 在 WM_SIZE 內 MoveWindow 無限遞迴。
        RECT cur{};
        if (GetWindowRect(target, &cur)) {
            HWND par = GetParent(target);
            POINT tl{cur.left, cur.top};
            if (par) ScreenToClient(par, &tl);
            if (tl.x == nx && tl.y == ny &&
                cur.right - cur.left == nw && cur.bottom - cur.top == nh)
                return 1;
        }
        return MoveWindow(target, nx, ny, nw, nh, a.Word(5));
    }
    if (name == "GetSystemMetrics") {
        ApiArgs a({2});
        int idx = a.Word(0);
        // Win3.1 自繪 frame 模式：frame 相關 metrics 回傳與自繪常數
        // 一致的值，否則 guest 用宿主 metrics 算 overhead 每層差
        // delta，WM_SIZE 內反覆 MoveWindow 不收斂（WINTRIS 實測）。
        if (g_win31Frame) {
            if (idx == SM_CXFRAME || idx == SM_CYFRAME) return FRAME_BORDER;
            if (idx == SM_CXDLGFRAME || idx == SM_CYDLGFRAME) return 3;
            if (idx == SM_CXBORDER || idx == SM_CYBORDER) return 1;
            if (idx == SM_CYCAPTION) return FRAME_CAPTION;
            if (idx == SM_CYMENU) return FRAME_MENU;
            if (idx == SM_CXSIZE || idx == SM_CYSIZE) return 20;
            // 虛擬顯示尺寸：依螢幕縮放的舊程式（Wintris）在
            // 1280x900 會開到 98% 高；回 Win3.1 時代 800x600
            if (idx == SM_CXSCREEN || idx == SM_CXFULLSCREEN) return 800;
            if (idx == SM_CYSCREEN) return 600;
            if (idx == SM_CYFULLSCREEN) return 600 - FRAME_CAPTION;
        }
        return (uint16_t)GetSystemMetrics(idx);
    }
    if (name == "SetTimer" || name == "KillTimer") {
        ApiArgs a(name == "SetTimer" ? std::vector<int>{2, 2, 2, 4}
                                     : std::vector<int>{2, 2});
        HWND h = HostHwnd(a.Word(0));
        if (name == "KillTimer") {
            for (auto it = g_guestTimers.begin(); it != g_guestTimers.end();) {
                if (it->second.hwnd == h && it->second.guestId == a.Word(1)) {
                    KillTimer(h, it->first);
                    it = g_guestTimers.erase(it);
                } else ++it;
            }
            return h ? KillTimer(h, a.Word(1)) : 0;
        }
        uint32_t proc = a.Dword(3);
        if (proc) {
            // TimerProc 回呼：host timer 以唯一 id 掛 callback
            UINT_PTR hostId = g_nextTimerId++;
            g_guestTimers[hostId] = {(uint16_t)(proc >> 16),
                                     (uint16_t)(proc & 0xFFFF), h, a.Word(1)};
            if (!SetTimer(h, hostId, a.Word(2), HostTimerProc)) {
                g_guestTimers.erase(hostId);
                return 0;
            }
            return a.Word(1) ? a.Word(1) : (uint16_t)hostId;
        }
        if (!h) return 0;
        return (uint16_t)SetTimer(h, a.Word(1), a.Word(2), nullptr);
    }
    if (name == "ClientToScreen" || name == "ScreenToClient") {
        ApiArgs a({2, 4});
        HWND h = HostHwnd(a.Word(0));
        uint16_t sel, off; a.FarPtr(1, sel, off);
        POINT pt{(int16_t)g_mem.Read16(sel, off),
                 (int16_t)g_mem.Read16(sel, off + 2)};
        if (h) {
            if (name == "ClientToScreen") ClientToScreen(h, &pt);
            else ScreenToClient(h, &pt);
        }
        g_mem.Write16(sel, off, (uint16_t)pt.x);
        g_mem.Write16(sel, off + 2, (uint16_t)pt.y);
        return 1;
    }
    // --- GDI 擴充 ---
    if (name == "CreatePen") {
        ApiArgs a({2, 2, 4});
        uint16_t g = GuestGdiObj(CreatePen(a.Word(0), (int16_t)a.Word(1),
                                           ResolveGuestColor(a.Dword(2))));
        Logf("[GDI] CreatePen style=%u width=%d color=%08X -> %04X\n",
             a.Word(0), (int16_t)a.Word(1), a.Dword(2), g);
        return g;
    }
    if (name == "CreateSolidBrush") {
        ApiArgs a({4});
        uint16_t g = GuestGdiObj(CreateSolidBrush(ResolveGuestColor(a.Dword(0))));
        Logf("[GDI] CreateSolidBrush color=%08X -> %04X\n", a.Dword(0), g);
        return g;
    }
    if (name == "CreateHatchBrush") {
        ApiArgs a({2, 4});
        return GuestGdiObj(CreateHatchBrush(a.Word(0),
                                            a.Dword(1) & 0xFFFFFF));
    }
    if (name == "DeleteObject") {
        ApiArgs a({2});
        uint16_t g = a.Word(0);
        HGDIOBJ obj = HostGdiObj(g);
        if (!obj) return 0;
        bool stock = g_gdiStock[g];
        g_dibSections.erase(g);
        g_gdiObjs.erase(g);
        g_gdiStock.erase(g);
        return stock ? 1 : DeleteObject(obj);
    }
    if (name == "SelectObject") {
        ApiArgs a({2, 2});
        HDC dc = HostHdc(a.Word(0));
        HGDIOBJ obj = HostGdiObj(a.Word(1));
        if (!dc || !obj) return 0;
        DWORD type = GetObjectType(obj);
        uint16_t prev = g_selectedGdi[dc].count(type)
                            ? g_selectedGdi[dc][type] : 0;
        HGDIOBJ prevObj = SelectObject(dc, obj);
        if (!prev && prevObj) prev = GuestGdiObj(prevObj, true);
        g_selectedGdi[dc][type] = a.Word(1);
        return prev;
    }
    if (name == "Rectangle" || name == "Ellipse") {
        ApiArgs a({2, 2, 2, 2, 2});
        HDC dc = HostHdc(a.Word(0));
        if (!dc) return 0;
        Logf("[GDI] %s dc=%04X %d,%d-%d,%d\n", name.c_str(), a.Word(0),
             (int16_t)a.Word(1), (int16_t)a.Word(2), (int16_t)a.Word(3),
             (int16_t)a.Word(4));
        if (name == "Rectangle")
            return Rectangle(dc, (int16_t)a.Word(1), (int16_t)a.Word(2),
                             (int16_t)a.Word(3), (int16_t)a.Word(4));
        return Ellipse(dc, (int16_t)a.Word(1), (int16_t)a.Word(2),
                       (int16_t)a.Word(3), (int16_t)a.Word(4));
    }
    if (name == "RoundRect") {
        ApiArgs a({2, 2, 2, 2, 2, 2, 2});
        HDC dc = HostHdc(a.Word(0));
        return dc ? RoundRect(dc, (int16_t)a.Word(1), (int16_t)a.Word(2),
                              (int16_t)a.Word(3), (int16_t)a.Word(4),
                              (int16_t)a.Word(5), (int16_t)a.Word(6)) : 0;
    }
    if (name == "GetCurrentPositionEx") {
        ApiArgs a({2, 4});
        HDC dc = HostHdc(a.Word(0));
        uint16_t sel, off; a.FarPtr(1, sel, off);
        POINT pt{};
        if (dc) GetCurrentPositionEx(dc, &pt);
        if (sel) {
            g_mem.Write16(sel, off, (uint16_t)pt.x);
            g_mem.Write16(sel, off + 2, (uint16_t)pt.y);
        }
        return dc ? 1 : 0;
    }
    if (name == "LineTo" || name == "MoveTo" || name == "MoveToEx") {
        bool ex = name == "MoveToEx";
        ApiArgs a(ex ? std::vector<int>{2, 2, 2, 4}
                     : std::vector<int>{2, 2, 2});
        HDC dc = HostHdc(a.Word(0));
        if (!dc) return 0;
        if (name == "LineTo")
            return LineTo(dc, (int16_t)a.Word(1), (int16_t)a.Word(2));
        POINT prev{};
        MoveToEx(dc, (int16_t)a.Word(1), (int16_t)a.Word(2), &prev);
        if (ex) {
            uint16_t sel, off; a.FarPtr(3, sel, off);
            if (sel) {
                g_mem.Write16(sel, off, (uint16_t)prev.x);
                g_mem.Write16(sel, off + 2, (uint16_t)prev.y);
            }
            return 1;
        }
        return MAKELONG((uint16_t)prev.x, (uint16_t)prev.y);
    }
    if (name == "Polygon" || name == "Polyline") {
        ApiArgs a({2, 4, 2});
        HDC dc = HostHdc(a.Word(0));
        uint16_t sel, off; a.FarPtr(1, sel, off);
        int count = a.Word(2);
        std::vector<POINT> pts;
        for (int i = 0; i < count; ++i)
            pts.push_back({(int16_t)g_mem.Read16(sel, off + i * 4),
                           (int16_t)g_mem.Read16(sel, off + i * 4 + 2)});
        if (!dc || pts.empty()) return 0;
        return name == "Polygon" ? Polygon(dc, pts.data(), count)
                                 : Polyline(dc, pts.data(), count);
    }
    if (name == "SetTextColor" || name == "SetBkColor") {
        ApiArgs a({2, 4});
        HDC dc = HostHdc(a.Word(0));
        if (!dc) return 0;
        COLORREF prev = (name == "SetTextColor")
                            ? SetTextColor(dc, ResolveGuestColor(a.Dword(1)))
                            : SetBkColor(dc, ResolveGuestColor(a.Dword(1)));
        return prev;
    }
    if (name == "GetTextColor" || name == "GetBkColor") {
        ApiArgs a({2});
        HDC dc = HostHdc(a.Word(0));
        if (!dc) return 0;
        return name == "GetTextColor" ? GetTextColor(dc) : GetBkColor(dc);
    }
    if (name == "SetBkMode") {
        ApiArgs a({2, 2});
        HDC dc = HostHdc(a.Word(0));
        return dc ? SetBkMode(dc, a.Word(1)) : 0;
    }
    if (name == "GetTextExtent") {
        ApiArgs a({2, 4, 2});
        HDC dc = HostHdc(a.Word(0));
        uint16_t sel, off; a.FarPtr(1, sel, off);
        std::string s;
        for (int i = 0; i < (int16_t)a.Word(2); ++i)
            s.push_back((char)g_mem.Read8(sel, (uint16_t)(off + i)));
        std::wstring w = ToWide(s);
        SIZE sz{};
        if (dc) {
            // 量測與繪字同字型（PACKAGER 壓扁，第二十輪）
            HFONT use = nullptr, old = nullptr;
            if (!DcHasGuestFont(dc)) {
                use = DefaultTcFont();
                old = (HFONT)SelectObject(dc, use);
            }
            GetTextExtentPoint32W(dc, w.c_str(), (int)w.size(), &sz);
            if (use) { SelectObject(dc, old); DeleteObject(use); }
        }
        return MAKELONG((uint16_t)sz.cx, (uint16_t)sz.cy);
    }
    if (name == "BitBlt") {
        ApiArgs a({2, 2, 2, 2, 2, 2, 2, 2, 4});
        HDC dst = HostHdc(a.Word(0));
        HDC src = HostHdc(a.Word(5));
        if (!dst) return 0;
        if (src) DibSectionSyncToHost(SelectedGuestBitmap(src));
        Logf("[GDI] BitBlt dst=%04X %d,%d %dx%d src=%04X %d,%d rop=%08X\n",
             a.Word(0), (int16_t)a.Word(1), (int16_t)a.Word(2),
             (int16_t)a.Word(3), (int16_t)a.Word(4), a.Word(5),
             (int16_t)a.Word(6), (int16_t)a.Word(7), a.Dword(8));
        BOOL r = BitBlt(dst, (int16_t)a.Word(1), (int16_t)a.Word(2),
                        (int16_t)a.Word(3), (int16_t)a.Word(4), src,
                        (int16_t)a.Word(6), (int16_t)a.Word(7), a.Dword(8));
        DibSectionSyncToGuest(SelectedGuestBitmap(dst));
        return r;
    }
    if (name == "PatBlt") {
        ApiArgs a({2, 2, 2, 2, 2, 4});
        HDC dc = HostHdc(a.Word(0));
        Logf("[GDI] PatBlt dc=%04X %d,%d %dx%d rop=%08X\n", a.Word(0),
             (int16_t)a.Word(1), (int16_t)a.Word(2), (int16_t)a.Word(3),
             (int16_t)a.Word(4), a.Dword(5));
        return dc ? PatBlt(dc, (int16_t)a.Word(1), (int16_t)a.Word(2),
                           (int16_t)a.Word(3), (int16_t)a.Word(4),
                           a.Dword(5)) : 0;
    }
    if (name == "SetPixel" || name == "GetPixel") {
        ApiArgs a(name == "SetPixel" ? std::vector<int>{2, 2, 2, 4}
                                     : std::vector<int>{2, 2, 2});
        HDC dc = HostHdc(a.Word(0));
        if (!dc) return 0;
        if (name == "SetPixel")
            return SetPixel(dc, (int16_t)a.Word(1), (int16_t)a.Word(2),
                            a.Dword(3) & 0xFFFFFF);
        GdiFlush();
        return GetPixel(dc, (int16_t)a.Word(1), (int16_t)a.Word(2));
    }
    if (name == "CreateCompatibleDC") {
        ApiArgs a({2});
        return GuestHdc(CreateCompatibleDC(HostHdc(a.Word(0))));
    }
    if (name == "CreateCompatibleBitmap") {
        ApiArgs a({2, 2, 2});
        HDC dc = HostHdc(a.Word(0));
        Logf("[GDI] CreateCompatibleBitmap dc=%04X %dx%d\n", a.Word(0),
             (int16_t)a.Word(1), (int16_t)a.Word(2));
        uint16_t g = GuestGdiObj(CreateCompatibleBitmap(
            dc, (int16_t)a.Word(1), (int16_t)a.Word(2)));
        Logf("[GDI] CreateCompatibleBitmap -> %04X\n", g);
        return g;
    }
    if (name == "DeleteDC") {
        ApiArgs a({2});
        HDC dc = HostHdc(a.Word(0));
        g_hdcMap.erase(a.Word(0));
        return dc ? DeleteDC(dc) : 0;
    }
    if (name == "GetDeviceCaps") {
        ApiArgs a({2, 2});
        HDC dc = HostHdc(a.Word(0));
        if (!dc) return 0;
        int v = GetDeviceCaps(dc, a.Word(1));
        // NUMCOLORS 真彩色回 -1，Win16 guest 有號比較誤判黑白
        // （REVERSI 紅藍棋變黑白）；回 256 走彩色路徑
        if (a.Word(1) == NUMCOLORS && v < 0) v = 256;
        // 與虛擬螢幕一致（第十二輪）
        if (g_win31Frame) {
            if (a.Word(1) == HORZRES) v = 800;
            else if (a.Word(1) == VERTRES) v = 600;
            else if (a.Word(1) == LOGPIXELSX || a.Word(1) == LOGPIXELSY)
                v = 96;
            // 256 色 VGA 一致性（第十八輪）：宿主真彩色 BITSPIXEL=24/32
            // 使 guest 算 2^BITSPIXEL 轉 16-bit Integer 溢位
            // （Amazeing TP Runtime error 207）；Win3.1 VGA 為 8/1
            else if (a.Word(1) == BITSPIXEL) v = 8;
            else if (a.Word(1) == PLANES) v = 1;
        }
        return (uint16_t)v;
    }
    if (name == "SetROP2") {
        ApiArgs a({2, 2});
        HDC dc = HostHdc(a.Word(0));
        return dc ? SetROP2(dc, a.Word(1)) : 0;
    }

    // --- 第三輪 KERNEL：guest DLL ---
    if (name == "LoadLibrary") {
        ApiArgs a({4});
        std::string lib = a.Str(0);
        if (IsSystemModule(lib)) return SystemModuleHandle(lib);
        std::string err;
        NeModule* dll = LoadGuestDll(lib, err);
        if (!dll) {
            Logf("[API] LoadLibrary %s 失敗：%s\n", lib.c_str(), err.c_str());
            return 2;  // Win16 錯誤碼（<32 表示失敗）
        }
        return dll->handle;
    }
    if (name == "FreeLibrary") {
        ApiArgs a({2});
        NeModule* dll = ModuleByHandle(a.Word(0));
        if (!dll || !dll->isDll) return 0;
        if (--dll->refCount <= 0) {
            dll->refCount = 0;
            uint32_t wep = 0;
            auto it = dll->exportsByName.find("WEP");
            if (it != dll->exportsByName.end()) wep = it->second;
            else {
                auto io = dll->exportsByOrdinal.find(1);
                if (io != dll->exportsByOrdinal.end()) wep = io->second;
            }
            if (wep) {
                CallGuestDS((uint16_t)(wep >> 16), (uint16_t)wep, {0},
                            dll->DataSel());
                Logf("[DLL] %s WEP 已呼叫\n", dll->moduleName.c_str());
            }
            dll->entryCalled = false;  // 下次 LoadLibrary 重新 LibEntry
        }
        return 1;
    }
    if (name == "GetProcAddress") {
        ApiArgs a({2, 4});
        uint16_t sel, off; a.FarPtr(1, sel, off);
        std::string sysName = SystemModuleName(a.Word(0));
        if (!sysName.empty()) {
            if (!sel) return SystemProcThunk(sysName, "", off);
            return SystemProcThunk(sysName, a.Str(1), -1);
        }
        NeModule* dll = ModuleByHandle(a.Word(0));
        Logf("[API] GetProcAddress mod=%04X name=%s ord=%u dll=%s\n",
             a.Word(0), sel ? a.Str(1).c_str() : "(ord)", off,
             dll ? dll->moduleName.c_str() : "(null)");
        if (!dll) return 0;
        if (!sel) {
            auto it = dll->exportsByOrdinal.find(off);
            return it == dll->exportsByOrdinal.end() ? 0 : it->second;
        }
        auto it = dll->exportsByName.find(UpperStr(a.Str(1)));
        return it == dll->exportsByName.end() ? 0 : it->second;
    }
    if (name == "MakeProcInstance") {
        ApiArgs a({4, 2});
        return a.Dword(0);  // 原型：far ptr 直接可用
    }
    if (name == "FreeProcInstance") { ApiArgs a({4}); return 0; }
    if (name == "GetTickCount" || name == "GetCurrentTime") {
        return GetTickCount();
    }
    // --- 第三輪 KERNEL：atom ---
    if (name == "InitAtomTable") { ApiArgs a({2}); return 1; }
    if (name == "AddAtom" || name == "GlobalAddAtom") {
        ApiArgs a({4});
        uint16_t sel, off; a.FarPtr(0, sel, off);
        if (!sel) return off;  // 整數 atom
        return GuestAddAtom(a.Str(0));
    }
    if (name == "FindAtom" || name == "GlobalFindAtom") {
        ApiArgs a({4});
        uint16_t sel, off; a.FarPtr(0, sel, off);
        if (!sel) return off;
        return GuestFindAtom(a.Str(0));
    }
    if (name == "DeleteAtom" || name == "GlobalDeleteAtom") {
        ApiArgs a({2});
        auto it = g_atoms.find(a.Word(0));
        if (it == g_atoms.end()) return a.Word(0);
        if (--it->second.ref <= 0) g_atoms.erase(it);
        return 0;
    }
    if (name == "GetAtomName" || name == "GlobalGetAtomName") {
        ApiArgs a({2, 4, 2});
        uint16_t sel, off; a.FarPtr(1, sel, off);
        auto it = g_atoms.find(a.Word(0));
        if (it == g_atoms.end()) return 0;
        return WriteGuestStr(sel, off, it->second.name, a.Word(2));
    }
    // --- 第三輪 KERNEL：INI profile ---
    if (name == "GetProfileString" || name == "GetPrivateProfileString") {
        bool priv = name == "GetPrivateProfileString";
        ApiArgs a = priv ? ApiArgs({4, 4, 4, 4, 2, 4})
                         : ApiArgs({4, 4, 4, 4, 2});
        uint16_t sSel, sOff, kSel, kOff;
        a.FarPtr(0, sSel, sOff); a.FarPtr(1, kSel, kOff);
        uint16_t sel, off; a.FarPtr(3, sel, off);
        if (!sSel || !kSel) {
            // 列舉：section=NULL 列段名、key=NULL 列 key 名，
            // double-null 結尾（第二十輪 CTCONFIG/MPLAYER）
            std::string sec = a.Str(0);
            auto names = IniEnum(priv ? a.Str(5) : "WIN.INI",
                                 sSel ? &sec : nullptr);
            int cap = a.Word(4), pos = 0;
            for (auto& nm : names) {
                if (pos + (int)nm.size() + 2 > cap) break;
                for (char ch : nm) g_mem.Write8(sel, (uint16_t)(off + pos++), ch);
                g_mem.Write8(sel, (uint16_t)(off + pos++), 0);
            }
            if (sel && pos < cap) g_mem.Write8(sel, (uint16_t)(off + pos), 0);
            Logf("[INI] enum %s [%s] -> %d names %d bytes\n",
                 priv ? a.Str(5).c_str() : "WIN.INI",
                 sSel ? sec.c_str() : "(sections)", (int)names.size(), pos);
            return (uint16_t)pos;
        }
        std::string value;
        IniGetString(priv ? a.Str(5) : "WIN.INI", a.Str(0), a.Str(1),
                     a.Str(2), value);
        Logf("[INI] %s [%s] %s = %s (def %s)\n",
             priv ? a.Str(5).c_str() : "WIN.INI", a.Str(0).c_str(),
             a.Str(1).c_str(), value.c_str(), a.Str(2).c_str());
        return WriteGuestStr(sel, off, value, a.Word(4));
    }
    if (name == "WriteProfileString" || name == "WritePrivateProfileString") {
        bool priv = name == "WritePrivateProfileString";
        ApiArgs a = priv ? ApiArgs({4, 4, 4, 4}) : ApiArgs({4, 4, 4});
        uint16_t kSel, kOff, vSel, vOff;
        a.FarPtr(1, kSel, kOff);
        a.FarPtr(2, vSel, vOff);
        if (!kSel) return 0;  // 刪整段未支援
        return IniSetString(priv ? a.Str(3) : "WIN.INI", a.Str(0), a.Str(1),
                            vSel ? a.Str(2) : "", !vSel);
    }
    if (name == "GetProfileInt" || name == "GetPrivateProfileInt") {
        bool priv = name == "GetPrivateProfileInt";
        ApiArgs a = priv ? ApiArgs({4, 4, 2, 4}) : ApiArgs({4, 4, 2});
        std::string value;
        bool found = IniGetString(priv ? a.Str(3) : "WIN.INI", a.Str(0),
                                  a.Str(1), "", value);
        Logf("[INI] GetProfileInt [%s] %s def=%u -> %s\n",
             a.Str(0).c_str(), a.Str(1).c_str(), a.Word(2),
             found ? value.c_str() : "(def)");
        if (!found) return a.Word(2);
        return (uint16_t)atoi(value.c_str());
    }
    // --- 第三輪 USER：剪貼簿（CF_TEXT 與宿主互通）---
    if (name == "OpenClipboard") {
        ApiArgs a({2});
        HWND owner = HostHwnd(a.Word(0));
        if (!OpenClipboard(owner)) return 0;
        g_clipOwner = a.Word(0);
        g_clipGuestHandle = 0;
        return 1;
    }
    if (name == "CloseClipboard") {
        g_clipGuestHandle = 0;
        return CloseClipboard();
    }
    if (name == "EmptyClipboard") return EmptyClipboard();
    if (name == "SetClipboardData") {
        ApiArgs a({2, 2});
        if (a.Word(0) != 1) {  // 只支援 CF_TEXT
            Logf("[API] SetClipboardData 格式 %u 未支援\n", a.Word(0));
            return 0;
        }
        uint16_t sel = a.Word(1);
        if (!g_mem.Valid(sel)) return 0;
        std::string text = g_mem.ReadStr(sel, 0, 65535);
        std::wstring wide = ToWide(text);
        HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE,
                                 (wide.size() + 1) * sizeof(wchar_t));
        if (!hg) return 0;
        wchar_t* dst = (wchar_t*)GlobalLock(hg);
        memcpy(dst, wide.c_str(), (wide.size() + 1) * sizeof(wchar_t));
        GlobalUnlock(hg);
        if (!SetClipboardData(CF_UNICODETEXT, hg)) {
            GlobalFree(hg);
            return 0;
        }
        return sel;  // 所有權已轉移（guest segment 保留不釋放）
    }
    if (name == "GetClipboardData") {
        ApiArgs a({2});
        if (a.Word(0) != 1) return 0;
        if (g_clipGuestHandle) return g_clipGuestHandle;
        HANDLE hg = GetClipboardData(CF_UNICODETEXT);
        std::string text;
        if (hg) {
            const wchar_t* src = (const wchar_t*)GlobalLock(hg);
            if (src) text = FromWide(src);
            GlobalUnlock(hg);
        } else {
            HANDLE ha = GetClipboardData(CF_TEXT);
            if (!ha) return 0;
            const char* src = (const char*)GlobalLock(ha);
            if (src) text = src;
            GlobalUnlock(ha);
        }
        uint16_t sel = GuestGlobalAlloc(0x0042, (uint32_t)text.size() + 1);
        for (size_t i = 0; i < text.size(); ++i)
            g_mem.Write8(sel, (uint16_t)i, (uint8_t)text[i]);
        g_mem.Write8(sel, (uint16_t)text.size(), 0);
        g_clipGuestHandle = sel;
        return sel;
    }
    if (name == "IsClipboardFormatAvailable") {
        ApiArgs a({2});
        if (a.Word(0) == 1)
            return IsClipboardFormatAvailable(CF_UNICODETEXT) ||
                   IsClipboardFormatAvailable(CF_TEXT);
        return IsClipboardFormatAvailable(a.Word(0));
    }
    if (name == "CountClipboardFormats") return CountClipboardFormats();
    if (name == "EnumClipboardFormats") {
        ApiArgs a({2});
        UINT f = EnumClipboardFormats(a.Word(0) == 1 ? CF_UNICODETEXT
                                                      : a.Word(0));
        return f == CF_UNICODETEXT ? 1 : (uint16_t)f;
    }
    if (name == "RegisterClipboardFormat") {
        ApiArgs a({4});
        return (uint16_t)RegisterClipboardFormatW(ToWide(a.Str(0)).c_str());
    }
    if (name == "GetClipboardOwner") return g_clipOwner;
    // --- 第三輪 USER：DrawText ---
    if (name == "DrawText") {
        ApiArgs a({2, 4, 2, 4, 2});
        HDC dc = HostHdc(a.Word(0));
        if (!dc) return 0;
        uint16_t sSel, sOff, rSel, rOff;
        a.FarPtr(1, sSel, sOff);
        a.FarPtr(3, rSel, rOff);
        int count = (int16_t)a.Word(2);
        std::string text = count < 0 ? g_mem.ReadStr(sSel, sOff)
                                     : std::string();
        if (count >= 0)
            for (int i = 0; i < count; ++i)
                text.push_back((char)g_mem.Read8(sSel, (uint16_t)(sOff + i)));
        RECT rc{(int16_t)g_mem.Read16(rSel, rOff),
                (int16_t)g_mem.Read16(rSel, rOff + 2),
                (int16_t)g_mem.Read16(rSel, rOff + 4),
                (int16_t)g_mem.Read16(rSel, rOff + 6)};
        // 自行排版（Wine DrawTextW 對 CJK 字寬異常會疊字）：
        // DT_LEFT/CENTER/RIGHT、DT_WORDBREAK、DT_CALCRECT、DT_SINGLELINE
        std::wstring wtext = ToWide(text);
        uint16_t format = a.Word(4);
        HFONT tempFont = DcHasGuestFont(dc) ? nullptr : DefaultTcFont();
        HGDIOBJ oldFont = tempFont ? SelectObject(dc, tempFont) : nullptr;
        auto restoreFont = [&]() {
            if (tempFont) {
                SelectObject(dc, oldFont);
                DeleteObject(tempFont);
            }
        };
        TEXTMETRICW tm = {};
        GetTextMetricsW(dc, &tm);
        int lineH = tm.tmHeight ? tm.tmHeight : 16;
        int maxW = rc.right - rc.left;
        auto textW = [&](const std::wstring& t) {
            SIZE sz = {};
            GetTextExtentPoint32W(dc, t.c_str(), (int)t.size(), &sz);
            return (int)sz.cx;
        };
        std::vector<std::wstring> lines;
        std::wstring cur;
        for (size_t i = 0; i <= wtext.size(); ++i) {
            if (i == wtext.size() || wtext[i] == L'\n') {
                lines.push_back(cur);
                cur.clear();
                continue;
            }
            if (wtext[i] == L'\r') continue;
            cur += wtext[i];
            if ((format & DT_WORDBREAK) && !(format & DT_SINGLELINE) &&
                maxW > 0 && textW(cur) > maxW && cur.size() > 1) {
                wchar_t last = cur.back();
                cur.pop_back();
                lines.push_back(cur);
                cur = std::wstring(1, last);
            }
        }
        int totalH = lineH * (int)lines.size();
        if (format & DT_CALCRECT) {
            int w = 0;
            for (auto& line : lines) w = std::max(w, textW(line));
            g_mem.Write16(rSel, rOff + 4, (uint16_t)(rc.left + w));
            g_mem.Write16(rSel, rOff + 6, (uint16_t)(rc.top + totalH));
            restoreFont();
            return (uint16_t)totalH;
        }
        int y = rc.top;
        if (format & DT_VCENTER) y = rc.top + ((rc.bottom - rc.top) - totalH) / 2;
        if (format & DT_BOTTOM) y = rc.bottom - totalH;
        UINT oldAlign = SetTextAlign(dc, TA_LEFT | TA_TOP);
        for (auto& line : lines) {
            int w = textW(line);
            int x = rc.left;
            if ((format & 0x3) == DT_CENTER) x = rc.left + (maxW - w) / 2;
            if ((format & 0x3) == DT_RIGHT) x = rc.right - w;
            TextOutW(dc, x, y, line.c_str(), (int)line.size());
            y += lineH;
            if (format & DT_SINGLELINE) break;
        }
        SetTextAlign(dc, oldAlign);
        restoreFont();
        return (uint16_t)totalH;
    }
    // --- 第三輪 GDI：字型與座標模式 ---
    if (name == "CreateFont") {
        ApiArgs a({2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 4});
        LOGFONTW lf{};
        lf.lfHeight = (int16_t)a.Word(0);
        lf.lfWidth = (int16_t)a.Word(1);
        lf.lfEscapement = (int16_t)a.Word(2);
        lf.lfOrientation = (int16_t)a.Word(3);
        lf.lfWeight = (int16_t)a.Word(4);
        lf.lfItalic = (BYTE)a.Word(5);
        lf.lfUnderline = (BYTE)a.Word(6);
        lf.lfStrikeOut = (BYTE)a.Word(7);
        lf.lfCharSet = (BYTE)a.Word(8);
        lf.lfOutPrecision = (BYTE)a.Word(9);
        lf.lfClipPrecision = (BYTE)a.Word(10);
        lf.lfQuality = (BYTE)a.Word(11);
        lf.lfPitchAndFamily = (BYTE)a.Word(12);
        std::wstring face = MapFontFace(ToWide(a.Str(13)));
        wcsncpy(lf.lfFaceName, face.c_str(), LF_FACESIZE - 1);
        return GuestGdiObj(CreateFontIndirectW(&lf));
    }
    if (name == "CreateFontIndirect") {
        ApiArgs a({4});
        uint16_t sel, off; a.FarPtr(0, sel, off);
        LOGFONTW lf;
        LogFont16ToWide(sel, off, lf);
        return GuestGdiObj(CreateFontIndirectW(&lf));
    }
    if (name == "GetTextMetrics") {
        ApiArgs a({2, 4});
        HDC dc = HostHdc(a.Word(0));
        if (!dc) return 0;
        uint16_t sel, off; a.FarPtr(1, sel, off);
        TEXTMETRICW tm{};
        HFONT useF = nullptr, oldF = nullptr;
        if (!DcHasGuestFont(dc)) {
            useF = DefaultTcFont();
            oldF = (HFONT)SelectObject(dc, useF);
        }
        BOOL tmOk = GetTextMetricsW(dc, &tm);
        if (useF) { SelectObject(dc, oldF); DeleteObject(useF); }
        if (!tmOk) return 0;
        // TEXTMETRIC16：8 個 short + 9 個 byte + 3 個 short = 31 bytes
        g_mem.Write16(sel, off, (uint16_t)tm.tmHeight);
        g_mem.Write16(sel, off + 2, (uint16_t)tm.tmAscent);
        g_mem.Write16(sel, off + 4, (uint16_t)tm.tmDescent);
        g_mem.Write16(sel, off + 6, (uint16_t)tm.tmInternalLeading);
        g_mem.Write16(sel, off + 8, (uint16_t)tm.tmExternalLeading);
        g_mem.Write16(sel, off + 10, (uint16_t)tm.tmAveCharWidth);
        g_mem.Write16(sel, off + 12, (uint16_t)tm.tmMaxCharWidth);
        g_mem.Write16(sel, off + 14, (uint16_t)tm.tmWeight);
        g_mem.Write8(sel, off + 16, tm.tmItalic);
        g_mem.Write8(sel, off + 17, tm.tmUnderlined);
        g_mem.Write8(sel, off + 18, tm.tmStruckOut);
        g_mem.Write8(sel, off + 19, (uint8_t)tm.tmFirstChar);
        g_mem.Write8(sel, off + 20, (uint8_t)tm.tmLastChar);
        g_mem.Write8(sel, off + 21, (uint8_t)tm.tmDefaultChar);
        g_mem.Write8(sel, off + 22, (uint8_t)tm.tmBreakChar);
        g_mem.Write8(sel, off + 23, tm.tmPitchAndFamily);
        g_mem.Write8(sel, off + 24, tm.tmCharSet);
        g_mem.Write16(sel, off + 25, (uint16_t)tm.tmOverhang);
        g_mem.Write16(sel, off + 27, (uint16_t)tm.tmDigitizedAspectX);
        g_mem.Write16(sel, off + 29, (uint16_t)tm.tmDigitizedAspectY);
        return 1;
    }
    if (name == "GetTextFace") {
        ApiArgs a({2, 2, 4});
        HDC dc = HostHdc(a.Word(0));
        if (!dc) return 0;
        wchar_t face[LF_FACESIZE] = {};
        int n = GetTextFaceW(dc, LF_FACESIZE, face);
        uint16_t sel, off; a.FarPtr(2, sel, off);
        if (sel) WriteGuestStr(sel, off, FromWide(face), a.Word(1));
        return n;
    }
    if (name == "SetMapMode" || name == "GetMapMode" ||
        name == "GetBkMode" || name == "SetTextAlign" ||
        name == "GetTextAlign") {
        ApiArgs a = (name == "SetMapMode" || name == "SetTextAlign")
                        ? ApiArgs({2, 2}) : ApiArgs({2});
        HDC dc = HostHdc(a.Word(0));
        if (!dc) return 0;
        if (name == "SetMapMode") return SetMapMode(dc, a.Word(1));
        if (name == "GetMapMode") return GetMapMode(dc);
        if (name == "GetBkMode") return GetBkMode(dc);
        if (name == "SetTextAlign") return SetTextAlign(dc, a.Word(1));
        return GetTextAlign(dc);
    }
    if (name == "SetViewportOrg" || name == "SetWindowOrg" ||
        name == "SetViewportExt" || name == "SetWindowExt" ||
        name == "SetViewportOrgEx" || name == "SetWindowOrgEx" ||
        name == "SetWindowExtEx" || name == "SetViewportExtEx") {
        bool ex = name.size() > 2 && name.substr(name.size() - 2) == "Ex";
        ApiArgs a(ex ? std::vector<int>{2, 2, 2, 4}
                     : std::vector<int>{2, 2, 2});
        HDC dc = HostHdc(a.Word(0));
        if (!dc) return 0;
        POINT prev{};
        BOOL ok = FALSE;
        if (name == "SetViewportOrg" || name == "SetViewportOrgEx")
            ok = SetViewportOrgEx(dc, (int16_t)a.Word(1), (int16_t)a.Word(2),
                                  &prev);
        else if (name == "SetWindowOrg" || name == "SetWindowOrgEx")
            ok = SetWindowOrgEx(dc, (int16_t)a.Word(1), (int16_t)a.Word(2),
                                &prev);
        else if (name == "SetViewportExt" || name == "SetViewportExtEx")
            ok = SetViewportExtEx(dc, (int16_t)a.Word(1), (int16_t)a.Word(2),
                                  nullptr);
        else
            ok = SetWindowExtEx(dc, (int16_t)a.Word(1), (int16_t)a.Word(2),
                                nullptr);
        if (ex) {
            uint16_t ps, po; a.FarPtr(3, ps, po);
            if (ps) {
                g_mem.Write16(ps, po, (uint16_t)prev.x);
                g_mem.Write16(ps, (uint16_t)(po + 2), (uint16_t)prev.y);
            }
            return ok ? 1 : 0;
        }
        return ok ? (uint32_t)(uint16_t)prev.x : 0;
    }
    // --- 第三輪 COMMDLG 子集 ---
    if (name == "GetOpenFileName" || name == "GetSaveFileName") {
        ApiArgs a({4});
        uint16_t sel, off; a.FarPtr(0, sel, off);
        // OPENFILENAME16 欄位 offset（見 README）
        auto rdFar = [&](int fieldOff, uint16_t& fSel, uint16_t& fOff) {
            fOff = g_mem.Read16(sel, (uint16_t)(off + fieldOff));
            fSel = g_mem.Read16(sel, (uint16_t)(off + fieldOff + 2));
        };
        uint16_t hwndOwner = g_mem.Read16(sel, off + 4);
        uint16_t filterSel, filterOff, fileSel, fileOff;
        uint16_t titleSel, titleOff, dirSel, dirOff, defSel, defOff;
        rdFar(8, filterSel, filterOff);
        rdFar(24, fileSel, fileOff);
        rdFar(40, dirSel, dirOff);
        rdFar(44, titleSel, titleOff);
        rdFar(56, defSel, defOff);
        uint32_t nMaxFile = g_mem.Read32(sel, off + 28);
        uint32_t flags = g_mem.Read32(sel, off + 48);
        // filter：雙 null 結尾字串組
        std::wstring filter;
        if (filterSel) {
            std::string raw;
            for (int i = 0; i < 1024; ++i) {
                uint8_t ch = g_mem.Read8(filterSel, (uint16_t)(filterOff + i));
                raw.push_back((char)ch);
                if (ch == 0 && i > 0 && raw[i - 1] == 0) break;
            }
            // 逐段轉換
            size_t pos = 0;
            while (pos < raw.size()) {
                size_t z = raw.find('\0', pos);
                if (z == std::string::npos || z == pos) break;
                filter += ToWide(raw.substr(pos, z - pos));
                filter.push_back(L'\0');
                pos = z + 1;
            }
            filter.push_back(L'\0');
        }
        wchar_t fileBuf[1024] = {};
        if (fileSel) {
            std::wstring init = ToWide(g_mem.ReadStr(fileSel, fileOff));
            wcsncpy(fileBuf, init.c_str(), 1023);
        }
        std::wstring title = titleSel ? ToWide(g_mem.ReadStr(titleSel, titleOff))
                                      : L"";
        std::wstring initDir = dirSel ? ToWide(g_mem.ReadStr(dirSel, dirOff))
                                      : L"";
        std::wstring defExt = defSel ? ToWide(g_mem.ReadStr(defSel, defOff))
                                     : L"";
        OPENFILENAMEW ofn{};
        ofn.lStructSize = sizeof(ofn);
        ofn.hwndOwner = HostHwnd(hwndOwner);
        ofn.lpstrFilter = filter.empty() ? nullptr : filter.c_str();
        ofn.nFilterIndex = g_mem.Read32(sel, off + 20);
        ofn.lpstrFile = fileBuf;
        ofn.nMaxFile = 1024;
        ofn.lpstrInitialDir = initDir.empty() ? nullptr : initDir.c_str();
        ofn.lpstrTitle = title.empty() ? nullptr : title.c_str();
        // 遮掉 hook/template 旗標（原型不支援）
        ofn.Flags = flags & ~(OFN_ENABLEHOOK | OFN_ENABLETEMPLATE |
                              OFN_ENABLETEMPLATEHANDLE);
        ofn.lpstrDefExt = defExt.empty() ? nullptr : defExt.c_str();
        BOOL ok = (name == "GetOpenFileName")
                      ? GetOpenFileNameW(&ofn)
                      : GetSaveFileNameW(&ofn);
        if (!ok) return 0;
        std::string result = FromWide(fileBuf);
        if (fileSel)
            WriteGuestStr(fileSel, fileOff, result,
                          (int)std::min<uint32_t>(nMaxFile, 65535));
        uint16_t ftSel, ftOff;
        rdFar(32, ftSel, ftOff);
        uint32_t nMaxTitle = g_mem.Read32(sel, off + 36);
        if (ftSel && nMaxTitle) {
            size_t slash = result.find_last_of("\\/");
            std::string titleOnly = slash == std::string::npos
                                        ? result
                                        : result.substr(slash + 1);
            WriteGuestStr(ftSel, ftOff, titleOnly, (int)nMaxTitle);
        }
        g_mem.Write32(sel, off + 20, ofn.nFilterIndex);
        size_t slash = result.find_last_of("\\/");
        g_mem.Write16(sel, off + 52,
                      (uint16_t)(slash == std::string::npos ? 0 : slash + 1));
        size_t dot = result.rfind('.');
        g_mem.Write16(sel, off + 54,
                      (uint16_t)(dot == std::string::npos ? 0 : dot + 1));
        return 1;
    }
    if (name == "ChooseColor") {
        ApiArgs a({4});
        uint16_t sel, off; a.FarPtr(0, sel, off);
        static COLORREF custColors[16] = {};
        uint16_t custSel = g_mem.Read16(sel, off + 14);
        uint16_t custOff = g_mem.Read16(sel, off + 12);
        if (custSel)
            for (int i = 0; i < 16; ++i)
                custColors[i] = g_mem.Read32(custSel, (uint16_t)(custOff + i * 4));
        CHOOSECOLORW cc{};
        cc.lStructSize = sizeof(cc);
        cc.hwndOwner = HostHwnd(g_mem.Read16(sel, off + 4));
        cc.rgbResult = g_mem.Read32(sel, off + 8);
        cc.lpCustColors = custColors;
        cc.Flags = g_mem.Read32(sel, off + 16) &
                   ~(CC_ENABLEHOOK | CC_ENABLETEMPLATE |
                     CC_ENABLETEMPLATEHANDLE);
        if (!ChooseColorW(&cc)) return 0;
        g_mem.Write32(sel, off + 8, cc.rgbResult);
        if (custSel)
            for (int i = 0; i < 16; ++i)
                g_mem.Write32(custSel, (uint16_t)(custOff + i * 4),
                              custColors[i]);
        return 1;
    }
    if (name == "ChooseFont") {
        ApiArgs a({4});
        uint16_t sel, off; a.FarPtr(0, sel, off);
        uint16_t lfSel = g_mem.Read16(sel, off + 10);
        uint16_t lfOff = g_mem.Read16(sel, off + 8);
        LOGFONTW lf{};
        if (lfSel) LogFont16ToWide(lfSel, lfOff, lf);
        CHOOSEFONTW cf{};
        cf.lStructSize = sizeof(cf);
        cf.hwndOwner = HostHwnd(g_mem.Read16(sel, off + 4));
        cf.lpLogFont = &lf;
        cf.Flags = g_mem.Read32(sel, off + 14) &
                   ~(CF_ENABLEHOOK | CF_ENABLETEMPLATE |
                     CF_ENABLETEMPLATEHANDLE);
        cf.rgbColors = g_mem.Read32(sel, off + 18);
        if (!ChooseFontW(&cf)) return 0;
        if (lfSel) WideToLogFont16(lf, lfSel, lfOff);
        g_mem.Write16(sel, off + 12, (uint16_t)cf.iPointSize);
        g_mem.Write32(sel, off + 18, cf.rgbColors);
        return 1;
    }
    if (name == "GetFileTitle") {
        ApiArgs a({4, 4, 2});
        std::string path = a.Str(0);
        size_t slash = path.find_last_of("\\/");
        std::string title = slash == std::string::npos
                                ? path : path.substr(slash + 1);
        uint16_t sel, off; a.FarPtr(1, sel, off);
        if ((int)title.size() + 1 > a.Word(2)) return (uint16_t)-1;
        WriteGuestStr(sel, off, title, a.Word(2));
        return 0;
    }
    // --- 第四輪 GDI 補強 ---
    if (name == "StretchBlt") {
        ApiArgs a({2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 4});
        HDC dst = HostHdc(a.Word(0));
        HDC src = HostHdc(a.Word(5));
        if (!dst) return 0;
        if (src) DibSectionSyncToHost(SelectedGuestBitmap(src));
        Logf("[GDI] StretchBlt dst=%04X %d,%d %dx%d src=%04X %d,%d %dx%d rop=%08X\n",
             a.Word(0), (int16_t)a.Word(1), (int16_t)a.Word(2),
             (int16_t)a.Word(3), (int16_t)a.Word(4), a.Word(5),
             (int16_t)a.Word(6), (int16_t)a.Word(7), (int16_t)a.Word(8),
             (int16_t)a.Word(9), a.Dword(10));
        BOOL r = StretchBlt(dst, (int16_t)a.Word(1), (int16_t)a.Word(2),
                            (int16_t)a.Word(3), (int16_t)a.Word(4), src,
                            (int16_t)a.Word(6), (int16_t)a.Word(7),
                            (int16_t)a.Word(8), (int16_t)a.Word(9),
                            a.Dword(10));
        DibSectionSyncToGuest(SelectedGuestBitmap(dst));
        return r;
    }
    if (name == "SetStretchBltMode" || name == "GetStretchBltMode") {
        ApiArgs a(name == "SetStretchBltMode" ? std::vector<int>{2, 2}
                                              : std::vector<int>{2});
        HDC dc = HostHdc(a.Word(0));
        if (!dc) return 0;
        return name == "SetStretchBltMode" ? SetStretchBltMode(dc, a.Word(1))
                                           : GetStretchBltMode(dc);
    }
    if (name == "CreateRectRgn" || name == "CreateEllipticRgn") {
        ApiArgs a({2, 2, 2, 2});
        HRGN rgn = (name == "CreateRectRgn")
            ? CreateRectRgn((int16_t)a.Word(0), (int16_t)a.Word(1),
                            (int16_t)a.Word(2), (int16_t)a.Word(3))
            : CreateEllipticRgn((int16_t)a.Word(0), (int16_t)a.Word(1),
                                (int16_t)a.Word(2), (int16_t)a.Word(3));
        return GuestGdiObj(rgn);
    }
    if (name == "CreateRoundRectRgn") {
        ApiArgs a({2, 2, 2, 2, 2, 2});
        return GuestGdiObj(CreateRoundRectRgn(
            (int16_t)a.Word(0), (int16_t)a.Word(1), (int16_t)a.Word(2),
            (int16_t)a.Word(3), (int16_t)a.Word(4), (int16_t)a.Word(5)));
    }
    if (name == "CreatePolygonRgn") {
        ApiArgs a({4, 2, 2});
        uint16_t sel, off; a.FarPtr(0, sel, off);
        int count = a.Word(1);
        std::vector<POINT> pts;
        for (int i = 0; i < count; ++i)
            pts.push_back({(int16_t)g_mem.Read16(sel, (uint16_t)(off + i * 4)),
                           (int16_t)g_mem.Read16(sel, (uint16_t)(off + i * 4 + 2))});
        Logf("[GDI] CreatePolygonRgn count=%d mode=%u first=%ld,%ld last=%ld,%ld\n",
             count, a.Word(2), pts.empty() ? 0L : pts[0].x,
             pts.empty() ? 0L : pts[0].y,
             pts.empty() ? 0L : pts.back().x,
             pts.empty() ? 0L : pts.back().y);
        return GuestGdiObj(CreatePolygonRgn(pts.data(), count, a.Word(2)));
    }
    if (name == "CombineRgn") {
        ApiArgs a({2, 2, 2, 2});
        HRGN dst = (HRGN)HostGdiObj(a.Word(0));
        HRGN s1 = (HRGN)HostGdiObj(a.Word(1));
        HRGN s2 = (HRGN)HostGdiObj(a.Word(2));
        if (!dst || !s1) return 0;
        return CombineRgn(dst, s1, s2, a.Word(3));
    }
    if (name == "SelectClipRgn") {
        ApiArgs a({2, 2});
        HDC dc = HostHdc(a.Word(0));
        if (!dc) return 0;
        HRGN rgn = a.Word(1) ? (HRGN)HostGdiObj(a.Word(1)) : nullptr;
        return SelectClipRgn(dc, rgn);
    }
    if (name == "GetClipBox" || name == "GetRgnBox") {
        ApiArgs a({2, 4});
        uint16_t sel, off; a.FarPtr(1, sel, off);
        RECT rc{};
        int r = 0;
        if (name == "GetClipBox") {
            HDC dc = HostHdc(a.Word(0));
            if (dc) r = GetClipBox(dc, &rc);
        } else {
            HRGN rgn = (HRGN)HostGdiObj(a.Word(0));
            if (rgn) r = GetRgnBox(rgn, &rc);
        }
        WriteGuestRect(sel, off, rc);
        return r;
    }
    if (name == "PtInRegion") {
        ApiArgs a({2, 2, 2});
        HRGN rgn = (HRGN)HostGdiObj(a.Word(0));
        return rgn ? PtInRegion(rgn, (int16_t)a.Word(1), (int16_t)a.Word(2)) : 0;
    }
    if (name == "RectInRegion") {
        ApiArgs a({2, 4});
        HRGN rgn = (HRGN)HostGdiObj(a.Word(0));
        uint16_t sel, off; a.FarPtr(1, sel, off);
        RECT rc = ReadGuestRect(sel, off);
        return rgn ? RectInRegion(rgn, &rc) : 0;
    }
    if (name == "OffsetRgn") {
        ApiArgs a({2, 2, 2});
        HRGN rgn = (HRGN)HostGdiObj(a.Word(0));
        return rgn ? OffsetRgn(rgn, (int16_t)a.Word(1), (int16_t)a.Word(2)) : 0;
    }
    if (name == "EqualRgn") {
        ApiArgs a({2, 2});
        HRGN r1 = (HRGN)HostGdiObj(a.Word(0));
        HRGN r2 = (HRGN)HostGdiObj(a.Word(1));
        return (r1 && r2) ? EqualRgn(r1, r2) : 0;
    }
    if (name == "SetRectRgn") {
        ApiArgs a({2, 2, 2, 2, 2});
        HRGN rgn = (HRGN)HostGdiObj(a.Word(0));
        if (!rgn) return 0;
        SetRectRgn(rgn, (int16_t)a.Word(1), (int16_t)a.Word(2),
                   (int16_t)a.Word(3), (int16_t)a.Word(4));
        return 1;
    }
    if (name == "CreatePalette") {
        ApiArgs a({4});
        uint16_t sel, off; a.FarPtr(0, sel, off);
        if (!sel) return 0;
        uint16_t version = g_mem.Read16(sel, off);
        uint16_t count = g_mem.Read16(sel, (uint16_t)(off + 2));
        if (count > 256) count = 256;
        std::vector<uint8_t> buf(sizeof(LOGPALETTE) +
                                 count * sizeof(PALETTEENTRY));
        LOGPALETTE* lp = (LOGPALETTE*)buf.data();
        lp->palVersion = version ? version : 0x300;
        lp->palNumEntries = count;
        for (int i = 0; i < count; ++i) {
            uint16_t e = (uint16_t)(off + 4 + i * 4);
            lp->palPalEntry[i].peRed = g_mem.Read8(sel, e);
            lp->palPalEntry[i].peGreen = g_mem.Read8(sel, (uint16_t)(e + 1));
            lp->palPalEntry[i].peBlue = g_mem.Read8(sel, (uint16_t)(e + 2));
            lp->palPalEntry[i].peFlags = g_mem.Read8(sel, (uint16_t)(e + 3));
        }
        return GuestGdiObj(CreatePalette(lp));
    }
    if (name == "SelectPalette") {
        ApiArgs a({2, 2, 2});
        HDC dc = HostHdc(a.Word(0));
        HPALETTE pal = (HPALETTE)HostGdiObj(a.Word(1));
        if (!dc || !pal) return 0;
        uint16_t prev = g_dcPalette.count(dc) ? g_dcPalette[dc] : 0;
        HPALETTE prevPal = SelectPalette(dc, pal, a.Word(2));
        if (!prev && prevPal) prev = GuestGdiObj(prevPal, true);
        g_dcPalette[dc] = a.Word(1);
        return prev;
    }
    if (name == "RealizePalette") {
        ApiArgs a({2});
        HDC dc = HostHdc(a.Word(0));
        return dc ? RealizePalette(dc) : 0;
    }
    if (name == "GetPaletteEntries" || name == "SetPaletteEntries" ||
        name == "AnimatePalette") {
        ApiArgs a({2, 2, 2, 4});
        HPALETTE pal = (HPALETTE)HostGdiObj(a.Word(0));
        if (!pal) return 0;
        uint16_t sel, off; a.FarPtr(3, sel, off);
        int count = a.Word(2);
        std::vector<PALETTEENTRY> entries(count);
        if (name == "GetPaletteEntries") {
            UINT r = GetPaletteEntries(pal, a.Word(1), count, entries.data());
            for (UINT i = 0; i < r; ++i) {
                uint16_t e = (uint16_t)(off + i * 4);
                g_mem.Write8(sel, e, entries[i].peRed);
                g_mem.Write8(sel, (uint16_t)(e + 1), entries[i].peGreen);
                g_mem.Write8(sel, (uint16_t)(e + 2), entries[i].peBlue);
                g_mem.Write8(sel, (uint16_t)(e + 3), entries[i].peFlags);
            }
            return r;
        }
        for (int i = 0; i < count; ++i) {
            uint16_t e = (uint16_t)(off + i * 4);
            entries[i].peRed = g_mem.Read8(sel, e);
            entries[i].peGreen = g_mem.Read8(sel, (uint16_t)(e + 1));
            entries[i].peBlue = g_mem.Read8(sel, (uint16_t)(e + 2));
            entries[i].peFlags = g_mem.Read8(sel, (uint16_t)(e + 3));
        }
        if (name == "SetPaletteEntries")
            return SetPaletteEntries(pal, a.Word(1), count, entries.data());
        AnimatePalette(pal, a.Word(1), count, entries.data());
        return 1;
    }
    if (name == "GetNearestPaletteIndex") {
        ApiArgs a({2, 4});
        HPALETTE pal = (HPALETTE)HostGdiObj(a.Word(0));
        return pal ? GetNearestPaletteIndex(pal, a.Dword(1) & 0xFFFFFF) : 0;
    }
    if (name == "GetNearestColor") {
        ApiArgs a({2, 4});
        HDC dc = HostHdc(a.Word(0));
        return dc ? GetNearestColor(dc, a.Dword(1) & 0xFFFFFF) : 0;
    }
    if (name == "ResizePalette") {
        ApiArgs a({2, 2});
        HPALETTE pal = (HPALETTE)HostGdiObj(a.Word(0));
        return pal ? ResizePalette(pal, a.Word(1)) : 0;
    }
    if (name == "CreatePatternBrush") {
        ApiArgs a({2});
        HBITMAP bmp = (HBITMAP)HostGdiObj(a.Word(0));
        return bmp ? GuestGdiObj(CreatePatternBrush(bmp)) : 0;
    }
    if (name == "CreateBitmap") {
        ApiArgs a({2, 2, 2, 2, 4});
        uint16_t sel, off; a.FarPtr(4, sel, off);
        int w = (int16_t)a.Word(0), h = (int16_t)a.Word(1);
        // Win16 CreateBitmap 的 cPlanes/cBitsPerPel 是 BYTE，
        // guest 以 word 推入時高位元組可能複製低位元組
        // （SkiFree 實測 planes=bpp=257=0x0101），取低位元組
        int planes = a.Word(2) & 0xFF, bpp = a.Word(3) & 0xFF;
        if (!planes) planes = 1;
        if (!bpp) bpp = 1;
        std::vector<uint8_t> bits;
        const void* bitsPtr = nullptr;
        if (sel && w > 0 && h > 0) {
            size_t rowBytes = ((size_t)w * planes * bpp + 15) / 16 * 2;
            size_t total = std::min<size_t>(rowBytes * h, 0x10000);
            bits.resize(total);
            for (size_t i = 0; i < total; ++i)
                bits[i] = g_mem.Read8(sel, (uint16_t)(off + i));
            bitsPtr = bits.data();
        }
        uint16_t g = GuestGdiObj(CreateBitmap(w, h, planes, bpp, bitsPtr));
        Logf("[GDI] CreateBitmap %dx%d planes=%u bpp=%u -> %04X\n",
             w, h, planes, bpp, g);
        return g;
    }
    if (name == "CreateBitmapIndirect") {
        ApiArgs a({4});
        uint16_t sel, off; a.FarPtr(0, sel, off);
        if (!sel) return 0;
        int w = (int16_t)g_mem.Read16(sel, (uint16_t)(off + 2));
        int h = (int16_t)g_mem.Read16(sel, (uint16_t)(off + 4));
        int planes = g_mem.Read8(sel, (uint16_t)(off + 8));
        int bpp = g_mem.Read8(sel, (uint16_t)(off + 9));
        return GuestGdiObj(CreateBitmap(w, h, planes ? planes : 1,
                                        bpp ? bpp : 1, nullptr));
    }
    if (name == "CreateDIBitmap" || name == "StretchDIBits" ||
        name == "SetDIBitsToDevice") {
        // 共用：從 guest 記憶體複製 BITMAPINFO 與 bits
        auto readDib = [&](uint16_t infoSel, uint16_t infoOff,
                           uint16_t bitsSel, uint16_t bitsOff,
                           std::vector<uint8_t>& info,
                           std::vector<uint8_t>& bits) -> bool {
            if (!infoSel) return false;
            uint32_t hdrSize = g_mem.Read32(infoSel, infoOff);
            if (hdrSize < 12 || hdrSize > 256) return false;
            int32_t w = 0, h = 0;
            uint16_t bpp = 0;
            uint32_t clrUsed = 0;
            if (hdrSize >= 40) {
                w = (int32_t)g_mem.Read32(infoSel, (uint16_t)(infoOff + 4));
                h = (int32_t)g_mem.Read32(infoSel, (uint16_t)(infoOff + 8));
                bpp = g_mem.Read16(infoSel, (uint16_t)(infoOff + 14));
                clrUsed = g_mem.Read32(infoSel, (uint16_t)(infoOff + 32));
            } else {
                w = g_mem.Read16(infoSel, (uint16_t)(infoOff + 4));
                h = g_mem.Read16(infoSel, (uint16_t)(infoOff + 6));
                bpp = g_mem.Read16(infoSel, (uint16_t)(infoOff + 10));
            }
            int colors = 0;
            if (bpp <= 8) colors = clrUsed ? (int)clrUsed : (1 << bpp);
            size_t infoBytes = hdrSize + colors * (hdrSize >= 40 ? 4 : 3);
            info.resize(infoBytes);
            for (size_t i = 0; i < infoBytes; ++i)
                info[i] = g_mem.Read8(infoSel, (uint16_t)(infoOff + i));
            if (bitsSel && w > 0 && h != 0) {
                size_t rowBytes = (((size_t)w * bpp + 31) / 32) * 4;
                size_t total = rowBytes * (h < 0 ? -h : h);
                if (total > 0x400000) total = 0x400000;
                bits.resize(total);
                // 快速路徑：直接 memcpy backing store（逐 byte
                // Read8 使 microman 512 欄 wipe 每欄複製 160KB
                // 極慢）；huge pointer 逐 64K 槽切換
                for (size_t i = 0; i < total;) {
                    uint16_t sel = (uint16_t)(bitsSel +
                        ((bitsOff + i) >> 16) * 8);
                    uint16_t off = (uint16_t)(bitsOff + i);
                    auto it = g_mem.segs.find(sel);
                    if (it == g_mem.segs.end()) break;
                    size_t base = g_mem.bases.count(sel)
                                      ? g_mem.bases[sel] : 0;
                    size_t avail = it->second->size() > base + off
                                       ? it->second->size() - base - off
                                       : 0;
                    size_t chunk = std::min({total - i, avail,
                                             (size_t)(0x10000 - off)});
                    if (!chunk) break;
                    memcpy(bits.data() + i,
                           it->second->data() + base + off, chunk);
                    i += chunk;
                }
            }
            return true;
        };
        // 第十五輪 DIB_PAL_COLORS：色表是 WORD palette index，
        // 宿主 DC 未必選了 guest palette（microman 標題圖變黑）。
        // 以 DC 目前 palette（或系統 palette）轉 RGBQUAD 後以
        // DIB_RGB_COLORS 繪製。
        auto convertPal = [&](std::vector<uint8_t>& info, HDC dc) {
            if (info.size() < 40) return;
            uint32_t hdr = *(uint32_t*)info.data();
            if (hdr < 40) return;
            uint16_t bpp = *(uint16_t*)(info.data() + 14);
            uint32_t clrUsed = *(uint32_t*)(info.data() + 32);
            int colors = bpp <= 8 ? (clrUsed ? (int)clrUsed : (1 << bpp)) : 0;
            if (!colors || info.size() < hdr + (size_t)colors * 2) return;
            HPALETTE pal = nullptr;
            if (dc && g_dcPalette.count(dc))
                pal = (HPALETTE)HostGdiObj(g_dcPalette[dc]);
            if (!pal && !g_dcPalette.empty())
                // 繪圖 DC 與選 palette 的 DC 不同（BeginPaint DC
                // vs 持有 DC）時用最近選入的 palette
                pal = (HPALETTE)HostGdiObj(g_dcPalette.rbegin()->second);
            if (!pal && dc)
                pal = (HPALETTE)GetCurrentObject(dc, OBJ_PAL);
            std::vector<PALETTEENTRY> entries(256);
            UINT n = pal ? GetPaletteEntries(pal, 0, 256, entries.data()) : 0;
            std::vector<uint8_t> out(info.begin(), info.begin() + hdr);
            out.resize(hdr + colors * 4);
            for (int i = 0; i < colors; ++i) {
                uint16_t idx = *(uint16_t*)(info.data() + hdr + i * 2);
                uint8_t r = 0, g = 0, b = 0;
                if (idx < n) {
                    r = entries[idx].peRed;
                    g = entries[idx].peGreen;
                    b = entries[idx].peBlue;
                } else if (dc) {
                    COLORREF c = GetNearestColor(dc, PALETTEINDEX(idx));
                    r = GetRValue(c); g = GetGValue(c); b = GetBValue(c);
                }
                out[hdr + i * 4] = b;
                out[hdr + i * 4 + 1] = g;
                out[hdr + i * 4 + 2] = r;
                out[hdr + i * 4 + 3] = 0;
            }
            info = out;
        };
        if (name == "CreateDIBitmap") {
            ApiArgs a({2, 4, 4, 4, 4, 2});
            HDC dc = HostHdc(a.Word(0));
            uint16_t iSel, iOff, bSel, bOff, i2Sel, i2Off;
            a.FarPtr(1, iSel, iOff);
            a.FarPtr(3, bSel, bOff);
            a.FarPtr(4, i2Sel, i2Off);
            std::vector<uint8_t> info, bits;
            if (!readDib(i2Sel ? i2Sel : iSel, i2Sel ? i2Off : iOff,
                         bSel, bOff, info, bits))
                return 0;
            HDC useDc = dc ? dc : GetDC(nullptr);
            UINT usage = a.Word(5);
            if (usage == DIB_PAL_COLORS) {
                convertPal(info, useDc);
                usage = DIB_RGB_COLORS;
            }
            HBITMAP bmp = CreateDIBitmap(
                useDc, (BITMAPINFOHEADER*)info.data(),
                a.Dword(2) ? CBM_INIT : 0,
                bits.empty() ? nullptr : bits.data(),
                (BITMAPINFO*)info.data(), usage);
            if (!dc) ReleaseDC(nullptr, useDc);
            return GuestGdiObj(bmp);
        }
        // 第十二輪 Fractint 根因：兩函數參數佈局不同，舊共用
        // 佈局使所有參數讀偏、畫布全白。StretchDIBits 32 bytes
        // （9 word + 2 far + word + dword rop），
        // SetDIBitsToDevice 28 bytes（9 word + 2 far + word）。
        if (name == "StretchDIBits") {
            ApiArgs a({2, 2, 2, 2, 2, 2, 2, 2, 2, 4, 4, 2, 4});
            HDC dc = HostHdc(a.Word(0));
            if (!dc) return 0;
            uint16_t bSel, bOff, iSel, iOff;
            a.FarPtr(9, bSel, bOff);
            a.FarPtr(10, iSel, iOff);
            std::vector<uint8_t> info, bits;
            if (!readDib(iSel, iOff, bSel, bOff, info, bits)) return 0;
            UINT usage = a.Word(11);
            if (usage == DIB_PAL_COLORS) {
                convertPal(info, dc);
                usage = DIB_RGB_COLORS;
            }
            return StretchDIBits(dc, (int16_t)a.Word(1), (int16_t)a.Word(2),
                                 (int16_t)a.Word(3), (int16_t)a.Word(4),
                                 (int16_t)a.Word(5), (int16_t)a.Word(6),
                                 (int16_t)a.Word(7), (int16_t)a.Word(8),
                                 bits.data(), (BITMAPINFO*)info.data(),
                                 usage, a.Dword(12));
        }
        ApiArgs a({2, 2, 2, 2, 2, 2, 2, 2, 2, 4, 4, 2});
        HDC dc = HostHdc(a.Word(0));
        if (!dc) return 0;
        uint16_t bSel, bOff, iSel, iOff;
        a.FarPtr(9, bSel, bOff);
        a.FarPtr(10, iSel, iOff);
        std::vector<uint8_t> info, bits;
        if (!readDib(iSel, iOff, bSel, bOff, info, bits)) return 0;
        UINT usage = a.Word(11);
        if (usage == DIB_PAL_COLORS) {
            convertPal(info, dc);
            usage = DIB_RGB_COLORS;
        }
        static int dibLog = 0;
        if (dibLog < 8 || dibLog % 128 == 0) {
            long nz = 0;
            for (uint8_t v : bits) if (v) ++nz;
            if (dibLog == 0)
                for (size_t c = 0; c < bits.size(); c += 65536) {
                    long cnz = 0;
                    for (size_t i = c; i < std::min(bits.size(), c + 65536); ++i)
                        if (bits[i]) ++cnz;
                    Logf("[DIB] chunk %zu nz=%ld\n", c / 65536, cnz);
                }
            Logf("[DIB] SetDIBits x=%d y=%d w=%u h=%u sx=%d sy=%d "
                 "start=%u lines=%u bits=%04X:%04X nz=%ld/%zu usage=%u\n",
                 (int16_t)a.Word(1), (int16_t)a.Word(2), a.Word(3),
                 a.Word(4), (int16_t)a.Word(5), (int16_t)a.Word(6),
                 a.Word(7), a.Word(8), bSel, bOff, nz, bits.size(),
                 usage);
            if (info.size() >= 40)
                Logf("[DIB] info w=%d h=%d bpp=%u clr=%u\n",
                     *(int32_t*)(info.data() + 4),
                     *(int32_t*)(info.data() + 8),
                     *(uint16_t*)(info.data() + 14),
                     *(uint32_t*)(info.data() + 32));
        }
        ++dibLog;
        // Wine SetDIBitsToDevice cx=1 欄位繪製垂直偏移半高
        // （microman wipe 片頭只剩底半，第十六輪）：改以
        // StretchDIBits 等尺寸對映，src 矩形同 dest 尺寸
        return StretchDIBits(dc, (int16_t)a.Word(1), (int16_t)a.Word(2),
                             (int16_t)a.Word(3), (int16_t)a.Word(4),
                             (int16_t)a.Word(5), (int16_t)a.Word(6),
                             (int16_t)a.Word(3), (int16_t)a.Word(4),
                             bits.data(), (BITMAPINFO*)info.data(),
                             usage, SRCCOPY);
    }
    if (name == "GetObject") {
        ApiArgs a({2, 2, 4});
        HGDIOBJ obj = HostGdiObj(a.Word(0));
        if (!obj) return 0;
        uint16_t sel, off; a.FarPtr(2, sel, off);
        DWORD type = GetObjectType(obj);
        if (type == OBJ_BITMAP && sel) {
            BITMAP bm{};
            GetObjectW(obj, sizeof(bm), &bm);
            // BITMAP16: type,w,h,widthBytes,planes,bitsPixel,bits(far)
            g_mem.Write16(sel, off, 0);
            g_mem.Write16(sel, (uint16_t)(off + 2), (uint16_t)bm.bmWidth);
            g_mem.Write16(sel, (uint16_t)(off + 4), (uint16_t)bm.bmHeight);
            g_mem.Write16(sel, (uint16_t)(off + 6), (uint16_t)bm.bmWidthBytes);
            g_mem.Write8(sel, (uint16_t)(off + 8), (uint8_t)bm.bmPlanes);
            g_mem.Write8(sel, (uint16_t)(off + 9), (uint8_t)bm.bmBitsPixel);
            g_mem.Write32(sel, (uint16_t)(off + 10), 0);
            return 14;
        }
        if (type == OBJ_PEN && sel) {
            LOGPEN pen{};
            GetObjectW(obj, sizeof(pen), &pen);
            g_mem.Write16(sel, off, (uint16_t)pen.lopnStyle);
            g_mem.Write16(sel, (uint16_t)(off + 2), (uint16_t)pen.lopnWidth.x);
            g_mem.Write16(sel, (uint16_t)(off + 4), (uint16_t)pen.lopnWidth.y);
            g_mem.Write32(sel, (uint16_t)(off + 6), pen.lopnColor);
            return 10;
        }
        return 0;
    }
    if (name == "FloodFill" || name == "ExtFloodFill") {
        ApiArgs a(name == "FloodFill" ? std::vector<int>{2, 2, 2, 4}
                                      : std::vector<int>{2, 2, 2, 4, 2});
        HDC dc = HostHdc(a.Word(0));
        if (!dc) return 0;
        if (name == "FloodFill")
            return FloodFill(dc, (int16_t)a.Word(1), (int16_t)a.Word(2),
                             a.Dword(3) & 0xFFFFFF);
        return ExtFloodFill(dc, (int16_t)a.Word(1), (int16_t)a.Word(2),
                            a.Dword(3) & 0xFFFFFF, a.Word(4));
    }
    if (name == "Arc" || name == "Pie" || name == "Chord") {
        ApiArgs a({2, 2, 2, 2, 2, 2, 2, 2, 2});
        HDC dc = HostHdc(a.Word(0));
        if (!dc) return 0;
        int x1 = (int16_t)a.Word(1), y1 = (int16_t)a.Word(2);
        int x2 = (int16_t)a.Word(3), y2 = (int16_t)a.Word(4);
        int x3 = (int16_t)a.Word(5), y3 = (int16_t)a.Word(6);
        int x4 = (int16_t)a.Word(7), y4 = (int16_t)a.Word(8);
        if (name == "Arc") return Arc(dc, x1, y1, x2, y2, x3, y3, x4, y4);
        if (name == "Pie") return Pie(dc, x1, y1, x2, y2, x3, y3, x4, y4);
        return Chord(dc, x1, y1, x2, y2, x3, y3, x4, y4);
    }
    if (name == "GetCurrentPosition") {
        ApiArgs a({2});
        HDC dc = HostHdc(a.Word(0));
        POINT pt{};
        if (dc) GetCurrentPositionEx(dc, &pt);
        return MAKELONG((uint16_t)pt.x, (uint16_t)pt.y);
    }
    if (name == "GetDCOrg") {
        ApiArgs a({2});
        HDC dc = HostHdc(a.Word(0));
        POINT org{0, 0};
        if (dc) GetDCOrgEx(dc, &org);
        return MAKELONG((int16_t)org.x, (int16_t)org.y);
    }
    // --- 第四輪列印 ---
    if (name == "CreateDC") {
        ApiArgs a({4, 4, 4, 4});
        std::string driver = a.Str(0), device = a.Str(1);
        HDC dc = nullptr;
        bool sim = false;
        if (_stricmp(driver.c_str(), "DISPLAY") == 0) {
            dc = CreateDCW(L"DISPLAY", nullptr, nullptr, nullptr);
        } else {
            dc = CreateDCW(ToWide(driver).c_str(),
                           device.empty() ? nullptr : ToWide(device).c_str(),
                           nullptr, nullptr);
            if (!dc) {
                // 無真印表機：相容 DC 模擬，StartDoc 呼叫鏈可驗證（未真印）
                HDC screen = GetDC(nullptr);
                dc = CreateCompatibleDC(screen);
                ReleaseDC(nullptr, screen);
                sim = true;
                Logf("[PRINT] CreateDC %s/%s 無裝置，改模擬 DC\n",
                     driver.c_str(), device.c_str());
            }
        }
        uint16_t guest = GuestHdc(dc);
        if (guest && sim) g_dcPrinterSim[guest] = true;
        return guest;
    }
    if (name == "ResetDC") {
        ApiArgs a({2, 4});
        return a.Word(0);
    }
    if (name == "StartDoc") {
        ApiArgs a({2, 4});
        uint16_t sel, off; a.FarPtr(1, sel, off);
        std::string docName = "Win16 Document";
        if (sel) {
            uint16_t nSel = g_mem.Read16(sel, (uint16_t)(off + 4));
            uint16_t nOff = g_mem.Read16(sel, (uint16_t)(off + 2));
            if (nSel) docName = g_mem.ReadStr(nSel, nOff);
        }
        return GuestStartDoc(a.Word(0), docName);
    }
    if (name == "StartPage" || name == "EndPage" || name == "EndDoc" ||
        name == "AbortDoc") {
        ApiArgs a({2});
        return GuestPrintPageOp(a.Word(0), name.c_str());
    }
    if (name == "SetAbortProc") {
        ApiArgs a({2, 4});
        uint32_t proc = a.Dword(1);
        g_abortProcs[a.Word(0)] = {(uint16_t)(proc >> 16),
                                   (uint16_t)(proc & 0xFFFF)};
        return 1;
    }
    if (name == "Escape") {
        ApiArgs a({2, 2, 2, 4, 4});
        int esc = (int16_t)a.Word(1);
        Logf("[PRINT] Escape %d（基本回應）\n", esc);
        if (esc == 8) return 1;   // QUERYESCSUPPORT：宣稱支援基本逃逸
        return 1;
    }
    if (name == "PrintDlg") {
        ApiArgs a({4});
        uint16_t sel, off; a.FarPtr(0, sel, off);
        if (!sel) return 0;
        // PRINTDLG16: lStructSize(4) hwndOwner(2) hDevMode(2) hDevNames(2)
        //             hDC(2) Flags(4) nFromPage(2) nToPage(2) nMinPage(2)
        //             nMaxPage(2) nCopies(2) ...
        DWORD flags = g_mem.Read32(sel, (uint16_t)(off + 12));
        HWND owner = HostHwnd(g_mem.Read16(sel, (uint16_t)(off + 4)));
        PRINTDLGW pd{};
        pd.lStructSize = sizeof(pd);
        pd.hwndOwner = owner;
        pd.Flags = (flags & ~(PD_ENABLEPRINTHOOK | PD_ENABLESETUPHOOK |
                              PD_ENABLEPRINTTEMPLATE | PD_ENABLESETUPTEMPLATE |
                              PD_ENABLEPRINTTEMPLATEHANDLE |
                              PD_ENABLESETUPTEMPLATEHANDLE)) |
                   PD_RETURNDC;
        pd.nFromPage = g_mem.Read16(sel, (uint16_t)(off + 16));
        pd.nToPage = g_mem.Read16(sel, (uint16_t)(off + 18));
        pd.nMinPage = g_mem.Read16(sel, (uint16_t)(off + 20));
        pd.nMaxPage = g_mem.Read16(sel, (uint16_t)(off + 22));
        pd.nCopies = g_mem.Read16(sel, (uint16_t)(off + 24));
        if (pd.nCopies == 0) pd.nCopies = 1;
        bool ok = PrintDlgW(&pd) != FALSE;
        uint16_t guestDc = 0;
        if (ok && pd.hDC) {
            guestDc = GuestHdc(pd.hDC);
        } else {
            // 無印表機/使用者取消以外的自動化環境：模擬 DC 驗證結構與呼叫鏈
            HDC screen = GetDC(nullptr);
            HDC mem = CreateCompatibleDC(screen);
            ReleaseDC(nullptr, screen);
            guestDc = GuestHdc(mem);
            if (guestDc) g_dcPrinterSim[guestDc] = true;
            Logf("[PRINT] PrintDlg 無真印表機或取消，回模擬 DC（未真印）\n");
            ok = true;
        }
        g_mem.Write16(sel, (uint16_t)(off + 10), guestDc);
        g_mem.Write32(sel, (uint16_t)(off + 12), pd.Flags);
        g_mem.Write16(sel, (uint16_t)(off + 16), pd.nFromPage);
        g_mem.Write16(sel, (uint16_t)(off + 18), pd.nToPage);
        g_mem.Write16(sel, (uint16_t)(off + 24), pd.nCopies);
        return ok ? 1 : 0;
    }
    if (name == "CommDlgExtendedError") { return 0; }
    // --- 第四輪 COMMDLG FindText/ReplaceText ---
    if (name == "FindText" || name == "ReplaceText") {
        ApiArgs a({4});
        uint16_t sel, off; a.FarPtr(0, sel, off);
        HWND owner = nullptr;
        DWORD flags = 0;
        std::string find, replace;
        if (!ParseFindReplace16(sel, off, owner, flags, find, replace))
            return 0;
        if (!g_findMsg)
            g_findMsg = RegisterWindowMessageW(FINDMSGSTRINGW);
        std::wstring wfind = ToWide(find), wreplace = ToWide(replace);
        wcsncpy(g_findBuf, wfind.c_str(), 255);
        wcsncpy(g_replaceBuf, wreplace.c_str(), 255);
        g_hostFr = FINDREPLACEW{};
        g_hostFr.lStructSize = sizeof(g_hostFr);
        g_hostFr.hwndOwner = owner;
        g_hostFr.Flags = flags & ~(FR_ENABLEHOOK | FR_ENABLETEMPLATE |
                                   FR_ENABLETEMPLATEHANDLE);
        g_hostFr.lpstrFindWhat = g_findBuf;
        g_hostFr.wFindWhatLen = 256;
        g_hostFr.lpstrReplaceWith = g_replaceBuf;
        g_hostFr.wReplaceWithLen = 256;
        g_frGuestSel = sel;
        g_frGuestOff = off;
        HWND dlg = (name == "FindText") ? FindTextW(&g_hostFr)
                                        : ReplaceTextW(&g_hostFr);
        g_frActive = dlg != nullptr;
        Logf("[COMMDLG] %s -> dlg %p findMsg=%u\n", name.c_str(),
             (void*)dlg, g_findMsg);
        return GuestHwnd(dlg);
    }
    // --- 第四輪 USER 補強 ---
    if (name == "GetAsyncKeyState" || name == "GetKeyState") {
        ApiArgs a({2});
        SHORT r = (name == "GetAsyncKeyState")
                      ? GetAsyncKeyState(a.Word(0))
                      : GetKeyState(a.Word(0));
        return (uint16_t)r;
    }
    if (name == "GetKeyboardState" || name == "SetKeyboardState") {
        ApiArgs a({4});
        uint16_t sel, off; a.FarPtr(0, sel, off);
        if (!sel) return 0;
        BYTE state[256] = {};
        if (name == "GetKeyboardState") {
            if (!GetKeyboardState(state)) return 0;
            for (int i = 0; i < 256; ++i)
                g_mem.Write8(sel, (uint16_t)(off + i), state[i]);
            return 1;
        }
        for (int i = 0; i < 256; ++i)
            state[i] = g_mem.Read8(sel, (uint16_t)(off + i));
        return SetKeyboardState(state);
    }
    if (name == "GetCursorPos") {
        ApiArgs a({4});
        uint16_t sel, off; a.FarPtr(0, sel, off);
        POINT pt{};
        GetCursorPos(&pt);
        g_mem.Write16(sel, off, (uint16_t)pt.x);
        g_mem.Write16(sel, (uint16_t)(off + 2), (uint16_t)pt.y);
        return 1;
    }
    if (name == "SetCursorPos") {
        ApiArgs a({2, 2});
        return SetCursorPos((int16_t)a.Word(0), (int16_t)a.Word(1));
    }
    if (name == "ClipCursor" || name == "GetClipCursor") {
        ApiArgs a({4});
        uint16_t sel, off; a.FarPtr(0, sel, off);
        if (name == "GetClipCursor") {
            RECT rc{};
            GetClipCursor(&rc);
            WriteGuestRect(sel, off, rc);
            return 1;
        }
        if (!sel) return ClipCursor(nullptr);
        RECT rc = ReadGuestRect(sel, off);
        return ClipCursor(&rc);
    }
    if (name == "GetWindowLong" || name == "SetWindowLong" ||
        name == "GetWindowWord" || name == "SetWindowWord") {
        bool isLong = name.find("Long") != std::string::npos;
        bool isSet = name.rfind("Set", 0) == 0;
        ApiArgs a(isSet ? std::vector<int>{2, 2, isLong ? 4 : 2}
                        : std::vector<int>{2, 2});
        HWND h = HostHwnd(a.Word(0));
        int index = (int16_t)a.Word(1);
        if (!h) return 0;
        uint32_t prev = g_windowLongs[h].count(index)
                            ? g_windowLongs[h][index] : 0;
        if (!g_windowLongs[h].count(index) && index == -4) {
            // 舊 WndProc 預設為類別 proc（Delphi 子類化靠此回傳值
            // 呼叫舊 proc，回 0 會跳 0000:0000）
            auto it = g_windowClass.find(h);
            if (it != g_windowClass.end())
                prev = ((uint32_t)it->second->wndProcSel << 16) |
                       it->second->wndProcOff;
            else
                prev = SystemProcThunk("USER", "", 107);
        }
        if (!isSet) {
            if (g_windowLongs[h].count(index)) return prev;
            switch (index) {
                case -16: return (uint32_t)GetWindowLongW(h, GWL_STYLE);
                case -20: return (uint32_t)GetWindowLongW(h, GWL_EXSTYLE);
                case -6: return FAKE_HINSTANCE;
                case -8: return GuestHwnd(GetParent(h));
                case -12: return (uint16_t)GetDlgCtrlID(h);
                case -4: {
                    auto it = g_windowClass.find(h);
                    if (it != g_windowClass.end())
                        return ((uint32_t)it->second->wndProcSel << 16) |
                               it->second->wndProcOff;
                    // 桌面/系統視窗無 guest 類別：回 DefWindowProc
                    // thunk（WNEKO 子類化桌面，回 0 會自行結束，
                    // 第十三輪）
                    return SystemProcThunk("USER", "", 107);
                }
                default: return 0;
            }
        }
        uint32_t value = isLong ? a.Dword(2) : a.Word(2);
        g_windowLongs[h][index] = value;
        if (index == -4) {
            g_wndProcOverride[h] = {(uint16_t)(value >> 16),
                                    (uint16_t)(value & 0xFFFF)};
        } else if (index == -16) {
            SetWindowLongW(h, GWL_STYLE, (LONG)value);
            SetWindowPos(h, nullptr, 0, 0, 0, 0,
                         SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER |
                             SWP_FRAMECHANGED);
        } else if (index == -20) {
            SetWindowLongW(h, GWL_EXSTYLE, (LONG)value);
        }
        return prev;
    }
    if (name == "EnumWindows" || name == "EnumChildWindows") {
        bool child = name == "EnumChildWindows";
        ApiArgs a(child ? std::vector<int>{2, 4, 4} : std::vector<int>{4, 4});
        uint32_t proc = child ? a.Dword(1) : a.Dword(0);
        uint32_t param = child ? a.Dword(2) : a.Dword(1);
        HWND parent = child ? HostHwnd(a.Word(0)) : nullptr;
        std::vector<HWND> windows;
        for (auto& kv : g_hwndMap) {
            HWND h = kv.second;
            if (!IsWindow(h)) continue;
            if (child && GetParent(h) != parent) continue;
            if (!child && GetParent(h)) continue;
            windows.push_back(h);
        }
        for (HWND h : windows) {
            uint32_t r = CallGuest((uint16_t)(proc >> 16),
                                   (uint16_t)(proc & 0xFFFF),
                                   {GuestHwnd(h),
                                    (uint16_t)(param >> 16),
                                    (uint16_t)(param & 0xFFFF)});
            if ((r & 0xFFFF) == 0) break;
        }
        return 1;
    }
    if (name == "GetWindow") {
        ApiArgs a({2, 2});
        HWND h = HostHwnd(a.Word(0));
        return h ? GuestHwnd(GetWindow(h, a.Word(1))) : 0;
    }
    if (name == "IsWindowVisible") {
        ApiArgs a({2});
        HWND h = HostHwnd(a.Word(0));
        return h ? IsWindowVisible(h) : 0;
    }
    if (name == "BringWindowToTop" || name == "SetForegroundWindow" ||
        name == "SetActiveWindow") {
        ApiArgs a({2});
        HWND h = HostHwnd(a.Word(0));
        if (!h) return 0;
        auto fit = g_childToFrame.find(h);
        HWND target = fit != g_childToFrame.end() ? fit->second : h;
        if (name == "BringWindowToTop") return BringWindowToTop(target);
        if (name == "SetForegroundWindow") return SetForegroundWindow(target);
        return GuestHwnd(SetActiveWindow(target));
    }
    if (name == "GetForegroundWindow") return GuestHwnd(GetForegroundWindow());
    if (name == "GetDesktopWindow") return GuestHwnd(GetDesktopWindow());
    if (name == "GetCapture") return GuestHwnd(GetCapture());
    if (name == "SetCapture") {
        ApiArgs a({2});
        HWND h = HostHwnd(a.Word(0));
        return h ? GuestHwnd(SetCapture(h)) : 0;
    }
    if (name == "ReleaseCapture") return ReleaseCapture();
    if (name == "IsIconic" || name == "IsZoomed" || name == "OpenIcon" ||
        name == "CloseWindow") {
        ApiArgs a({2});
        HWND h = HostHwnd(a.Word(0));
        if (!h) return 0;
        auto fit = g_childToFrame.find(h);
        HWND target = fit != g_childToFrame.end() ? fit->second : h;
        if (name == "IsIconic")
            return g_frames.count(target) ? FrameIconic(target)
                                          : IsIconic(target);
        if (name == "IsZoomed")
            return g_frames.count(target) ? FrameZoomed(target)
                                          : IsZoomed(target);
        if (name == "OpenIcon")
            return g_frames.count(target)
                       ? FrameShowWindow(target, SW_RESTORE)
                       : OpenIcon(target);
        return g_frames.count(target)
                   ? FrameShowWindow(target, SW_MINIMIZE)
                   : CloseWindow(target);
    }
    if (name == "RegisterWindowMessage") {
        ApiArgs a({4});
        std::string msgName = a.Str(0);
        UINT id = RegisterWindowMessageW(ToWide(msgName).c_str());
        if (msgName == "commdlg_FindReplace") g_findMsg = id;
        return (uint16_t)id;
    }
    // --- 第四輪 DDEML 最小路徑 ---
    if (name == "DdeInitialize") {
        ApiArgs a({4, 4, 4, 4});
        uint16_t sel, off; a.FarPtr(0, sel, off);
        uint32_t callback = a.Dword(1);
        g_ddeCallbackSel = (uint16_t)(callback >> 16);
        g_ddeCallbackOff = (uint16_t)(callback & 0xFFFF);
        g_ddeInstance = 0xDDE1;
        if (sel) g_mem.Write32(sel, off, g_ddeInstance);
        return 0;  // DMLERR_NO_ERROR
    }
    if (name == "DdeUninitialize") {
        ApiArgs a({2});
        g_ddeConvs.clear();
        return 1;
    }
    if (name == "DdeNameService") {
        ApiArgs a({2, 2, 2, 2});
        std::string service = AtomNameOf(a.Word(1));
        if (a.Word(3) & 1)  // DNS_REGISTER
            g_ddeServices[UpperStr(service)] = true;
        else
            g_ddeServices.erase(UpperStr(service));
        Logf("[DDE] NameService %s flags=%u\n", service.c_str(), a.Word(3));
        return 1;
    }
    if (name == "DdeConnect") {
        ApiArgs a({2, 2, 2, 4});
        return GuestDdeConnect(AtomNameOf(a.Word(1)), AtomNameOf(a.Word(2)));
    }
    if (name == "DdeDisconnect") {
        ApiArgs a({4});
        g_ddeConvs.erase(a.Dword(0));
        return 1;
    }
    if (name == "DdeClientTransaction") {
        ApiArgs a({4, 4, 4, 2, 2, 2, 4, 4});
        uint32_t conv = a.Dword(2);
        uint16_t type = a.Word(5);
        auto it = g_ddeConvs.find(conv);
        if (it == g_ddeConvs.end()) {
            g_ddeLastError = 0x400A;
            return 0;
        }
        Logf("[DDE] ClientTransaction conv=%08X type=%04X item=%s\n", conv,
             type, AtomNameOf(a.Word(3)).c_str());
        if (type == 0x20B0) {  // XTYP_REQUEST：回資料 handle（global 記憶體）
            std::string data = it->second.lastData;
            uint16_t h = GuestGlobalAlloc(0, (uint32_t)data.size() + 1);
            for (size_t i = 0; i < data.size(); ++i)
                g_mem.Write8(h, (uint16_t)i, (uint8_t)data[i]);
            g_mem.Write8(h, (uint16_t)data.size(), 0);
            return h;
        }
        // 第七輪：XTYP_ADVSTART/ADVSTOP/POKE/EXECUTE 基本 ack
        // XTYP 值：EXECUTE=0x4050 POKE=0x4090 ADVSTART=0x4030
        //          ADVSTOP=0x4040 ADVDATA=0x4010 REQUEST=0x20B0
        if (type == 0x4030 || type == 0x4040) {
            Logf("[DDE] %s item=%s -> ack\n",
                 type == 0x4030 ? "XTYP_ADVSTART" : "XTYP_ADVSTOP",
                 AtomNameOf(a.Word(3)).c_str());
            return 1;  // ack 成功（loopback）
        }
        if (type == 0x4090 || type == 0x4050) {
            uint16_t pSel, pOff; a.FarPtr(0, pSel, pOff);
            std::string payload;
            if (pSel && a.Dword(1) > 0 && a.Dword(1) < 0x10000) {
                for (uint32_t i = 0; i < a.Dword(1); ++i) {
                    uint8_t ch = g_mem.Read8(pSel, (uint16_t)(pOff + i));
                    if (!ch) break;
                    payload.push_back((char)ch);
                }
            }
            it->second.lastData = payload;
            Logf("[DDE] %s item=%s payload=%s -> ack\n",
                 type == 0x4090 ? "XTYP_POKE" : "XTYP_EXECUTE",
                 AtomNameOf(a.Word(3)).c_str(), payload.c_str());
            // 傳統 WM_DDE 路徑：通知 server 視窗
            if (it->second.server)
                PostMessageW(it->second.server, 0x03E6 /*WM_DDE_DATA*/,
                             0, MAKELONG(0, a.Word(3)));
            return 1;
        }
        // 其他型別：記錄並回成功（loopback/WM_DDE 路徑最小實作）
        uint16_t dSel, dOff; a.FarPtr(0, dSel, dOff);
        if (dSel && a.Dword(1) > 0 && a.Dword(1) < 0x10000) {
            std::string payload;
            for (uint32_t i = 0; i < a.Dword(1); ++i) {
                uint8_t ch = g_mem.Read8(dSel, (uint16_t)(dOff + i));
                if (!ch) break;
                payload.push_back((char)ch);
            }
            it->second.lastData = payload;
        }
        return 1;
    }
    if (name == "DdeCreateStringHandle") {
        ApiArgs a({2, 4, 2});
        return GuestAddAtom(a.Str(1));
    }
    if (name == "DdeFreeStringHandle") {
        ApiArgs a({2, 2});
        return 1;
    }
    if (name == "DdeQueryString") {
        ApiArgs a({2, 2, 4, 2, 2});
        uint16_t sel, off; a.FarPtr(2, sel, off);
        std::string text = AtomNameOf(a.Word(1));
        if (sel) WriteGuestStr(sel, off, text, a.Word(3));
        return (uint32_t)text.size();
    }
    if (name == "DdeGetLastError") {
        ApiArgs a({2});
        int e = g_ddeLastError;
        g_ddeLastError = 0;
        return e;
    }
    if (name == "DdeGetData") {
        ApiArgs a({4, 4, 4, 4});
        uint16_t h = (uint16_t)(a.Dword(0) & 0xFFFF);
        uint16_t sel, off; a.FarPtr(1, sel, off);
        if (!g_globalBlocks.count(h)) return 0;
        uint32_t size = std::min<uint32_t>(g_globalBlocks[h].size, a.Dword(2));
        if (sel)
            for (uint32_t i = 0; i < size; ++i)
                g_mem.Write8(sel, (uint16_t)(off + i),
                             g_mem.Read8(h, (uint16_t)i));
        return g_globalBlocks[h].size;
    }
    if (name == "DdeAccessData") {
        ApiArgs a({4, 4});
        uint16_t h = (uint16_t)(a.Dword(0) & 0xFFFF);
        uint16_t sel, off; a.FarPtr(1, sel, off);
        if (!g_globalBlocks.count(h)) return 0;
        if (sel) g_mem.Write32(sel, off, g_globalBlocks[h].size);
        return (uint32_t)h << 16;
    }
    if (name == "DdeUnaccessData" || name == "DdeFreeDataHandle") {
        ApiArgs a({4});
        return 1;
    }
    // --- 第五輪：KERNEL 補強 ---
    if (name == "GetModuleUsage") {
        ApiArgs a({2});
        NeModule* owner = ModuleByHandle(a.Word(0));
        return owner ? std::max(1, owner->refCount) : 1;
    }
    if (name == "GetExeVersion") return 0x030A;  // Windows 3.10
    if (name == "AllocDStoCSAlias" || name == "AllocCSToDSAlias") {
        ApiArgs a({2});
        uint16_t al = g_mem.Alias(a.Word(0));
        Logf("[MEM] %s(%04X) -> %04X\n", name.c_str(), a.Word(0), al);
        return al;
    }
    if (name == "__AHINCR") return 8;
    if (name == "__AHSHIFT") return 3;
    if (name == "__WINFLAGS") return 0x0C25;
    // WINNLS（第十二輪 PBRUSH 靜態分析補齊）：IME 啟停，
    // 宿主 IME 由 Win11 管理，回傳先前狀態近似（Wine 同作法）
    if (name == "WINNLSEnableIME") {
        ApiArgs a({2, 2});
        Logf("[WINNLS] EnableIME hwnd=%04X enable=%d\n",
             a.Word(0), a.Word(1));
        return a.Word(1) ? 0 : 1;
    }
    if (name == "WINNLSGetEnableStatus") {
        ApiArgs a({2});
        (void)a;
        return 0;
    }
    if (name == "GetDOSEnvironment") {
        static uint16_t envSel = 0;
        if (!envSel) {
            envSel = GuestGlobalAlloc(0, 256);
            const char* env = "PATH=C:\\WINDOWS;C:\\WINDOWS\\SYSTEM\0"
                              "COMSPEC=C:\\WINDOWS\\SYSTEM\\CMD.EXE\0"
                              "TEMP=C:\\WINDOWS\\TEMP\0\0";
            for (int i = 0; i < 120; ++i)
                g_mem.Write8(envSel, (uint16_t)i, (uint8_t)env[i]);
        }
        return (uint32_t)envSel << 16;
    }
    if (name == "GetTempFileName") {
        // (BYTE drive, LPCSTR prefix, WORD unique, LPSTR buffer)
        ApiArgs a({2, 4, 2, 4});
        uint16_t sel, off; a.FarPtr(3, sel, off);
        wchar_t tempDir[MAX_PATH] = {};
        GetTempPathW(MAX_PATH, tempDir);
        wchar_t path[MAX_PATH] = {};
        UINT uniq = GetTempFileNameW(tempDir, ToWide(a.Str(1)).c_str(),
                                     a.Word(2), path);
        if (!uniq) return 0;
        WriteGuestStr(sel, off, FromWide(path), MAX_PATH);
        return uniq;
    }
    if (name == "GetTempDrive") {
        ApiArgs a({2});
        (void)a;
        return 2;  // C:（基本回應）
    }
    if (name == "GetWindowsDirectory" || name == "GetSystemDirectory") {
        ApiArgs a({4, 2});
        uint16_t sel, off; a.FarPtr(0, sel, off);
        wchar_t buf[MAX_PATH] = {};
        UINT n = name == "GetWindowsDirectory"
                     ? GetWindowsDirectoryW(buf, MAX_PATH)
                     : GetSystemDirectoryW(buf, MAX_PATH);
        std::string text = FromWide(buf);
        if (sel && a.Word(1) > 0) WriteGuestStr(sel, off, text, a.Word(1));
        return n ? (uint32_t)text.size() : 0;
    }
    if (name == "GetDriveType") {
        ApiArgs a({2});
        int drive = a.Word(0) & 0xFF;  // 0=A, 1=B, 2=C...
        wchar_t root[4] = {(wchar_t)(L'A' + drive), L':', L'\\', 0};
        UINT t = GetDriveTypeW(root);
        // Win16: 0=無法判定 2=抽取式 3=固定 4=網路（與 Win32 大致同值）
        return t == DRIVE_UNKNOWN || t == DRIVE_NO_ROOT_DIR ? 0 : t;
    }
    // --- 第五輪：USER 捲軸 ---
    if (name == "SetScrollPos" || name == "GetScrollPos" ||
        name == "SetScrollRange" || name == "GetScrollRange" ||
        name == "ShowScrollBar" || name == "EnableScrollBar") {
        if (name == "SetScrollPos") {
            ApiArgs a({2, 2, 2, 2});
            HWND h = HostHwnd(a.Word(0));
            if (!h) return 0;
            return SetScrollPos(h, (int16_t)a.Word(1),
                                (int16_t)a.Word(2), a.Word(3));
        }
        if (name == "GetScrollPos") {
            ApiArgs a({2, 2});
            HWND h = HostHwnd(a.Word(0));
            return h ? GetScrollPos(h, (int16_t)a.Word(1)) : 0;
        }
        if (name == "SetScrollRange") {
            ApiArgs a({2, 2, 2, 2, 2});
            HWND h = HostHwnd(a.Word(0));
            if (!h) return 0;
            return SetScrollRange(h, (int16_t)a.Word(1),
                                  (int16_t)a.Word(2), (int16_t)a.Word(3),
                                  a.Word(4));
        }
        if (name == "GetScrollRange") {
            ApiArgs a({2, 2, 4, 4});
            HWND h = HostHwnd(a.Word(0));
            int mn = 0, mx = 0;
            BOOL ok = h && GetScrollRange(h, (int16_t)a.Word(1), &mn, &mx);
            uint16_t s1, o1, s2, o2;
            a.FarPtr(2, s1, o1); a.FarPtr(3, s2, o2);
            if (s1) g_mem.Write16(s1, o1, (uint16_t)mn);
            if (s2) g_mem.Write16(s2, o2, (uint16_t)mx);
            return ok;
        }
        if (name == "ShowScrollBar") {
            ApiArgs a({2, 2, 2});
            HWND h = HostHwnd(a.Word(0));
            return h ? ShowScrollBar(h, (int16_t)a.Word(1), a.Word(2)) : 0;
        }
        ApiArgs a({2, 2, 2});  // EnableScrollBar
        HWND h = HostHwnd(a.Word(0));
        return h ? EnableScrollBar(h, (int16_t)a.Word(1), a.Word(2)) : 0;
    }
    if (name == "ScrollWindow") {
        ApiArgs a({2, 2, 2, 4, 4});
        HWND h = HostHwnd(a.Word(0));
        if (!h) return 0;
        uint16_t s1, o1, s2, o2;
        a.FarPtr(3, s1, o1); a.FarPtr(4, s2, o2);
        RECT rc{}, clip{};
        const RECT* prc = nullptr;
        const RECT* pclip = nullptr;
        if (s1) { rc = ReadGuestRect(s1, o1); prc = &rc; }
        if (s2) { clip = ReadGuestRect(s2, o2); pclip = &clip; }
        return ScrollWindowEx(h, (int16_t)a.Word(1), (int16_t)a.Word(2),
                              prc, pclip, nullptr, nullptr,
                              SW_INVALIDATE | SW_ERASE);
    }
    // --- 第五輪：USER hook ---
    if (name == "SetWindowsHook" || name == "SetWindowsHookEx") {
        ApiArgs a(name == "SetWindowsHookEx" ? std::vector<int>{2, 4, 2, 2}
                                             : std::vector<int>{2, 4});
        int type = (int16_t)a.Word(0);
        uint16_t procSel, procOff; a.FarPtr(1, procSel, procOff);
        HOOKPROC hostProc = nullptr;
        if (type == WH_KEYBOARD) hostProc = GuestKeyboardHookProc;
        else if (type == WH_MOUSE) hostProc = GuestMouseHookProc;
        else {
            Logf("[HOOK] SetWindowsHook type=%d proc=%04X:%04X\n",
                 type, procSel, procOff);
            if (type == 4 || type == 5) {  // WH_CALLWNDPROC / WH_CBT
                g_cbtHooks[type] = {procSel, procOff};
                uint16_t id = g_nextHookId++;
                g_cbtHookIds[id] = type;
                return id;
            }
            return g_nextHookId++;
        }
        HHOOK host = SetWindowsHookExW(type, hostProc, nullptr,
                                       GetCurrentThreadId());
        if (!host) return 0;
        uint16_t id = g_nextHookId++;
        GuestHook hook;
        hook.type = type;
        hook.procSel = procSel;
        hook.procOff = procOff;
        hook.host = host;
        g_hooks[id] = hook;
        Logf("[HOOK] SetWindowsHook type=%d guest proc=%04X:%04X id=%04X\n",
             type, procSel, procOff, id);
        return id;
    }
    if (name == "UnhookWindowsHookEx") {
        ApiArgs a({4});  // HHOOK 為 segptr，低 word 為 hook id
        auto cit = g_cbtHookIds.find(a.Word(0));
        if (cit != g_cbtHookIds.end()) {
            g_cbtHooks[cit->second] = {0, 0};
            g_cbtHookIds.erase(cit);
            return 1;
        }
        auto it = g_hooks.find(a.Word(0));
        if (it == g_hooks.end()) return 1;  // 未支援 type 的假 handle
        UnhookWindowsHookEx(it->second.host);
        g_hooks.erase(it);
        return 1;
    }
    if (name == "UnhookWindowsHook") {
        ApiArgs a({2, 4});
        int type = (int16_t)a.Word(0);
        uint16_t procSel, procOff; a.FarPtr(1, procSel, procOff);
        // MFC 附著後 UnhookWindowsHook(WH_CALLWNDPROC, proc)
        // 自我解除，不清會以過期 _afxWndInit 誤附著下一個視窗
        if ((type == 4 || type == 5) &&
            g_cbtHooks[type].first == procSel &&
            g_cbtHooks[type].second == procOff) {
            g_cbtHooks[type] = {0, 0};
            return 1;
        }
        for (auto it = g_hooks.begin(); it != g_hooks.end(); ++it) {
            if (it->second.type == type &&
                it->second.procSel == procSel &&
                it->second.procOff == procOff) {
                UnhookWindowsHookEx(it->second.host);
                g_hooks.erase(it);
                return 1;
            }
        }
        return 0;
    }
    if (name == "DefHookProc") {
        ApiArgs a({2, 2, 4, 4});  // code, wParam, lParam, HOOKPROC*
        (void)a;
        return 0;
    }
    if (name == "ShowOwnedPopups") {
        ApiArgs a({2, 2});
        HWND h = HostHwnd(a.Word(0));
        return h ? ShowOwnedPopups(h, a.Word(1)) : 0;
    }
    if (name == "CallNextHook" || name == "CallNextHookEx") {
        // 宿主 hook proc 已在 guest 回傳 0 時呼叫 CallNextHookEx，
        // guest 內的 CallNextHook 為基本空操作（部分實作）
        // CallNextHookEx(HHOOK segptr, code, wParam, lParam)=12；
        // CallNextHook(code, wParam, lParam, HOOKPROC*)=12
        ApiArgs a(name == "CallNextHookEx" ? std::vector<int>{4, 2, 2, 4}
                                          : std::vector<int>{2, 2, 4, 4});
        (void)a;
        return 0;
    }
    // --- 第五輪：USER 類別/座標補強 ---
    if (name == "GetClassInfo") {
        ApiArgs a({2, 4, 4});
        std::wstring cls = ToWide(a.Str(1));
        uint16_t sel, off; a.FarPtr(2, sel, off);
        auto it = g_classes.find(cls);
        WNDCLASSW hostWc{};
        std::wstring hostCls = HostControlClass(cls);  // BWCC Bor* 對映
        bool hostOk = GetClassInfoW(g_inst, hostCls.c_str(), &hostWc) != FALSE ||
                      GetClassInfoW(nullptr, hostCls.c_str(), &hostWc) != FALSE;
        if (it == g_classes.end() && !hostOk) return 0;
        // WNDCLASS16: style, lpfn(4), cbCls, cbWnd, hInst, hIcon,
        //             hCursor, hbr, menuName(4), className(4)
        // 回 guest 類別值（第十八輪 chinasol 分析：cbCls/WndExtra
        // 寫死 0、style/brush 用宿主值，VB 探測範本可能受影響）
        g_mem.Write16(sel, off, it != g_classes.end()
                                    ? it->second.classStyle
                                    : (uint16_t)hostWc.style);
        g_mem.Write16(sel, (uint16_t)(off + 2),
                      it != g_classes.end() ? it->second.wndProcOff : 0);
        g_mem.Write16(sel, (uint16_t)(off + 4),
                      it != g_classes.end() ? it->second.wndProcSel : 0);
        g_mem.Write16(sel, (uint16_t)(off + 6),
                      it != g_classes.end() ? (uint16_t)it->second.cbClsExtra : 0);
        g_mem.Write16(sel, (uint16_t)(off + 8),
                      it != g_classes.end() ? (uint16_t)it->second.cbWndExtra : 0);
        g_mem.Write16(sel, (uint16_t)(off + 10), a.Word(0));
        g_mem.Write16(sel, (uint16_t)(off + 12),
                      it != g_classes.end() ? it->second.icon : 0);
        g_mem.Write16(sel, (uint16_t)(off + 14),
                      it != g_classes.end() ? it->second.cursor : 0);
        g_mem.Write16(sel, (uint16_t)(off + 16),
                      it != g_classes.end() ? it->second.hbrBackground
                                            : (uint16_t)(UINT_PTR)hostWc.hbrBackground);
        if (it != g_classes.end())
            g_mem.Write32(sel, (uint16_t)(off + 18),
                          ((uint32_t)it->second.menuSel << 16) |
                              it->second.menuOff);
        else
            g_mem.Write32(sel, (uint16_t)(off + 18), 0);
        uint16_t nSel, nOff; a.FarPtr(1, nSel, nOff);
        g_mem.Write16(sel, (uint16_t)(off + 22), nOff);
        g_mem.Write16(sel, (uint16_t)(off + 24), nSel);
        return 1;
    }
    if (name == "GetClassName") {
        ApiArgs a({2, 4, 2});
        HWND h = HostHwnd(a.Word(0));
        uint16_t sel, off; a.FarPtr(1, sel, off);
        std::wstring cls;
        if (h && g_mdiClients.count(h)) cls = L"MDICLIENT";
        else if (h && g_windowClass.count(h))
            cls = g_windowClass[h]->name;
        else if (h) {
            wchar_t buf[128] = {};
            GetClassNameW(h, buf, 128);
            cls = buf;
        }
        std::string text = FromWide(cls);
        if (sel) WriteGuestStr(sel, off, text, a.Word(2));
        return (uint32_t)text.size();
    }
    if (name == "AdjustWindowRect") {
        ApiArgs a({4, 4, 2});
        uint16_t sel, off; a.FarPtr(0, sel, off);
        RECT rc = ReadGuestRect(sel, off);
        DWORD style = a.Dword(1);
        BOOL ok;
        if (g_win31Frame) {
            // 與自繪 frame / GetSystemMetrics 同一組 Win3.1 常數
            // （第十二輪：宿主 AdjustWindowRect 與 metrics 不一致
            // 會使 guest 算出第三種 overhead）
            int bx = (style & WS_THICKFRAME) ? FRAME_BORDER
                     : (style & WS_DLGFRAME) ? 3
                     : ((style & WS_CAPTION) == WS_CAPTION ||
                        (style & WS_BORDER)) ? 1 : 0;
            rc.left -= bx; rc.right += bx;
            rc.top -= bx; rc.bottom += bx;
            if ((style & WS_CAPTION) == WS_CAPTION) rc.top -= FRAME_CAPTION;
            if (a.Word(2)) rc.top -= FRAME_MENU;
            ok = TRUE;
        } else {
            ok = AdjustWindowRect(&rc, style, a.Word(2));
        }
        WriteGuestRect(sel, off, rc);
        return ok;
    }
    if (name == "MapWindowPoints") {
        ApiArgs a({2, 2, 4, 2});
        HWND from = HostHwnd(a.Word(0));
        HWND to = HostHwnd(a.Word(1));
        uint16_t sel, off; a.FarPtr(2, sel, off);
        int count = a.Word(3);
        uint32_t firstDelta = 0;
        for (int i = 0; i < count; ++i) {
            POINT pt{(int16_t)g_mem.Read16(sel, (uint16_t)(off + i * 4)),
                     (int16_t)g_mem.Read16(sel, (uint16_t)(off + i * 4 + 2))};
            POINT orig = pt;
            MapWindowPoints(from, to, &pt, 1);
            if (i == 0)
                firstDelta = MAKELONG((int16_t)(pt.x - orig.x),
                                      (int16_t)(pt.y - orig.y));
            g_mem.Write16(sel, (uint16_t)(off + i * 4), (uint16_t)pt.x);
            g_mem.Write16(sel, (uint16_t)(off + i * 4 + 2), (uint16_t)pt.y);
        }
        return firstDelta;
    }
    if (name == "ChildWindowFromPoint") {
        ApiArgs a({2, 4});
        HWND h = HostHwnd(a.Word(0));
        if (!h) return 0;
        POINT pt{(int16_t)LOWORD(a.Dword(1)), (int16_t)HIWORD(a.Dword(1))};
        return GuestHwnd(ChildWindowFromPoint(h, pt));
    }
    if (name == "GetTopWindow") {
        ApiArgs a({2});
        HWND h = HostHwnd(a.Word(0));
        return GuestHwnd(GetTopWindow(h));
    }
    if (name == "WindowFromPoint") {
        ApiArgs a({4});
        POINT pt{(int16_t)LOWORD(a.Dword(0)), (int16_t)HIWORD(a.Dword(0))};
        HWND hit = WindowFromPoint(pt);
        // 正規化（第十八輪 Worm）：宿主回未知視窗/NULL 時回桌面，
        // guest 以 ==GetDesktopWindow() 判定桌面，Wine rootless
        // 回傳值不一致使 IsOnDesktop 永遠失敗、蟲從未畫出。
        // 已知 guest/frame/control 視窗才回該視窗（明標降級：
        // layer 內無其他 guest 程式，近似 Win3.1 空桌面）
        if (!hit || !g_hwndRev.count(hit))
            return GuestHwnd(GetDesktopWindow());
        return GuestHwnd(hit);
    }
    // --- 第五輪：MDI ---
    if (name == "DefFrameProc") {
        ApiArgs a({2, 2, 2, 2, 4});
        HWND frame = HostHwnd(a.Word(0));
        HWND client = HostHwnd(a.Word(1));
        uint16_t msg = a.Word(2), wp = a.Word(3);
        uint32_t lp = a.Dword(4);
        auto cit = g_mdiClients.find(client);
        if (client && cit != g_mdiClients.end()) {
            if (msg == WM_SIZE) {
                RECT rc; GetClientRect(frame, &rc);
                MoveWindow(client, 0, 0, rc.right, rc.bottom, TRUE);
                return 0;
            }
            if (msg == WM_SETFOCUS) {
                if (cit->second.active) SetFocus(cit->second.active);
                return 0;
            }
            if (msg == WM_COMMAND) {
                // Window 選單子視窗項目：idFirstChild 起
                int idx = (int)wp - cit->second.firstChildId;
                if (idx >= 0 &&
                    idx < (int)cit->second.children.size()) {
                    HWND child = cit->second.children[idx];
                    if (IsIconic(child)) ShowWindow(child, SW_RESTORE);
                    MdiActivate(client, child);
                    return 0;
                }
            }
        }
        return frame ? (uint32_t)DefWindowProcW(frame, msg, wp,
                                                (LPARAM)lp)
                     : 0;
    }
    if (name == "DefMDIChildProc") {
        ApiArgs a({2, 2, 2, 4});
        HWND child = HostHwnd(a.Word(0));
        uint16_t msg = a.Word(1), wp = a.Word(2);
        uint32_t lp = a.Dword(3);
        auto cit = g_mdiChildClient.find(child);
        if (msg == WM_CLOSE && cit != g_mdiChildClient.end()) {
            MdiDestroyChild(cit->second, child);
            return 0;
        }
        if (msg == WM_CHILDACTIVATE) return 0;  // 啟用已由 MdiActivate 處理
        if (msg == WM_SETFOCUS && cit != g_mdiChildClient.end()) {
            MdiActivate(cit->second, child);
            return 0;
        }
        if (msg == WM_MDIACTIVATE) return 0;
        return child ? (uint32_t)DefWindowProcW(child, msg, wp,
                                                (LPARAM)lp)
                     : 0;
    }
    if (name == "TranslateMDISysAccel") {
        ApiArgs a({2, 4});
        HWND client = HostHwnd(a.Word(0));
        uint16_t sel, off; a.FarPtr(1, sel, off);
        uint16_t msg = g_mem.Read16(sel, (uint16_t)(off + 2));
        uint16_t wp = g_mem.Read16(sel, (uint16_t)(off + 4));
        if (client && msg == WM_KEYDOWN && wp == VK_F6) {
            GuestSendMessage(client, WM_MDINEXT, 0, 0);
            return 1;
        }
        return 0;
    }
    // --- 第五輪：SHELL ---
    if (name == "ShellExecute") {
        ApiArgs a({2, 4, 4, 4, 4, 2});
        HWND h = HostHwnd(a.Word(0));
        std::wstring op = ToWide(a.Str(1));
        std::wstring file = ToWide(a.Str(2));
        std::wstring params = ToWide(a.Str(3));
        std::wstring dir = ToWide(a.Str(4));
        Logf("[SHELL] ShellExecute op=%ls file=%ls params=%ls\n",
             op.c_str(), file.c_str(), params.c_str());
        HINSTANCE inst = ShellExecuteW(
            h, op.empty() ? nullptr : op.c_str(), file.c_str(),
            params.empty() ? nullptr : params.c_str(),
            dir.empty() ? nullptr : dir.c_str(), a.Word(5));
        UINT_PTR result = (UINT_PTR)inst;
        Logf("[SHELL] ShellExecute 結果=%u\n", (unsigned)result);
        return result > 32 ? 0x1234 : (uint32_t)result;
    }
    if (name == "DragAcceptFiles") {
        ApiArgs a({2, 2});
        HWND h = HostHwnd(a.Word(0));
        if (!h) return 0;
        g_dragAccept[h] = a.Word(1) != 0;
        DragAcceptFiles(h, a.Word(1));
        auto fit = g_childToFrame.find(h);
        if (fit != g_childToFrame.end())
            DragAcceptFiles(fit->second, a.Word(1));
        return 1;
    }
    if (name == "DragQueryFile") {
        ApiArgs a({2, 2, 4, 2});
        auto it = g_dropFiles.find(a.Word(0));
        if (it == g_dropFiles.end()) return 0;
        if (a.Word(1) == 0xFFFF) return (uint32_t)it->second.size();
        if (a.Word(1) >= it->second.size()) return 0;
        std::string path = FromWide(it->second[a.Word(1)]);
        uint16_t sel, off; a.FarPtr(2, sel, off);
        if (sel && a.Word(3) > 0)
            WriteGuestStr(sel, off, path, a.Word(3));
        return (uint32_t)path.size();
    }
    if (name == "DragFinish") {
        ApiArgs a({2});
        g_dropFiles.erase(a.Word(0));
        return 0;
    }
    if (name == "ExtractIcon") {
        ApiArgs a({2, 4, 2});
        std::wstring file = ToWide(a.Str(1));
        int index = (int16_t)a.Word(2);
        if (index < 0) {
            UINT count = ExtractIconExW(file.c_str(), -1, nullptr,
                                        nullptr, 0);
            return count;
        }
        HICON icon = nullptr;
        UINT got = ExtractIconExW(file.c_str(), index, nullptr, &icon, 1);
        if (!got || !icon) return 0;
        uint16_t guest = g_nextHandle++;
        g_icons[guest] = icon;
        return guest;
    }
    // --- 第五輪：MMSYSTEM 音效 ---
    if (name == "PlaySound") {
        ApiArgs a({4, 2, 4});
        uint16_t sel, off; a.FarPtr(0, sel, off);
        bool ok = GuestPlaySound(sel, off, a.Word(1), a.Dword(2));
        Logf("[MM] PlaySound flags=%08X -> %d\n", a.Dword(2), ok);
        return ok;
    }
    if (name == "sndPlaySound") {
        ApiArgs a({4, 2});
        uint16_t sel, off; a.FarPtr(0, sel, off);
        bool ok = GuestPlaySound(sel, off, 0, a.Word(1));
        Logf("[MM] sndPlaySound flags=%04X -> %d\n", a.Word(1), ok);
        return ok;
    }
    if (name == "timeGetTime") return timeGetTime();
    if (name == "waveOutGetNumDevs") return std::max<UINT>(waveOutGetNumDevs(), 1);
    if (name == "waveOutOpen") {
        ApiArgs a({4, 2, 4, 4, 4, 4});
        uint16_t hSel, hOff; a.FarPtr(0, hSel, hOff);
        uint16_t fSel, fOff; a.FarPtr(2, fSel, fOff);
        WAVEFORMATEX fmt{};
        fmt.wFormatTag = g_mem.Read16(fSel, fOff);
        fmt.nChannels = g_mem.Read16(fSel, (uint16_t)(fOff + 2));
        fmt.nSamplesPerSec = g_mem.Read32(fSel, (uint16_t)(fOff + 4));
        fmt.nAvgBytesPerSec = g_mem.Read32(fSel, (uint16_t)(fOff + 8));
        fmt.nBlockAlign = g_mem.Read16(fSel, (uint16_t)(fOff + 12));
        if (fmt.wFormatTag == WAVE_FORMAT_PCM)
            fmt.wBitsPerSample = g_mem.Read16(fSel, (uint16_t)(fOff + 14));
        UINT device = a.Word(1) == 0xFFFF ? WAVE_MAPPER : a.Word(1);
        HWAVEOUT wave = nullptr;
        MMRESULT r = waveOutOpen(&wave, device, &fmt, 0, 0,
                                 CALLBACK_NULL);
        Logf("[MM] waveOutOpen ch=%u rate=%lu bits=%u -> %u\n",
             fmt.nChannels, fmt.nSamplesPerSec, fmt.wBitsPerSample, r);
        if (r != MMSYSERR_NOERROR) {
            // 虛擬播放裝置（第二十輪，無聲明標）
            uint16_t guest = g_nextHandle++;
            g_waveOuts[guest] = nullptr;
            if (hSel) g_mem.Write16(hSel, hOff, guest);
            Logf("[MM] waveOutOpen 虛擬裝置 guest=%04X\n", guest);
            return MMSYSERR_NOERROR;
        }
        uint16_t guest = g_nextHandle++;
        g_waveOuts[guest] = wave;
        if (hSel) g_mem.Write16(hSel, hOff, guest);
        return MMSYSERR_NOERROR;
    }
    if (name == "waveOutPrepareHeader" || name == "waveOutWrite" ||
        name == "waveOutUnprepareHeader") {
        ApiArgs a({2, 4, 2});
        auto wit = g_waveOuts.find(a.Word(0));
        if (wit == g_waveOuts.end()) return MMSYSERR_INVALHANDLE;
        uint16_t sel, off; a.FarPtr(1, sel, off);
        if (!wit->second) {  // 虛擬裝置：標記 prepared/done 後丟棄
            if (sel) {
                uint32_t fl = g_mem.Read32(sel, (uint16_t)(off + 16));
                if (name == "waveOutPrepareHeader") fl |= WHDR_PREPARED;
                if (name == "waveOutWrite") fl |= WHDR_DONE;
                if (name == "waveOutUnprepareHeader") fl &= ~WHDR_PREPARED;
                g_mem.Write32(sel, (uint16_t)(off + 16), fl);
            }
            return MMSYSERR_NOERROR;
        }
        // WAVEHDR16: lpData(4) dwBufferLength(4) dwBytesRecorded(4)
        //            dwUser(4) dwFlags(4) dwLoops(4) lpNext(4) reserved(4)
        struct HostWaveHdr {
            WAVEHDR hdr{};
            std::vector<uint8_t> data;
        };
        static std::map<uint32_t, std::shared_ptr<HostWaveHdr>> hostHdrs;
        uint32_t key = ((uint32_t)sel << 16) | off;
        if (name == "waveOutUnprepareHeader") {
            auto hit = hostHdrs.find(key);
            if (hit == hostHdrs.end()) return MMSYSERR_NOERROR;
            MMRESULT r = waveOutUnprepareHeader(wit->second,
                                                &hit->second->hdr,
                                                sizeof(WAVEHDR));
            hostHdrs.erase(hit);
            g_mem.Write32(sel, (uint16_t)(off + 16),
                          g_mem.Read32(sel, (uint16_t)(off + 16)) &
                              ~WHDR_PREPARED);
            return r;
        }
        auto hit = hostHdrs.find(key);
        if (hit == hostHdrs.end()) {
            auto hh = std::make_shared<HostWaveHdr>();
            uint16_t dSel = g_mem.Read16(sel, (uint16_t)(off + 2));
            uint16_t dOff = g_mem.Read16(sel, off);
            uint32_t len = g_mem.Read32(sel, (uint16_t)(off + 4));
            len = std::min<uint32_t>(len, 0x10000);
            hh->data.resize(len);
            for (uint32_t i = 0; i < len; ++i)
                hh->data[i] = g_mem.Read8(dSel, (uint16_t)(dOff + i));
            hh->hdr.lpData = (LPSTR)hh->data.data();
            hh->hdr.dwBufferLength = len;
            hh->hdr.dwFlags = g_mem.Read32(sel, (uint16_t)(off + 16));
            hh->hdr.dwLoops = g_mem.Read32(sel, (uint16_t)(off + 20));
            MMRESULT r = waveOutPrepareHeader(wit->second, &hh->hdr,
                                              sizeof(WAVEHDR));
            if (r != MMSYSERR_NOERROR) return r;
            hostHdrs[key] = hh;
            hit = hostHdrs.find(key);
            g_mem.Write32(sel, (uint16_t)(off + 16),
                          g_mem.Read32(sel, (uint16_t)(off + 16)) |
                              WHDR_PREPARED);
        }
        if (name == "waveOutPrepareHeader") return MMSYSERR_NOERROR;
        MMRESULT r = waveOutWrite(wit->second, &hit->second->hdr,
                                  sizeof(WAVEHDR));
        Logf("[MM] waveOutWrite len=%lu -> %u\n",
             hit->second->hdr.dwBufferLength, r);
        return r;
    }
    if (name == "waveOutReset" || name == "waveOutClose") {
        ApiArgs a({2});
        auto wit = g_waveOuts.find(a.Word(0));
        if (wit == g_waveOuts.end()) return MMSYSERR_INVALHANDLE;
        if (!wit->second) {
            if (name == "waveOutClose") g_waveOuts.erase(wit);
            return MMSYSERR_NOERROR;
        }
        if (name == "waveOutReset") return waveOutReset(wit->second);
        MMRESULT r = waveOutClose(wit->second);
        if (r == MMSYSERR_NOERROR) g_waveOuts.erase(wit);
        return r;
    }
    if (name == "mciSendString") {
        // 子集：open/play/stop/pause/close/status 等指令轉宿主 MCI
        ApiArgs a({4, 4, 2, 2});
        std::wstring cmd = ToWide(a.Str(0));
        wchar_t retBuf[256] = {};
        MCIERROR r = mciSendStringW(cmd.c_str(), retBuf, 256, nullptr);
        Logf("[MM] mciSendString \"%ls\" -> %lu \"%ls\"\n", cmd.c_str(),
             (unsigned long)r, retBuf);
        uint16_t sel, off; a.FarPtr(1, sel, off);
        if (sel && a.Word(2) > 0)
            WriteGuestStr(sel, off, FromWide(retBuf), a.Word(2));
        return (uint32_t)r;
    }
    // --- 第六輪 USER：快捷鍵 ---
    if (name == "LoadAccelerators") {
        ApiArgs a({2, 4});
        uint16_t sel, off; a.FarPtr(1, sel, off);
        int id; std::string rname;
        ResNameArg(sel, off, id, rname);
        NeModule* owner = ModuleByHandle(a.Word(0));
        if (!owner) owner = &g_ne;
        const NeResource* r = FindResIn(*owner, 9, id, rname);
        if (!r) return 0;
        uint16_t guest = g_nextHandle++;
        g_accels[guest] =
            ParseAccelerators(r->data.data(), r->data.size(), 0);
        Logf("[ACCEL] LoadAccelerators id=%d 共 %d 筆\n", id,
             (int)g_accels[guest].size());
        return guest;
    }
    if (name == "CreateAcceleratorTable") {
        ApiArgs a({4, 2});
        uint16_t sel, off; a.FarPtr(0, sel, off);
        std::vector<uint8_t> raw;
        for (int i = 0; i < a.Word(1) * 5; ++i)
            raw.push_back(g_mem.Read8(sel, (uint16_t)(off + i)));
        uint16_t guest = g_nextHandle++;
        g_accels[guest] = ParseAccelerators(raw.data(), raw.size(),
                                            a.Word(1));
        return guest;
    }
    if (name == "CopyAcceleratorTable") {
        ApiArgs a({2, 4, 2});
        auto it = g_accels.find(a.Word(0));
        if (it == g_accels.end()) return 0;
        uint16_t sel, off; a.FarPtr(1, sel, off);
        int count = (int)it->second.size();
        if (!sel) return count;
        int n = std::min<int>(count, a.Word(2));
        for (int i = 0; i < n; ++i) {
            uint16_t base = (uint16_t)(off + i * 5);
            g_mem.Write8(sel, base, it->second[i].flags);
            g_mem.Write16(sel, (uint16_t)(base + 1), it->second[i].key);
            g_mem.Write16(sel, (uint16_t)(base + 3), it->second[i].cmd);
        }
        return n;
    }
    if (name == "DestroyAcceleratorTable") {
        ApiArgs a({2});
        return g_accels.erase(a.Word(0)) ? 1 : 0;
    }
    if (name == "TranslateAccelerator") {
        ApiArgs a({2, 2, 4});
        HWND h = HostHwnd(a.Word(0));
        auto it = g_accels.find(a.Word(1));
        uint16_t sel, off; a.FarPtr(2, sel, off);
        if (!h || it == g_accels.end() || !sel) return 0;
        UINT msg = g_mem.Read16(sel, (uint16_t)(off + 2));
        uint16_t wp = g_mem.Read16(sel, (uint16_t)(off + 4));
        // 修飾鍵：優先用 GetMessage 當下快照（訊息與最後一筆相同時），
        // 否則讀目前鍵盤狀態
        bool shift, ctrl, alt;
        if (g_haveLastMsg && g_lastMsg.message == msg &&
            (uint16_t)g_lastMsg.wParam == wp) {
            shift = g_lastMsgShift; ctrl = g_lastMsgCtrl;
            alt = g_lastMsgAlt;
        } else {
            shift = (GetKeyState(VK_SHIFT) & 0x8000) != 0;
            ctrl = (GetKeyState(VK_CONTROL) & 0x8000) != 0;
            alt = (GetKeyState(VK_MENU) & 0x8000) != 0;
        }
        uint16_t cmd = 0;
        if (msg == WM_KEYDOWN || msg == WM_SYSKEYDOWN)
            Logf("[ACCEL] key msg=%04X wp=%04X shift=%d ctrl=%d alt=%d\n",
                 msg, wp, shift, ctrl, alt);
        if (!AccelMatch(it->second, msg, wp, shift, ctrl, alt, cmd))
            return 0;
        Logf("[ACCEL] TranslateAccelerator msg=%04X key=%04X -> "
             "WM_COMMAND %d\n", msg, wp, cmd);
        SendMessageW(h, WM_COMMAND, cmd, 0);
        return 1;
    }
    // --- 第六輪 GDI：中繼檔（宿主 GDI 記錄/重播）---
    if (name == "CreateMetaFile") {
        ApiArgs a({4});
        uint16_t sel, off; a.FarPtr(0, sel, off);
        HDC dc;
        if (sel && off) {
            std::wstring file = ToWide(a.Str(0));
            dc = CreateMetaFileW(file.c_str());
        } else {
            dc = CreateMetaFileW(nullptr);
        }
        return GuestHdc(dc);
    }
    if (name == "CloseMetaFile") {
        ApiArgs a({2});
        HDC dc = HostHdc(a.Word(0));
        if (!dc) return 0;
        HMETAFILE mf = CloseMetaFile(dc);
        g_hdcMap.erase(a.Word(0));
        if (!mf) return 0;
        uint16_t guest = g_nextHandle++;
        g_metafiles[guest] = mf;
        return guest;
    }
    if (name == "PlayMetaFile") {
        ApiArgs a({2, 2});
        HDC dc = HostHdc(a.Word(0));
        auto it = g_metafiles.find(a.Word(1));
        if (!dc || it == g_metafiles.end()) return 0;
        return PlayMetaFile(dc, it->second);
    }
    if (name == "DeleteMetaFile") {
        ApiArgs a({2});
        auto it = g_metafiles.find(a.Word(0));
        if (it == g_metafiles.end()) return 0;
        BOOL r = DeleteMetaFile(it->second);
        g_metafiles.erase(it);
        return r;
    }
    if (name == "GetMetaFile") {
        ApiArgs a({4});
        std::wstring file = ToWide(a.Str(0));
        HMETAFILE mf = GetMetaFileW(file.c_str());
        if (!mf) return 0;
        uint16_t guest = g_nextHandle++;
        g_metafiles[guest] = mf;
        return guest;
    }
    if (name == "CopyMetaFile") {
        ApiArgs a({2, 4});
        auto it = g_metafiles.find(a.Word(0));
        if (it == g_metafiles.end()) return 0;
        uint16_t sel, off; a.FarPtr(1, sel, off);
        HMETAFILE mf = (sel && off)
                           ? CopyMetaFileW(it->second,
                                           ToWide(a.Str(1)).c_str())
                           : CopyMetaFileW(it->second, nullptr);
        if (!mf) return 0;
        uint16_t guest = g_nextHandle++;
        g_metafiles[guest] = mf;
        return guest;
    }
    if (name == "GetMetaFileBits") {
        ApiArgs a({2});
        auto it = g_metafiles.find(a.Word(0));
        if (it == g_metafiles.end()) return 0;
        UINT size = GetMetaFileBitsEx(it->second, 0, nullptr);
        if (!size) return 0;
        std::vector<uint8_t> buf(size);
        GetMetaFileBitsEx(it->second, size, buf.data());
        uint16_t handle = GuestGlobalAlloc(0, size);
        for (UINT i = 0; i < size && i < 0x10000; ++i)
            g_mem.Write8(handle, (uint16_t)i, buf[i]);
        return handle;
    }
    if (name == "SetMetaFileBits" || name == "SetMetaFileBitsBetter") {
        ApiArgs a({2});
        uint16_t handle = a.Word(0);
        auto bit = g_globalBlocks.find(handle);
        if (bit == g_globalBlocks.end()) return 0;
        uint32_t size = std::min<uint32_t>(bit->second.size, 0x10000);
        std::vector<uint8_t> buf(size);
        for (uint32_t i = 0; i < size; ++i)
            buf[i] = g_mem.Read8(handle, (uint16_t)i);
        HMETAFILE mf = SetMetaFileBitsEx(size, buf.data());
        if (!mf) return 0;
        uint16_t guest = g_nextHandle++;
        g_metafiles[guest] = mf;
        return guest;
    }
    // --- 第六輪 USER：訊息佇列補強 ---
    if (name == "PeekMessage") {
        ApiArgs a({4, 2, 2, 2, 2});
        uint16_t sel, off; a.FarPtr(0, sel, off);
        MSG msg{};
        BOOL r = PeekMessageW(&msg, HostHwnd(a.Word(1)), a.Word(2),
                              a.Word(3), a.Word(4));
        if (r) {
            g_lastMsg = msg;
            g_haveLastMsg = true;
            SnapshotModifiers();
            if (sel) WriteGuestMsg(sel, off, msg);
        }
        return r ? 1 : 0;
    }
    if (name == "WaitMessage") { return WaitMessage(); }
    if (name == "ReplyMessage") {
        ApiArgs a({4});
        return ReplyMessage((LRESULT)(int32_t)a.Dword(0));
    }
    if (name == "InSendMessage") { return InSendMessage(); }
    if (name == "GetInputState") { return GetInputState(); }
    if (name == "GetQueueStatus") {
        ApiArgs a({2});
        return GetQueueStatus(a.Word(0));
    }
    // --- 第六輪 USER：視窗位置/選單補強 ---
    if (name == "GetWindowPlacement" || name == "SetWindowPlacement") {
        ApiArgs a({2, 4});
        HWND h = HostHwnd(a.Word(0));
        if (!h) return 0;
        auto fit = g_childToFrame.find(h);
        HWND target = fit != g_childToFrame.end() ? fit->second : h;
        uint16_t sel, off; a.FarPtr(1, sel, off);
        if (name == "GetWindowPlacement") {
            WINDOWPLACEMENT wp{};
            wp.length = sizeof(wp);
            if (!GetWindowPlacement(target, &wp)) return 0;
            // WINDOWPLACEMENT16: length,flags,showCmd,ptMin,ptMax,rcNormal
            g_mem.Write16(sel, off, 22);
            g_mem.Write16(sel, (uint16_t)(off + 2), (uint16_t)wp.flags);
            g_mem.Write16(sel, (uint16_t)(off + 4), (uint16_t)wp.showCmd);
            g_mem.Write16(sel, (uint16_t)(off + 6),
                          (uint16_t)wp.ptMinPosition.x);
            g_mem.Write16(sel, (uint16_t)(off + 8),
                          (uint16_t)wp.ptMinPosition.y);
            g_mem.Write16(sel, (uint16_t)(off + 10),
                          (uint16_t)wp.ptMaxPosition.x);
            g_mem.Write16(sel, (uint16_t)(off + 12),
                          (uint16_t)wp.ptMaxPosition.y);
            WriteGuestRect(sel, (uint16_t)(off + 14), wp.rcNormalPosition);
            return 1;
        }
        WINDOWPLACEMENT wp{};
        wp.length = sizeof(wp);
        wp.flags = g_mem.Read16(sel, (uint16_t)(off + 2));
        wp.showCmd = g_mem.Read16(sel, (uint16_t)(off + 4));
        wp.ptMinPosition = {(int16_t)g_mem.Read16(sel, (uint16_t)(off + 6)),
                            (int16_t)g_mem.Read16(sel, (uint16_t)(off + 8))};
        wp.ptMaxPosition = {(int16_t)g_mem.Read16(sel, (uint16_t)(off + 10)),
                            (int16_t)g_mem.Read16(sel, (uint16_t)(off + 12))};
        wp.rcNormalPosition = ReadGuestRect(sel, (uint16_t)(off + 14));
        return SetWindowPlacement(target, &wp);
    }
    if (name == "GetMenuState" || name == "GetMenuString" ||
        name == "GetMenuItemID") {
        bool isString = name == "GetMenuString";
        ApiArgs a(isString ? std::vector<int>{2, 2, 4, 2, 2}
                           : std::vector<int>{2, 2, 2});
        auto it = g_menus.find(a.Word(0));
        if (it == g_menus.end()) {
            if (isString) {  // 失敗清 buffer 回 0（wcommand 誤入 exec 疑因）
                uint16_t s2, o2; a.FarPtr(2, s2, o2);
                if (s2 && a.Word(3) > 0) g_mem.Write8(s2, o2, 0);
                return 0;
            }
            return 0xFFFFFFFF;
        }
        uint16_t flags = a.Word(isString ? 4 : 2);
        const GuestMenuItem* item = nullptr;
        if (flags & MF_BYPOSITION) {
            if (a.Word(1) < it->second.items.size())
                item = &it->second.items[a.Word(1)];
        } else {
            item = FindMenuItemRec(a.Word(0), a.Word(1));
        }
        if (!item) {
            if (isString) {
                uint16_t s2, o2; a.FarPtr(2, s2, o2);
                if (s2 && a.Word(3) > 0) g_mem.Write8(s2, o2, 0);
                Logf("[MENU] GetMenuString menu=%04X id=%u not found\n",
                     a.Word(0), a.Word(1));
                return 0;
            }
            return 0xFFFFFFFF;
        }
        if (name == "GetMenuItemID")
            return (item->flags & MF_POPUP) ? 0xFFFFFFFF : item->id;
        if (name == "GetMenuState") {
            uint32_t state = item->flags & 0xFF;
            if (item->flags & MF_POPUP) {
                auto sub = g_menus.find(item->submenu);
                int count = sub == g_menus.end()
                                ? 0 : (int)sub->second.items.size();
                state |= (uint32_t)(count & 0xFF) << 8;
            }
            return state;
        }
        uint16_t sel, off; a.FarPtr(2, sel, off);
        std::string s = FromWide(item->text);
        if (sel && a.Word(3) > 0)
            WriteGuestStr(sel, off, s, a.Word(3));
        return (uint16_t)s.size();
    }
    if (name == "GetMenuItemCount") {
        ApiArgs a({2});
        auto it = g_menus.find(a.Word(0));
        return it == g_menus.end() ? 0xFFFFFFFF
                                   : (uint16_t)it->second.items.size();
    }
    if (name == "ModifyMenu") {
        ApiArgs a({2, 2, 2, 2, 4});
        auto it = g_menus.find(a.Word(0));
        if (it == g_menus.end()) return 0;
        GuestMenuItem* item = nullptr;
        if (a.Word(2) & MF_BYPOSITION) {
            if (a.Word(1) < it->second.items.size())
                item = &it->second.items[a.Word(1)];
        } else {
            item = FindMenuItemRec(a.Word(0), a.Word(1));
        }
        if (!item) return 0;
        uint16_t sel, off; a.FarPtr(4, sel, off);
        item->flags = a.Word(2) & ~MF_BYPOSITION;
        item->id = a.Word(3);
        item->submenu = (item->flags & MF_POPUP) ? a.Word(3) : 0;
        if (!(item->flags & (MF_POPUP | MF_SEPARATOR)) && sel)
            item->text = ToWide(g_mem.ReadStr(sel, off));
        return 1;
    }
    if (name == "SetMenuItemBitmaps") {
        ApiArgs a({2, 2, 2, 2, 2});
        auto it = g_menus.find(a.Word(0));
        if (it == g_menus.end()) return 0;
        GuestMenuItem* item = nullptr;
        if (a.Word(2) & MF_BYPOSITION) {
            if (a.Word(1) < it->second.items.size())
                item = &it->second.items[a.Word(1)];
        } else {
            item = FindMenuItemRec(a.Word(0), a.Word(1));
        }
        if (!item) return 0;
        item->bmpUnchecked = a.Word(3);
        item->bmpChecked = a.Word(4);
        return 1;
    }
    // --- 第六輪 USER：矩形繪製/圖示游標建立 ---
    if (name == "DrawFocusRect" || name == "InvertRect") {
        ApiArgs a({2, 4});
        HDC dc = HostHdc(a.Word(0));
        uint16_t sel, off; a.FarPtr(1, sel, off);
        if (!dc) return 0;
        RECT rc = ReadGuestRect(sel, off);
        return name == "DrawFocusRect" ? DrawFocusRect(dc, &rc)
                                       : InvertRect(dc, &rc);
    }
    if (name == "FillRect" || name == "FrameRect") {
        ApiArgs a({2, 4, 2});
        HDC dc = HostHdc(a.Word(0));
        uint16_t sel, off; a.FarPtr(1, sel, off);
        if (!dc) return 0;
        RECT rc = ReadGuestRect(sel, off);
        HBRUSH br;
        if (a.Word(2) >= 1 && a.Word(2) <= 30 && !HostGdiObj(a.Word(2)))
            br = (HBRUSH)(UINT_PTR)a.Word(2);  // 系統色刷 (COLOR_x+1)
        else
            br = (HBRUSH)HostGdiObj(a.Word(2));
        if (!br) return 0;
        Logf("[GDI] %s dc=%04X %ld,%ld-%ld,%ld brush=%04X\n", name.c_str(),
             a.Word(0), rc.left, rc.top, rc.right, rc.bottom, a.Word(2));
        return name == "FillRect" ? FillRect(dc, &rc, br)
                                  : FrameRect(dc, &rc, br);
    }
    if (name == "DrawIconEx") {
        ApiArgs a({2, 2, 2, 2, 2, 2, 2, 2, 2});
        HDC dc = HostHdc(a.Word(0));
        auto it = g_icons.find(a.Word(3));
        if (!dc || it == g_icons.end()) return 0;
        HBRUSH br = (HBRUSH)HostGdiObj(a.Word(7));
        return DrawIconEx(dc, (int16_t)a.Word(1), (int16_t)a.Word(2),
                          it->second, (int16_t)a.Word(4),
                          (int16_t)a.Word(5), a.Word(6), br, a.Word(8));
    }
    if (name == "CreateIcon" || name == "CreateCursor") {
        bool isIcon = name == "CreateIcon";
        ApiArgs a({2, 2, 2, 2, 2, 4, 4});
        int cx = (int16_t)a.Word(isIcon ? 1 : 3);
        int cy = (int16_t)a.Word(isIcon ? 2 : 4);
        int planes = isIcon ? a.Word(3) : 1;
        int bpp = isIcon ? a.Word(4) : 1;
        uint16_t andSel, andOff, xorSel, xorOff;
        a.FarPtr(5, andSel, andOff);
        a.FarPtr(6, xorSel, xorOff);
        int andStride = ((cx + 15) / 16) * 2;
        int xorStride = ((cx * planes * bpp + 15) / 16) * 2;
        std::vector<uint8_t> andBits(andStride * cy), xorBits(xorStride * cy);
        for (size_t i = 0; i < andBits.size(); ++i)
            andBits[i] = g_mem.Read8(andSel, (uint16_t)(andOff + i));
        for (size_t i = 0; i < xorBits.size(); ++i)
            xorBits[i] = g_mem.Read8(xorSel, (uint16_t)(xorOff + i));
        HBITMAP mask = CreateBitmap(cx, cy, 1, 1, andBits.data());
        HBITMAP color = CreateBitmap(cx, cy, planes, bpp, xorBits.data());
        if (!mask || !color) {
            if (mask) DeleteObject(mask);
            if (color) DeleteObject(color);
            return 0;
        }
        ICONINFO ii{};
        ii.fIcon = isIcon;
        ii.xHotspot = isIcon ? 0 : a.Word(1);
        ii.yHotspot = isIcon ? 0 : a.Word(2);
        ii.hbmMask = mask;
        ii.hbmColor = color;
        HICON icon = CreateIconIndirect(&ii);
        DeleteObject(mask);
        DeleteObject(color);
        if (!icon) return 0;
        uint16_t guest = g_nextHandle++;
        if (isIcon) g_icons[guest] = icon;
        else g_cursors[guest] = (HCURSOR)icon;
        return guest;
    }
    if (name == "GetIconInfo") {
        ApiArgs a({2, 4});
        auto it = g_icons.find(a.Word(0));
        HICON icon = it != g_icons.end() ? it->second : nullptr;
        if (!icon) {
            auto cit = g_cursors.find(a.Word(0));
            if (cit != g_cursors.end()) icon = cit->second;
        }
        uint16_t sel, off; a.FarPtr(1, sel, off);
        if (!icon || !sel) return 0;
        ICONINFO ii{};
        if (!GetIconInfo(icon, &ii)) return 0;
        // ICONINFO16: fIcon, xHotspot, yHotspot, hbmMask, hbmColor
        g_mem.Write16(sel, off, ii.fIcon ? 1 : 0);
        g_mem.Write16(sel, (uint16_t)(off + 2), (uint16_t)ii.xHotspot);
        g_mem.Write16(sel, (uint16_t)(off + 4), (uint16_t)ii.yHotspot);
        g_mem.Write16(sel, (uint16_t)(off + 6), GuestGdiObj(ii.hbmMask));
        g_mem.Write16(sel, (uint16_t)(off + 8), GuestGdiObj(ii.hbmColor));
        return 1;
    }
    // --- 第六輪 USER：caret / 滑鼠 / 系統色 ---
    if (name == "CreateCaret") {
        ApiArgs a({2, 2, 2, 2});
        HWND h = HostHwnd(a.Word(0));
        if (!h) return 0;
        HBITMAP bmp = a.Word(1) == 1
                          ? (HBITMAP)1
                          : (HBITMAP)HostGdiObj(a.Word(1));
        return CreateCaret(h, bmp, (int16_t)a.Word(2), (int16_t)a.Word(3));
    }
    if (name == "DestroyCaret") { return DestroyCaret(); }
    if (name == "ShowCaret" || name == "HideCaret") {
        ApiArgs a({2});
        HWND h = HostHwnd(a.Word(0));
        return h ? (name == "ShowCaret" ? ShowCaret(h) : HideCaret(h)) : 0;
    }
    if (name == "SetCaretPos") {
        ApiArgs a({2, 2});
        return SetCaretPos((int16_t)a.Word(0), (int16_t)a.Word(1));
    }
    if (name == "GetCaretPos") {
        ApiArgs a({4});
        uint16_t sel, off; a.FarPtr(0, sel, off);
        POINT pt{};
        BOOL r = GetCaretPos(&pt);
        if (sel) {
            g_mem.Write16(sel, off, (uint16_t)pt.x);
            g_mem.Write16(sel, (uint16_t)(off + 2), (uint16_t)pt.y);
        }
        return r;
    }
    if (name == "SetCaretBlinkTime") {
        ApiArgs a({2});
        return SetCaretBlinkTime(a.Word(0));
    }
    if (name == "GetCaretBlinkTime") { return GetCaretBlinkTime(); }
    if (name == "GetDoubleClickTime") { return GetDoubleClickTime(); }
    if (name == "SetDoubleClickTime") {
        ApiArgs a({2});
        return SetDoubleClickTime(a.Word(0));
    }
    if (name == "SwapMouseButton") {
        ApiArgs a({2});
        return SwapMouseButton(a.Word(0));
    }
    if (name == "GetSysColor") {
        ApiArgs a({2});
        int idx = (int16_t)a.Word(0);
        // 第十五輪：以 GetSysColorBrush 實際顏色回傳，確保與
        // class brush (COLOR_x+1) 渲染一致（Wine 主題下
        // GetSysColor(COLOR_BACKGROUND) 與 brush 顏色不一致，
        // WNEKO 擦貓色與窗底色不同造成拖影）
        HBRUSH br = GetSysColorBrush(idx);
        if (br) {
            LOGBRUSH lb{};
            if (GetObjectW(br, sizeof(lb), &lb) &&
                lb.lbStyle == BS_SOLID)
                return lb.lbColor;
        }
        return GetSysColor(idx);
    }
    if (name == "SetSysColors") {
        ApiArgs a({2, 4, 4});
        int count = (int16_t)a.Word(0);
        uint16_t eSel, eOff, cSel, cOff;
        a.FarPtr(1, eSel, eOff);
        a.FarPtr(2, cSel, cOff);
        std::vector<INT> elements(count);
        std::vector<COLORREF> colors(count);
        for (int i = 0; i < count; ++i) {
            elements[i] = (int16_t)g_mem.Read16(
                eSel, (uint16_t)(eOff + i * 2));
            colors[i] = g_mem.Read32(cSel, (uint16_t)(cOff + i * 4));
        }
        return SetSysColors(count, elements.data(), colors.data());
    }
    if (name == "GetFreeSystemResources") {
        // Win16 回傳百分比；宿主無對應概念，回固定估計值（部分實作）
        ApiArgs a({2});
        (void)a;
        return 85;
    }
    // --- 第六輪 USER：視窗雜項 ---
    if (name == "IsChild") {
        ApiArgs a({2, 2});
        HWND p = HostHwnd(a.Word(0)), h = HostHwnd(a.Word(1));
        return (p && h) ? IsChild(p, h) : 0;
    }
    if (name == "GetLastActivePopup") {
        ApiArgs a({2});
        HWND h = HostHwnd(a.Word(0));
        return h ? GuestHwnd(GetLastActivePopup(h)) : 0;
    }
    if (name == "AnyPopup") { return AnyPopup(); }
    if (name == "MessageBeep") {
        ApiArgs a({2});
        return MessageBeep(a.Word(0));
    }
    if (name == "FlashWindow") {
        ApiArgs a({2, 2});
        HWND h = HostHwnd(a.Word(0));
        auto fit = g_childToFrame.find(h);
        if (fit != g_childToFrame.end()) h = fit->second;
        return h ? FlashWindow(h, a.Word(1)) : 0;
    }
    if (name == "GetWindowTask") {
        ApiArgs a({2});
        (void)a;
        return 0x0DEF;  // 與 GetCurrentTask 一致的假 task handle
    }
    if (name == "LockWindowUpdate") {
        ApiArgs a({2});
        return LockWindowUpdate(HostHwnd(a.Word(0)));
    }
    if (name == "RedrawWindow") {
        ApiArgs a({2, 4, 2, 2});
        HWND h = HostHwnd(a.Word(0));
        uint16_t sel, off; a.FarPtr(1, sel, off);
        RECT rc;
        const RECT* prc = nullptr;
        if (sel || off) {
            rc = ReadGuestRect(sel, off);
            prc = &rc;
        }
        HRGN rgn = (HRGN)HostGdiObj(a.Word(2));
        return h ? RedrawWindow(h, prc, rgn, a.Word(3)) : 0;
    }
    if (name == "ValidateRect") {
        ApiArgs a({2, 4});
        HWND h = HostHwnd(a.Word(0));
        uint16_t sel, off; a.FarPtr(1, sel, off);
        if (!h) return 0;
        if (!sel && !off) return ValidateRect(h, nullptr);
        RECT rc = ReadGuestRect(sel, off);
        return ValidateRect(h, &rc);
    }
    if (name == "GetUpdateRect") {
        ApiArgs a({2, 4, 2});
        HWND h = HostHwnd(a.Word(0));
        uint16_t sel, off; a.FarPtr(1, sel, off);
        RECT rc{};
        BOOL r = h ? GetUpdateRect(h, &rc, a.Word(2)) : FALSE;
        if (sel) WriteGuestRect(sel, off, rc);
        return r;
    }
    if (name == "GetUpdateRgn") {
        ApiArgs a({2, 2, 2});
        HWND h = HostHwnd(a.Word(0));
        HRGN rgn = (HRGN)HostGdiObj(a.Word(1));
        return (h && rgn) ? GetUpdateRgn(h, rgn, a.Word(2)) : 0;
    }
    if (name == "ScrollDC") {
        ApiArgs a({2, 2, 2, 4, 4, 2, 4});
        HDC dc = HostHdc(a.Word(0));
        if (!dc) return 0;
        uint16_t sSel, sOff, cSel, cOff, uSel, uOff;
        a.FarPtr(3, sSel, sOff);
        a.FarPtr(4, cSel, cOff);
        a.FarPtr(6, uSel, uOff);
        RECT rcScroll, rcClip, rcUpdate;
        const RECT* pScroll = nullptr;
        const RECT* pClip = nullptr;
        if (sSel || sOff) { rcScroll = ReadGuestRect(sSel, sOff); pScroll = &rcScroll; }
        if (cSel || cOff) { rcClip = ReadGuestRect(cSel, cOff); pClip = &rcClip; }
        HRGN rgn = (HRGN)HostGdiObj(a.Word(5));
        BOOL r = ScrollDC(dc, (int16_t)a.Word(1), (int16_t)a.Word(2),
                          pScroll, pClip, rgn,
                          (uSel || uOff) ? &rcUpdate : nullptr);
        if (uSel || uOff) WriteGuestRect(uSel, uOff, rcUpdate);
        return r;
    }
    // --- 第六輪 USER：矩形工具 ---
    if (name == "SetRect") {
        ApiArgs a({4, 2, 2, 2, 2});
        uint16_t sel, off; a.FarPtr(0, sel, off);
        RECT rc{(int16_t)a.Word(1), (int16_t)a.Word(2),
                (int16_t)a.Word(3), (int16_t)a.Word(4)};
        if (sel) WriteGuestRect(sel, off, rc);
        return 1;
    }
    if (name == "SetRectEmpty" || name == "IsRectEmpty") {
        ApiArgs a({4});
        uint16_t sel, off; a.FarPtr(0, sel, off);
        if (name == "SetRectEmpty") {
            if (sel) WriteGuestRect(sel, off, RECT{});
            return 1;
        }
        RECT rc = ReadGuestRect(sel, off);
        return IsRectEmpty(&rc);
    }
    if (name == "CopyRect" || name == "EqualRect") {
        ApiArgs a({4, 4});
        uint16_t dSel, dOff, sSel, sOff;
        a.FarPtr(0, dSel, dOff);
        a.FarPtr(1, sSel, sOff);
        RECT src = ReadGuestRect(sSel, sOff);
        if (name == "CopyRect") {
            if (dSel) WriteGuestRect(dSel, dOff, src);
            return 1;
        }
        RECT dst = ReadGuestRect(dSel, dOff);
        return EqualRect(&dst, &src);
    }
    if (name == "InflateRect" || name == "OffsetRect") {
        ApiArgs a({4, 2, 2});
        uint16_t sel, off; a.FarPtr(0, sel, off);
        RECT rc = ReadGuestRect(sel, off);
        BOOL r = name == "InflateRect"
                     ? InflateRect(&rc, (int16_t)a.Word(1),
                                   (int16_t)a.Word(2))
                     : OffsetRect(&rc, (int16_t)a.Word(1),
                                  (int16_t)a.Word(2));
        if (sel) WriteGuestRect(sel, off, rc);
        return r;
    }
    if (name == "IntersectRect" || name == "UnionRect" ||
        name == "SubtractRect") {
        ApiArgs a({4, 4, 4});
        uint16_t dSel, dOff, s1Sel, s1Off, s2Sel, s2Off;
        a.FarPtr(0, dSel, dOff);
        a.FarPtr(1, s1Sel, s1Off);
        a.FarPtr(2, s2Sel, s2Off);
        RECT r1 = ReadGuestRect(s1Sel, s1Off);
        RECT r2 = ReadGuestRect(s2Sel, s2Off);
        RECT dst{};
        BOOL r;
        if (name == "IntersectRect") r = IntersectRect(&dst, &r1, &r2);
        else if (name == "UnionRect") r = UnionRect(&dst, &r1, &r2);
        else r = SubtractRect(&dst, &r1, &r2);
        if (dSel) WriteGuestRect(dSel, dOff, dst);
        return r;
    }
    if (name == "PtInRect") {
        ApiArgs a({4, 4});
        uint16_t sel, off; a.FarPtr(0, sel, off);
        RECT rc = ReadGuestRect(sel, off);
        POINT pt{(int16_t)(a.Dword(1) & 0xFFFF),
                 (int16_t)(a.Dword(1) >> 16)};
        return PtInRect(&rc, pt);
    }
    // --- 第六輪 USER：字元工具（ASCII 子集，Big5 位元組不轉換）---
    if (name == "CharUpper" || name == "CharLower") {
        ApiArgs a({4});
        uint16_t sel, off; a.FarPtr(0, sel, off);
        if (!sel) {  // 單一字元（MAKEINTRESOURCE 式）
            int ch = off & 0xFF;
            return name == "CharUpper" ? toupper(ch) : tolower(ch);
        }
        std::string s = g_mem.ReadStr(sel, off);
        for (auto& ch : s)
            if ((unsigned char)ch < 0x80)
                ch = name == "CharUpper" ? toupper((unsigned char)ch)
                                         : tolower((unsigned char)ch);
        WriteGuestStr(sel, off, s, (int)s.size() + 1);
        return a.Dword(0);
    }
    if (name == "CharUpperBuff" || name == "CharLowerBuff") {
        ApiArgs a({4, 2});
        uint16_t sel, off; a.FarPtr(0, sel, off);
        for (int i = 0; i < a.Word(1); ++i) {
            uint8_t ch = g_mem.Read8(sel, (uint16_t)(off + i));
            if (ch < 0x80)
                g_mem.Write8(sel, (uint16_t)(off + i),
                             name == "CharUpperBuff" ? toupper(ch)
                                                     : tolower(ch));
        }
        return a.Word(1);
    }
    if (name == "IsCharAlpha" || name == "IsCharAlphaNumeric" ||
        name == "IsCharUpper" || name == "IsCharLower") {
        ApiArgs a({2});
        int ch = a.Word(0) & 0xFF;
        if (name == "IsCharAlpha") return isalpha(ch) != 0;
        if (name == "IsCharAlphaNumeric") return isalnum(ch) != 0;
        if (name == "IsCharUpper") return isupper(ch) != 0;
        return islower(ch) != 0;
    }
    // --- 第六輪 GDI：文字補強 ---
    if (name == "ExtTextOut") {
        ApiArgs a({2, 2, 2, 2, 4, 4, 2, 4});
        HDC dc = HostHdc(a.Word(0));
        if (!dc) return 0;
        uint16_t rSel, rOff, sSel, sOff, dSel, dOff;
        a.FarPtr(4, rSel, rOff);
        a.FarPtr(5, sSel, sOff);
        a.FarPtr(7, dSel, dOff);
        int count = (int16_t)a.Word(6);
        std::string s;
        for (int i = 0; i < count; ++i)
            s.push_back((char)g_mem.Read8(sSel, (uint16_t)(sOff + i)));
        std::wstring w = ToWide(s);
        RECT rc;
        const RECT* prc = nullptr;
        if (rSel || rOff) { rc = ReadGuestRect(rSel, rOff); prc = &rc; }
        std::vector<INT> dx;
        const INT* pdx = nullptr;
        if (dSel || dOff) {
            for (size_t i = 0; i < w.size(); ++i)
                dx.push_back((int16_t)g_mem.Read16(
                    dSel, (uint16_t)(dOff + i * 2)));
            pdx = dx.data();
        }
        HFONT font = DcHasGuestFont(dc) ? nullptr : DefaultTcFont();
        HGDIOBJ of = font ? SelectObject(dc, font) : nullptr;
        BOOL r = ExtTextOutW(dc, (int16_t)a.Word(1), (int16_t)a.Word(2),
                             a.Word(3), prc, w.c_str(), (UINT)w.size(),
                             pdx);
        if (font) {
            SelectObject(dc, of);
            DeleteObject(font);
        }
        return r;
    }
    if (name == "GetCharWidth") {
        ApiArgs a({2, 2, 2, 4});
        HDC dc = HostHdc(a.Word(0));
        uint16_t sel, off; a.FarPtr(3, sel, off);
        if (!dc || !sel) return 0;
        int first = a.Word(1) & 0xFF, last = a.Word(2) & 0xFF;
        for (int ch = first; ch <= last; ++ch) {
            wchar_t wch = (wchar_t)ch;
            if (ch >= 0x80) {
                std::string one(1, (char)ch);
                std::wstring w = ToWide(one);
                if (!w.empty()) wch = w[0];
            }
            INT width = 0;
            GetCharWidth32W(dc, wch, wch, &width);
            g_mem.Write16(sel, (uint16_t)(off + (ch - first) * 2),
                          (uint16_t)width);
        }
        return 1;
    }
    if (name == "GetTextExtentPoint") {
        ApiArgs a({2, 4, 2, 4});
        HDC dc = HostHdc(a.Word(0));
        uint16_t sSel, sOff, zSel, zOff;
        a.FarPtr(1, sSel, sOff);
        a.FarPtr(3, zSel, zOff);
        std::string s;
        for (int i = 0; i < (int16_t)a.Word(2); ++i)
            s.push_back((char)g_mem.Read8(sSel, (uint16_t)(sOff + i)));
        std::wstring w = ToWide(s);
        SIZE sz{};
        BOOL r = dc ? GetTextExtentPoint32W(dc, w.c_str(), (int)w.size(),
                                            &sz)
                    : FALSE;
        if (zSel) {
            g_mem.Write16(zSel, zOff, (uint16_t)sz.cx);
            g_mem.Write16(zSel, (uint16_t)(zOff + 2), (uint16_t)sz.cy);
        }
        return r;
    }
    if (name == "SetTextJustification") {
        ApiArgs a({2, 2, 2});
        HDC dc = HostHdc(a.Word(0));
        return dc ? SetTextJustification(dc, (int16_t)a.Word(1),
                                         (int16_t)a.Word(2))
                  : 0;
    }
    // --- 第六輪 GDI：物件/座標補強 ---
    if (name == "GetCurrentObject") {
        ApiArgs a({2, 2});
        HDC dc = HostHdc(a.Word(0));
        if (!dc) return 0;
        auto it = g_selectedGdi.find(dc);
        if (it != g_selectedGdi.end()) {
            auto o = it->second.find(a.Word(1));
            if (o != it->second.end() && o->second) return o->second;
        }
        return GuestGdiObj(GetCurrentObject(dc, a.Word(1)), true);
    }
    if (name == "UnrealizeObject") {
        ApiArgs a({2});
        HGDIOBJ obj = HostGdiObj(a.Word(0));
        return obj ? UnrealizeObject(obj) : 0;
    }
    if (name == "DPtoLP" || name == "LPtoDP") {
        ApiArgs a({2, 4, 2});
        HDC dc = HostHdc(a.Word(0));
        uint16_t sel, off; a.FarPtr(1, sel, off);
        if (!dc || !sel) return 0;
        int count = (int16_t)a.Word(2);
        std::vector<POINT> pts(count);
        for (int i = 0; i < count; ++i) {
            pts[i].x = (int16_t)g_mem.Read16(sel, (uint16_t)(off + i * 4));
            pts[i].y =
                (int16_t)g_mem.Read16(sel, (uint16_t)(off + i * 4 + 2));
        }
        BOOL r = name == "DPtoLP" ? DPtoLP(dc, pts.data(), count)
                                  : LPtoDP(dc, pts.data(), count);
        for (int i = 0; i < count; ++i) {
            g_mem.Write16(sel, (uint16_t)(off + i * 4), (uint16_t)pts[i].x);
            g_mem.Write16(sel, (uint16_t)(off + i * 4 + 2),
                          (uint16_t)pts[i].y);
        }
        return r;
    }
    if (name == "GetViewportExtEx" || name == "GetWindowExtEx" ||
        name == "GetViewportOrgEx" || name == "GetWindowOrgEx") {
        ApiArgs a({2, 4});
        HDC dc = HostHdc(a.Word(0));
        uint16_t sel, off; a.FarPtr(1, sel, off);
        if (!dc) return 0;
        SIZE sz{}; POINT pt{}; BOOL ok;
        if (name == "GetViewportExtEx") { ok = GetViewportExtEx(dc, &sz); pt = {sz.cx, sz.cy}; }
        else if (name == "GetWindowExtEx") { ok = GetWindowExtEx(dc, &sz); pt = {sz.cx, sz.cy}; }
        else if (name == "GetViewportOrgEx") ok = GetViewportOrgEx(dc, &pt);
        else ok = GetWindowOrgEx(dc, &pt);
        if (ok && sel) {
            g_mem.Write16(sel, off, (uint16_t)pt.x);
            g_mem.Write16(sel, off + 2, (uint16_t)pt.y);
        }
        return ok ? 1 : 0;
    }
    if (name == "GetViewportExt" || name == "GetWindowExt" ||
        name == "GetViewportOrg" || name == "GetWindowOrg") {
        ApiArgs a({2});
        HDC dc = HostHdc(a.Word(0));
        if (!dc) return 0;
        SIZE sz{}; POINT pt{};
        BOOL ok;
        if (name == "GetViewportExt") {
            ok = GetViewportExtEx(dc, &sz);
            return ok ? MAKELONG((uint16_t)sz.cx, (uint16_t)sz.cy) : 0;
        }
        if (name == "GetWindowExt") {
            ok = GetWindowExtEx(dc, &sz);
            return ok ? MAKELONG((uint16_t)sz.cx, (uint16_t)sz.cy) : 0;
        }
        if (name == "GetViewportOrg") {
            ok = GetViewportOrgEx(dc, &pt);
            return ok ? MAKELONG((uint16_t)pt.x, (uint16_t)pt.y) : 0;
        }
        ok = GetWindowOrgEx(dc, &pt);
        return ok ? MAKELONG((uint16_t)pt.x, (uint16_t)pt.y) : 0;
    }
    if (name == "OffsetViewportOrg" || name == "OffsetWindowOrg") {
        ApiArgs a({2, 2, 2});
        HDC dc = HostHdc(a.Word(0));
        if (!dc) return 0;
        POINT prev{};
        BOOL ok = name == "OffsetViewportOrg"
                      ? OffsetViewportOrgEx(dc, (int16_t)a.Word(1),
                                            (int16_t)a.Word(2), &prev)
                      : OffsetWindowOrgEx(dc, (int16_t)a.Word(1),
                                          (int16_t)a.Word(2), &prev);
        return ok ? MAKELONG((uint16_t)prev.x, (uint16_t)prev.y) : 0;
    }
    if (name == "ScaleViewportExt" || name == "ScaleWindowExt") {
        ApiArgs a({2, 2, 2, 2, 2});
        HDC dc = HostHdc(a.Word(0));
        if (!dc) return 0;
        SIZE prev{};
        BOOL ok = name == "ScaleViewportExt"
                      ? ScaleViewportExtEx(dc, (int16_t)a.Word(1),
                                           (int16_t)a.Word(2),
                                           (int16_t)a.Word(3),
                                           (int16_t)a.Word(4), &prev)
                      : ScaleWindowExtEx(dc, (int16_t)a.Word(1),
                                         (int16_t)a.Word(2),
                                         (int16_t)a.Word(3),
                                         (int16_t)a.Word(4), &prev);
        return ok ? MAKELONG((uint16_t)prev.cx, (uint16_t)prev.cy) : 0;
    }
    if (name == "GetBrushOrg" || name == "SetBrushOrg") {
        ApiArgs a(name == "GetBrushOrg" ? std::vector<int>{2}
                                        : std::vector<int>{2, 2, 2});
        HDC dc = HostHdc(a.Word(0));
        if (!dc) return 0;
        POINT pt{};
        BOOL ok = name == "GetBrushOrg"
                      ? GetBrushOrgEx(dc, &pt)
                      : SetBrushOrgEx(dc, (int16_t)a.Word(1),
                                      (int16_t)a.Word(2), &pt);
        return ok ? MAKELONG((uint16_t)pt.x, (uint16_t)pt.y) : 0;
    }
    if (name == "GetROP2" || name == "GetPolyFillMode" ||
        name == "SetPolyFillMode") {
        ApiArgs a(name == "SetPolyFillMode" ? std::vector<int>{2, 2}
                                            : std::vector<int>{2});
        HDC dc = HostHdc(a.Word(0));
        if (!dc) return 0;
        if (name == "GetROP2") return GetROP2(dc);
        if (name == "GetPolyFillMode") return GetPolyFillMode(dc);
        return SetPolyFillMode(dc, a.Word(1));
    }
    if (name == "CreatePenIndirect") {
        ApiArgs a({4});
        uint16_t sel, off; a.FarPtr(0, sel, off);
        // LOGPEN16: style, width(POINT), color
        return GuestGdiObj(CreatePen(
            g_mem.Read16(sel, off),
            (int16_t)g_mem.Read16(sel, (uint16_t)(off + 2)),
            ResolveGuestColor(g_mem.Read32(sel, (uint16_t)(off + 6)))));
    }
    if (name == "CreateBrushIndirect") {
        ApiArgs a({4});
        uint16_t sel, off; a.FarPtr(0, sel, off);
        // LOGBRUSH16: style, color, hatch
        uint16_t style = g_mem.Read16(sel, off);
        COLORREF color =
            ResolveGuestColor(g_mem.Read32(sel, (uint16_t)(off + 2)));
        int16_t hatch = (int16_t)g_mem.Read16(sel, (uint16_t)(off + 6));
        if (style == BS_HATCHED)
            return GuestGdiObj(CreateHatchBrush(hatch, color));
        if (style == BS_NULL)
            return GuestGdiObj(GetStockObject(NULL_BRUSH), true);
        if (style == BS_PATTERN) {
            HBITMAP bmp = (HBITMAP)HostGdiObj((uint16_t)hatch);
            return bmp ? GuestGdiObj(CreatePatternBrush(bmp)) : 0;
        }
        return GuestGdiObj(CreateSolidBrush(color));
    }
    if (name == "SaveDC") {
        ApiArgs a({2});
        HDC dc = HostHdc(a.Word(0));
        return dc ? SaveDC(dc) : 0;
    }
    if (name == "RestoreDC") {
        ApiArgs a({2, 2});
        HDC dc = HostHdc(a.Word(0));
        return dc ? RestoreDC(dc, (int16_t)a.Word(1)) : 0;
    }
    if (name == "SetMapperFlags") {
        ApiArgs a({2, 4});
        HDC dc = HostHdc(a.Word(0));
        return dc ? SetMapperFlags(dc, a.Dword(1)) : 0;
    }
    if (name == "CreateDiscardableBitmap") {
        ApiArgs a({2, 2, 2});
        HDC dc = HostHdc(a.Word(0));
        return GuestGdiObj(CreateDiscardableBitmap(
            dc, (int16_t)a.Word(1), (int16_t)a.Word(2)));
    }
    if (name == "GetBitmapBits" || name == "SetBitmapBits") {
        ApiArgs a({2, 4, 4});
        HBITMAP bmp = (HBITMAP)HostGdiObj(a.Word(0));
        uint16_t sel, off; a.FarPtr(2, sel, off);
        if (!bmp) return 0;
        uint32_t count = std::min<uint32_t>(a.Dword(1), 0x10000);
        std::vector<uint8_t> buf(count);
        LONG r;
        if (name == "SetBitmapBits") {
            for (uint32_t i = 0; i < count; ++i)
                buf[i] = g_mem.Read8(sel, (uint16_t)(off + i));
            r = SetBitmapBits(bmp, count, buf.data());
        } else {
            r = GetBitmapBits(bmp, count, buf.data());
            for (LONG i = 0; i < r; ++i)
                g_mem.Write8(sel, (uint16_t)(off + i), buf[i]);
        }
        return (uint32_t)r;
    }
    // --- 第六輪 GDI：DIB 補強 ---
    if (name == "SetDIBits" || name == "GetDIBits") {
        ApiArgs a({2, 2, 2, 2, 4, 4, 2});
        HDC dc = HostHdc(a.Word(0));
        HBITMAP bmp = (HBITMAP)HostGdiObj(a.Word(1));
        uint16_t bSel, bOff, iSel, iOff;
        a.FarPtr(4, bSel, bOff);
        a.FarPtr(5, iSel, iOff);
        if (!dc || !bmp) return 0;
        int width, height, bitCount, clrUsed;
        auto info = ReadGuestBitmapInfo(iSel, iOff, width, height,
                                        bitCount, clrUsed);
        int lines = a.Word(3);
        uint32_t bytes =
            (uint32_t)DibStride(width, bitCount) * std::max(lines, 0);
        bytes = std::min<uint32_t>(bytes, 0x10000);
        std::vector<uint8_t> bits(bytes);
        int r;
        if (name == "SetDIBits") {
            for (uint32_t i = 0; i < bytes; ++i)
                bits[i] = g_mem.Read8(bSel, (uint16_t)(bOff + i));
            r = SetDIBits(dc, bmp, a.Word(2), lines, bits.data(),
                          (BITMAPINFO*)info.data(), a.Word(6));
        } else {
            r = GetDIBits(dc, bmp, a.Word(2), lines,
                          (bSel || bOff) ? bits.data() : nullptr,
                          (BITMAPINFO*)info.data(), a.Word(6));
            // 回寫 header/色表（guest 可能只查尺寸）
            for (size_t i = 0; i < info.size(); ++i)
                g_mem.Write8(iSel, (uint16_t)(iOff + i), info[i]);
            if (bSel || bOff)
                for (uint32_t i = 0; i < bytes; ++i)
                    g_mem.Write8(bSel, (uint16_t)(bOff + i), bits[i]);
        }
        return r;
    }
    if (name == "CreateDIBSection") {
        // 基本版：宿主 DIBSection + guest bits 段，BitBlt/StretchBlt 時同步
        ApiArgs a({2, 4, 2, 4, 2, 4});
        HDC dc = HostHdc(a.Word(0));
        uint16_t iSel, iOff, pSel, pOff;
        a.FarPtr(1, iSel, iOff);
        a.FarPtr(3, pSel, pOff);
        int width, height, bitCount, clrUsed;
        auto info = ReadGuestBitmapInfo(iSel, iOff, width, height,
                                        bitCount, clrUsed);
        void* hostBits = nullptr;
        HBITMAP bmp = CreateDIBSection(dc, (BITMAPINFO*)info.data(),
                                       a.Word(2), &hostBits, nullptr, 0);
        if (!bmp) return 0;
        uint32_t size = (uint32_t)DibStride(width, bitCount) *
                        (uint32_t)std::abs(height);
        uint16_t guestSel = GuestGlobalAlloc(0, size);
        uint16_t guest = GuestGdiObj(bmp);
        DibSectionInfo di;
        di.hostBmp = bmp;
        di.guestSel = guestSel;
        di.size = std::min<uint32_t>(size, 0x10000);
        di.hostBits = hostBits;
        g_dibSections[guest] = di;
        if (pSel) {
            g_mem.Write16(pSel, pOff, 0);
            g_mem.Write16(pSel, (uint16_t)(pOff + 2), guestSel);
        }
        Logf("[GDI] CreateDIBSection %dx%d bpp=%d guest=%04X bits=%04X:0000\n",
             width, height, bitCount, guest, guestSel);
        return guest;
    }
    // --- 第六輪 KERNEL 補強 ---
    if (name == "GlobalCompact") {
        ApiArgs a({4});
        (void)a;
        return 0x00800000;  // 近似可用全域記憶體（8MB，明標）
    }
    if (name == "GlobalLRUNewest" || name == "GlobalLRUOldest") {
        ApiArgs a({2});
        return a.Word(0);
    }
    if (name == "LocalCompact") {
        ApiArgs a({2});
        (void)a;
        return 0x8000;
    }
    if (name == "Yield") {
        Sleep(0);
        return 0;
    }
    if (name == "SetErrorMode") {
        ApiArgs a({2});
        return SetErrorMode(a.Word(0));
    }
    if (name == "GetNumTasks") { return 1; }
    if (name == "GlobalNotify" || name == "LocalNotify") {
        ApiArgs a({4});
        (void)a;
        return 0;
    }
    if (name == "GlobalPageLock" || name == "GlobalPageUnlock" ||
        name == "GlobalFix" || name == "GlobalUnfix") {
        ApiArgs a({2});
        (void)a;
        return 1;
    }
    if (name == "LocalInit") {
        ApiArgs a({2, 2, 2});  // wSeg, wStart, wEnd
        uint16_t seg = a.Word(0) ? a.Word(0) : g_cpu.DS();
        LocalHeap heap;
        heap.next = (uint16_t)std::max<int>(a.Word(1), 0x10);
        heap.next = (uint16_t)((heap.next + 15) & ~15);
        heap.limit = a.Word(2);
        g_localHeaps[seg] = heap;
        Logf("[MEM] LocalInit seg=%04X start=%04X end=%04X\n",
             seg, a.Word(1), a.Word(2));
        return 1;
    }
    if (name == "lstrcpyn") {
        ApiArgs a({4, 4, 2});
        uint16_t dSel, dOff;
        a.FarPtr(0, dSel, dOff);
        std::string s = a.Str(1);
        if ((int)s.size() > a.Word(2) - 1) s.resize(a.Word(2) - 1);
        WriteGuestStr(dSel, dOff, s, a.Word(2));
        return a.Dword(0);
    }
    if (name == "OutputDebugString") {
        ApiArgs a({4});
        Logf("[GUEST] %s\n", a.Str(0).c_str());
        return 0;
    }
    if (name == "DebugBreak") {
        Logf("[KERNEL] guest DebugBreak\n");
        return 0;
    }
    if (name == "FatalExit") {
        ApiArgs a({2});
        Logf("[KERNEL] guest FatalExit(%d)，停機\n", (int16_t)a.Word(0));
        c.halted = true;
        c.fault = "FatalExit";
        return 0;
    }
    if (name == "FatalAppExit") {
        ApiArgs a({2, 4});
        Logf("[KERNEL] guest FatalAppExit(%u, \"%s\")，停機\n",
             a.Word(0), a.Str(1).c_str());
        c.halted = true;
        c.fault = "FatalAppExit: " + a.Str(1);
        return 0;
    }
    if (name == "hmemcpy") {
        ApiArgs a({4, 4, 4});
        uint16_t dSel, dOff, sSel, sOff;
        a.FarPtr(0, dSel, dOff); a.FarPtr(1, sSel, sOff);
        uint32_t count = a.Dword(2);
        for (uint32_t i = 0; i < count; ++i) {
            uint32_t so = (uint32_t)sOff + i, dof = (uint32_t)dOff + i;
            g_mem.Write8((uint16_t)(dSel + (dof >> 16) * 8),
                         (uint16_t)dof,
                         g_mem.Read8((uint16_t)(sSel + (so >> 16) * 8),
                                     (uint16_t)so));
        }
        return 0;
    }
    if (name == "WinHelp") {  // 說明系統未實作，回 TRUE 不開窗（明標）
        ApiArgs a({2, 4, 2, 4});
        Logf("[USER] WinHelp %s cmd=%u（未實作，回 1）\n",
             a.Str(1).c_str(), a.Word(2));
        return 1;
    }
    if (name == "_wsprintf" || name == "wsprintf") {
        // cdecl varargs：SP+4 buf far ptr, SP+8 fmt far ptr, 之後參數
        // 呼叫端清 stack，paramBytes=0。支援 %d%i%u%x%X%s%c%ld%lu%lx
        // 與寬度/補零/左靠。
        uint16_t ss = c.SS(), sp = c.SP();
        auto rd16 = [&](int o) { return g_mem.Read16(ss, (uint16_t)(sp + o)); };
        uint16_t bufOff = rd16(4), bufSel = rd16(6);
        uint16_t fmtOff = rd16(8), fmtSel = rd16(10);
        std::string fmt = g_mem.ReadStr(fmtSel, fmtOff);
        int argOff = 12;
        std::string out;
        for (size_t i = 0; i < fmt.size(); ++i) {
            if (fmt[i] != '%') { out += fmt[i]; continue; }
            if (i + 1 < fmt.size() && fmt[i + 1] == '%') { out += '%'; ++i; continue; }
            size_t j = i + 1;
            bool left = false, zero = false;
            while (j < fmt.size() && strchr("-+ #0", fmt[j])) {
                if (fmt[j] == '-') left = true;
                if (fmt[j] == '0') zero = true;
                ++j;
            }
            int width = 0;
            while (j < fmt.size() && isdigit((unsigned char)fmt[j]))
                width = width * 10 + (fmt[j++] - '0');
            if (j < fmt.size() && fmt[j] == '.') {
                ++j;
                while (j < fmt.size() && isdigit((unsigned char)fmt[j])) ++j;
            }
            bool isLong = false;
            if (j < fmt.size() && (fmt[j] == 'l' || fmt[j] == 'h')) {
                isLong = fmt[j] == 'l'; ++j;
            }
            if (j >= fmt.size()) break;
            char conv = fmt[j]; i = j;
            std::string piece;
            char tmp[64];
            if (conv == 's') {
                uint16_t o = rd16(argOff), s = rd16(argOff + 2);
                argOff += 4;
                piece = s ? g_mem.ReadStr(s, o) : "(null)";
            } else if (conv == 'c') {
                piece = std::string(1, (char)rd16(argOff));
                argOff += 2;
            } else if (conv == 'd' || conv == 'i') {
                int32_t v = isLong ? (int32_t)(rd16(argOff) |
                            ((uint32_t)rd16(argOff + 2) << 16))
                                   : (int16_t)rd16(argOff);
                argOff += isLong ? 4 : 2;
                snprintf(tmp, sizeof(tmp), "%d", v); piece = tmp;
            } else if (conv == 'u') {
                uint32_t v = isLong ? (rd16(argOff) |
                            ((uint32_t)rd16(argOff + 2) << 16))
                                    : rd16(argOff);
                argOff += isLong ? 4 : 2;
                snprintf(tmp, sizeof(tmp), "%u", v); piece = tmp;
            } else if (conv == 'x' || conv == 'X' || conv == 'p') {
                uint32_t v = isLong || conv == 'p'
                    ? (rd16(argOff) | ((uint32_t)rd16(argOff + 2) << 16))
                    : rd16(argOff);
                argOff += (isLong || conv == 'p') ? 4 : 2;
                snprintf(tmp, sizeof(tmp), conv == 'X' ? "%X" : "%x", v);
                piece = tmp;
            } else {
                piece = std::string("%") + conv;
            }
            if ((int)piece.size() < width) {
                std::string pad(width - piece.size(),
                                zero && !left ? '0' : ' ');
                piece = left ? piece + pad : pad + piece;
            }
            out += piece;
        }
        WriteGuestStr(bufSel, bufOff, out, 1024);
        Logf("[USER] wsprintf \"%s\" -> \"%s\"\n", fmt.c_str(), out.c_str());
        return (uint16_t)out.size();
    }
    if (name == "WinExec") {
        ApiArgs a({4, 2});
        std::string cmd = a.Str(0);
        UINT r = WinExec(cmd.c_str(), a.Word(1));
        Logf("[KERNEL] WinExec \"%s\" -> %u\n", cmd.c_str(), r);
        return r;
    }
    // VB runtime 缺失（VBRUN100/200 THUNRTMAIN）：先以表單渲染
    // 子集開窗（第十二輪）；解析不到表單才跳繁中說明乾淨結束
    if (UpperStr(im.module).rfind("VBRUN", 0) == 0 && im.ordinal == 100) {
        if (RunVbFormSubset(im.module)) {
            c.halted = true;
            c.fault = "VB 表單渲染子集結束";
            return 0;
        }
        std::wstring msg = L"此程式需要 " +
            std::wstring(im.module.begin(), im.module.end()) +
            L".DLL（Visual Basic runtime），目前找不到。\n"
            L"請把自己合法取得的該 DLL 放到程式 exe 同一目錄後再執行。";
        MessageBoxW(nullptr, msg.c_str(), L"Win16 轉換層",
                    MB_OK | MB_ICONEXCLAMATION);
        c.halted = true;
        c.fault = "缺 VB runtime " + im.module;
        return 0;
    }
    // 未實作：記錄並回傳 0（參數大小未知，無法清 stack 時用常見猜測由呼叫端處理）
    Logf("[API] 未實作 %s.%s（ordinal %d），回傳 0\n",
         im.module.c_str(), name.c_str(), im.ordinal);
    c.AX() = 0;
    return 0;
}
std::map<uint16_t, PAINTSTRUCT>* g_paintMapPtr = nullptr;

// API 參數總 byte 數（清 stack 用）；未實作回傳 -1
static int ApiParamBytes(const std::string& name) {
    // 參數總 byte 數（Pascal，callee 清 stack）；第八輪共 1278 支。
    struct ParamEntry { const char* name; int bytes; };
    static const ParamEntry table[] = {
        {"GetVersion", 0}, {"GetModuleHandle", 4}, {"InitTask", 0}, {"WaitEvent", 2}, {"InitApp", 2},
        {"MyAlloc", 6}, {"EntryAddrProc", 4}, {"SetOwner", 4}, {"PatchCodeHandle", 2},
        {"_fpMath", 0}, {"__WinEm87Info", 6}, {"__WinEm87Restore", 6}, {"__WinEm87Save", 6},
        {"SetMessageQueue", 2}, {"MulDiv", 6},
        {"FatalAppExit", 6}, {"WinHelp", 12}, {"_wsprintf", 0},
        {"hmemcpy", 12}, {"MoveToEx", 10}, {"GetCurrentPositionEx", 6},
        {"OpenSound", 0}, {"CloseSound", 0}, {"SetVoiceQueueSize", 4},
        {"SetVoiceNote", 8}, {"SetVoiceAccent", 10},
        {"SetVoiceEnvelope", 6}, {"SetSoundNoise", 4},
        {"SetVoiceSound", 8}, {"StartSound", 0}, {"StopSound", 0},
        {"WaitSoundState", 2}, {"SyncAllVoices", 0},
        {"CountVoiceNotes", 2}, {"GetThresholdEvent", 0},
        {"GetThresholdStatus", 0}, {"SetVoiceThreshold", 4},
        {"DoBeep", 0}, {"SetWindowsHookEx", 10}, {"UnhookWindowsHookEx", 4},
        {"CallNextHookEx", 12},
        {"Ctl3dRegister", 2}, {"Ctl3dAutoSubclass", 2},
        {"Ctl3dUnregister", 2}, {"Ctl3dSubclassDlg", 4},
        {"Ctl3dSubclassDlgEx", 6}, {"Ctl3dSubclassCtl", 2},
        {"Ctl3dCtlColor", 8}, {"Ctl3dCtlColorEx", 12},
        {"Ctl3dGetVer", 0}, {"Ctl3dEnabled", 0}, {"Ctl3dColorChange", 0},
        {"Ctl3dDlgFramePaint", 10},
        {"GetModuleFileName", 8}, {"RegisterClass", 4}, {"CreateWindow", 30}, {"ShowWindow", 4}, 
        {"UpdateWindow", 2}, {"DestroyWindow", 2}, {"SetWindowText", 6}, {"GetClientRect", 6}, 
        {"GetMessage", 10}, {"TranslateMessage", 4}, {"DispatchMessage", 4}, {"PostQuitMessage", 2}, 
        {"PostMessage", 10}, {"SendMessage", 10}, {"DefWindowProc", 10}, {"MessageBox", 12}, 
        {"LoadIcon", 6}, {"LoadCursor", 6}, {"BeginPaint", 6}, {"EndPaint", 6}, 
        {"GetDC", 2}, {"ReleaseDC", 4}, {"TextOut", 12}, {"GetStockObject", 2}, 
        {"GlobalAlloc", 6}, {"GlobalFree", 2}, {"GlobalLock", 2}, {"GlobalUnlock", 2}, 
        {"GlobalSize", 2}, {"GlobalReAlloc", 8}, {"GlobalHandle", 2}, {"GlobalFlags", 2}, 
        {"LocalAlloc", 4}, {"LocalFree", 2}, {"LocalLock", 2}, {"LocalUnlock", 2}, 
        {"LocalSize", 2}, {"LocalReAlloc", 6}, {"LocalHandle", 2}, {"GetFreeSpace", 2}, 
        {"GetWinFlags", 0}, {"GetCurrentTask", 0}, {"lstrlen", 4}, {"lstrcpy", 8}, 
        {"lstrcat", 8}, {"lstrcmp", 8}, {"lstrcmpi", 8}, {"_lopen", 6}, 
        {"_lcreat", 6}, {"OpenFile", 10}, {"_lread", 8}, {"_lwrite", 8}, 
        {"_lclose", 2}, {"_llseek", 8}, {"FindResource", 10}, {"LoadResource", 4}, 
        {"LockResource", 2}, {"FreeResource", 2}, {"SizeofResource", 4}, {"LoadString", 10}, 
        {"LoadMenu", 6}, {"LoadBitmap", 6}, {"CreateMenu", 0}, {"CreatePopupMenu", 0}, 
        {"AppendMenu", 10}, {"InsertMenu", 12}, {"DeleteMenu", 6}, {"RemoveMenu", 6}, 
        {"CheckMenuItem", 6}, {"EnableMenuItem", 6}, {"GetSubMenu", 4}, {"DestroyMenu", 2}, {"ChangeMenu", 12}, 
        {"GetMenu", 2}, {"SetMenu", 4}, {"TrackPopupMenu", 16}, {"DrawMenuBar", 2}, 
        {"DialogBox", 12}, {"DialogBoxParam", 16}, {"CreateDialog", 12}, {"CreateDialogParam", 16},
        {"BWCCDialogBox", 12}, {"BWCCDialogBoxParam", 16},
        {"BWCCCreateDialog", 12}, {"BWCCCreateDialogParam", 16},
        {"BWCCMessageBox", 12}, {"BWCCDefDlgProc", 10},
        {"BWCCDefWindowProc", 10}, {"BWCCDefMDIChildProc", 10},
        {"BWCCGetPattern", 2}, {"BWCCGetVersion", 0},
        {"BWCCMangleDialog", 16}, {"BWCCSpecialLoadDialog", 16}, 
        {"EndDialog", 4}, {"GetDlgItem", 4}, {"SetDlgItemText", 8}, {"GetDlgItemText", 10}, 
        {"SendDlgItemMessage", 12}, {"CheckDlgButton", 6}, {"IsDlgButtonChecked", 4}, {"SetDlgItemInt", 8}, 
        {"GetDlgItemInt", 10}, {"GetWindowText", 8}, {"GetWindowTextLength", 2}, {"EnableWindow", 4}, 
        {"IsWindowEnabled", 2}, {"SetFocus", 2}, {"GetFocus", 0}, {"GetActiveWindow", 0}, 
        {"IsWindow", 2}, {"GetParent", 2}, {"GetDlgCtrlID", 2}, {"InvalidateRect", 8}, 
        {"GetWindowRect", 6}, {"MoveWindow", 12}, {"GetSystemMetrics", 2}, {"SetTimer", 10}, 
        {"KillTimer", 4}, {"ClientToScreen", 6}, {"ScreenToClient", 6}, {"CreatePen", 8}, 
        {"CreateSolidBrush", 4}, {"CreateHatchBrush", 6}, {"DeleteObject", 2}, {"SelectObject", 4}, 
        {"Rectangle", 10}, {"Ellipse", 10}, {"RoundRect", 14}, {"LineTo", 6}, 
        {"MoveTo", 6}, {"Polygon", 8}, {"Polyline", 8}, {"SetTextColor", 6}, 
        {"SetBkColor", 6}, {"GetTextColor", 2}, {"GetBkColor", 2}, {"SetBkMode", 4}, 
        {"GetTextExtent", 8}, {"BitBlt", 20}, {"PatBlt", 14}, {"SetPixel", 10}, 
        {"GetPixel", 6}, {"CreateCompatibleDC", 2}, {"CreateCompatibleBitmap", 6}, {"DeleteDC", 2}, 
        {"GetDeviceCaps", 4}, {"SetROP2", 4}, {"LoadLibrary", 4}, {"FreeLibrary", 2}, 
        {"GetProcAddress", 6}, {"MakeProcInstance", 6}, {"FreeProcInstance", 4}, {"GetTickCount", 0}, 
        {"GetCurrentTime", 0}, {"InitAtomTable", 2}, {"AddAtom", 4}, {"GlobalAddAtom", 4}, 
        {"FindAtom", 4}, {"GlobalFindAtom", 4}, {"DeleteAtom", 2}, {"GlobalDeleteAtom", 2}, 
        {"GetAtomName", 8}, {"GlobalGetAtomName", 8}, {"GetProfileString", 18}, {"WriteProfileString", 12}, 
        {"GetProfileInt", 10}, {"GetPrivateProfileString", 22}, {"WritePrivateProfileString", 16}, {"GetPrivateProfileInt", 14}, 
        {"OpenClipboard", 2}, {"CloseClipboard", 0}, {"EmptyClipboard", 0}, {"SetClipboardData", 4}, 
        {"GetClipboardData", 2}, {"IsClipboardFormatAvailable", 2}, {"CountClipboardFormats", 0}, {"EnumClipboardFormats", 2}, 
        {"RegisterClipboardFormat", 4}, {"GetClipboardOwner", 0}, {"DrawIcon", 8}, {"DestroyIcon", 2}, 
        {"SetCursor", 2}, {"DestroyCursor", 2}, {"DrawText", 14}, {"CreateFont", 30}, 
        {"CreateFontIndirect", 4}, {"GetTextMetrics", 6}, {"GetTextFace", 8}, {"SetMapMode", 4}, 
        {"GetMapMode", 2}, {"GetBkMode", 2}, {"SetTextAlign", 4}, {"GetTextAlign", 2}, 
        {"SetViewportOrg", 6}, {"SetWindowOrg", 6}, {"SetViewportExt", 6}, {"SetWindowExt", 6}, {"SetViewportOrgEx", 10}, {"SetWindowOrgEx", 10}, {"SetWindowExtEx", 10}, {"SetViewportExtEx", 10}, 
        {"GetOpenFileName", 4}, {"GetSaveFileName", 4}, {"ChooseColor", 4}, {"ChooseFont", 4}, 
        {"GetFileTitle", 10}, {"StretchBlt", 24}, {"SetStretchBltMode", 4}, {"GetStretchBltMode", 2}, 
        {"CreateRectRgn", 8}, {"CreateEllipticRgn", 8}, {"CreateRoundRectRgn", 12}, {"CreatePolygonRgn", 8}, 
        {"CombineRgn", 8}, {"SelectClipRgn", 4}, {"GetClipBox", 6}, {"GetRgnBox", 6}, 
        {"PtInRegion", 6}, {"RectInRegion", 6}, {"OffsetRgn", 6}, {"EqualRgn", 4}, 
        {"SetRectRgn", 10}, {"CreatePalette", 4}, {"SelectPalette", 6}, {"RealizePalette", 2}, 
        {"GetPaletteEntries", 10}, {"SetPaletteEntries", 10}, {"AnimatePalette", 10}, {"GetNearestPaletteIndex", 6}, 
        {"GetNearestColor", 6}, {"ResizePalette", 4}, {"CreatePatternBrush", 2}, {"CreateBitmap", 12}, 
        {"CreateBitmapIndirect", 4}, {"CreateDIBitmap", 20}, {"StretchDIBits", 32}, {"SetDIBitsToDevice", 28}, 
        {"GetObject", 8}, {"FloodFill", 10}, {"ExtFloodFill", 12}, {"Arc", 18}, 
        {"Pie", 18}, {"Chord", 18}, {"GetCurrentPosition", 2}, {"GetDCOrg", 2}, {"CreateDC", 16}, 
        {"ResetDC", 6}, {"StartDoc", 6}, {"StartPage", 2}, {"EndPage", 2}, 
        {"EndDoc", 2}, {"AbortDoc", 2}, {"SetAbortProc", 6}, {"Escape", 14}, 
        {"PrintDlg", 4}, {"CommDlgExtendedError", 0}, {"FindText", 4}, {"ReplaceText", 4}, 
        {"GetAsyncKeyState", 2}, {"GetKeyState", 2}, {"GetKeyboardState", 4}, {"SetKeyboardState", 4}, 
        {"GetCursorPos", 4}, {"SetCursorPos", 4}, {"ClipCursor", 4}, {"GetClipCursor", 4}, 
        {"GetWindowLong", 4}, {"SetWindowLong", 8}, {"GetWindowWord", 4}, {"SetWindowWord", 6}, 
        {"EnumWindows", 8}, {"EnumChildWindows", 10}, {"GetWindow", 4}, {"IsWindowVisible", 2}, 
        {"BringWindowToTop", 2}, {"SetForegroundWindow", 2}, {"SetActiveWindow", 2}, {"GetForegroundWindow", 0}, 
        {"GetDesktopWindow", 0}, {"GetCapture", 0}, {"SetCapture", 2}, {"ReleaseCapture", 0}, 
        {"IsIconic", 2}, {"IsZoomed", 2}, {"OpenIcon", 2}, {"CloseWindow", 2}, 
        {"RegisterWindowMessage", 4}, {"DdeInitialize", 16}, {"DdeUninitialize", 2}, {"DdeNameService", 8}, 
        {"DdeConnect", 10}, {"DdeDisconnect", 4}, {"DdeClientTransaction", 26}, {"DdeCreateStringHandle", 8}, 
        {"DdeFreeStringHandle", 4}, {"DdeQueryString", 12}, {"DdeGetLastError", 2}, {"DdeGetData", 16}, 
        {"DdeAccessData", 8}, {"DdeUnaccessData", 4}, {"DdeFreeDataHandle", 4}, {"GetModuleUsage", 2}, 
        {"GetExeVersion", 0}, {"AllocDStoCSAlias", 2}, {"AllocCSToDSAlias", 2}, {"__AHINCR", 0}, 
        {"__AHSHIFT", 0}, {"__WINFLAGS", 0}, {"WINNLSEnableIME", 4},
        {"WINNLSGetEnableStatus", 2}, {"DefHookProc", 12}, {"ShowOwnedPopups", 4},
        {"GetViewportExtEx", 6}, {"GetViewportOrgEx", 6}, {"GetWindowExtEx", 6},
        {"GetWindowOrgEx", 6}, {"SetMetaFileBitsBetter", 2},
        {"GetDOSEnvironment", 0}, {"GetTempFileName", 12}, {"GetTempDrive", 2}, 
        {"GetWindowsDirectory", 6}, {"GetSystemDirectory", 6}, {"GetDriveType", 2}, {"SetScrollPos", 8}, 
        {"GetScrollPos", 4}, {"SetScrollRange", 10}, {"GetScrollRange", 12}, {"ShowScrollBar", 6}, 
        {"EnableScrollBar", 6}, {"ScrollWindow", 14}, {"SetWindowsHook", 6}, {"UnhookWindowsHook", 6}, 
        {"CallNextHook", 12}, {"GetClassInfo", 10}, {"GetClassName", 8}, {"AdjustWindowRect", 10}, 
        {"MapWindowPoints", 10}, {"ChildWindowFromPoint", 6}, {"GetTopWindow", 2}, {"WindowFromPoint", 4}, 
        {"DefFrameProc", 12}, {"DefMDIChildProc", 10}, {"TranslateMDISysAccel", 6}, {"ShellExecute", 20}, 
        {"DragAcceptFiles", 4}, {"DragQueryFile", 10}, {"DragFinish", 2}, {"ExtractIcon", 8}, 
        {"PlaySound", 10}, {"sndPlaySound", 6}, {"timeGetTime", 0}, {"waveOutGetNumDevs", 0}, 
        {"waveOutOpen", 22}, {"waveOutPrepareHeader", 8}, {"waveOutWrite", 8}, {"waveOutUnprepareHeader", 8}, 
        {"waveOutReset", 2}, {"waveOutClose", 2}, {"mciSendString", 12}, {"LoadAccelerators", 6}, 
        {"CreateAcceleratorTable", 6}, {"CopyAcceleratorTable", 8}, {"DestroyAcceleratorTable", 2}, {"TranslateAccelerator", 8}, 
        {"CreateMetaFile", 4}, {"CloseMetaFile", 2}, {"PlayMetaFile", 4}, {"DeleteMetaFile", 2}, 
        {"GetMetaFile", 4}, {"CopyMetaFile", 6}, {"GetMetaFileBits", 2}, {"SetMetaFileBits", 2}, 
        {"PeekMessage", 12}, {"WaitMessage", 0}, {"ReplyMessage", 4}, {"InSendMessage", 0}, 
        {"GetInputState", 0}, {"GetQueueStatus", 2}, {"GetWindowPlacement", 6}, {"SetWindowPlacement", 6}, 
        {"GetMenuState", 6}, {"GetMenuString", 10}, {"GetMenuItemID", 4}, {"GetMenuItemCount", 2}, 
        {"ModifyMenu", 12}, {"SetMenuItemBitmaps", 10}, {"DrawFocusRect", 6}, {"InvertRect", 6}, 
        {"FillRect", 8}, {"FrameRect", 8}, {"DrawIconEx", 18}, {"CreateIcon", 18}, 
        {"CreateCursor", 18}, {"GetIconInfo", 6}, {"CreateCaret", 8}, {"DestroyCaret", 0}, 
        {"ShowCaret", 2}, {"HideCaret", 2}, {"SetCaretPos", 4}, {"GetCaretPos", 4}, 
        {"SetCaretBlinkTime", 2}, {"GetCaretBlinkTime", 0}, {"GetDoubleClickTime", 0}, {"SetDoubleClickTime", 2}, 
        {"SwapMouseButton", 2}, {"GetSysColor", 2}, {"SetSysColors", 10}, {"GetFreeSystemResources", 2},
        {"WNetGetCaps", 2}, {"WNetAddConnection", 12},
        {"WNetCancelConnection", 6}, {"WNetGetConnection", 12},
        {"WNetGetUser", 8}, {"WNetBrowseDialog", 10},
        {"WNetDeviceMode", 2}, {"WNetOpenJob", 14},
        {"WNetCloseJob", 10}, {"WNetAbortJob", 2},
        {"WNetHoldJob", 2}, {"WNetReleaseJob", 2},
        {"WNetCancelJob", 2}, {"WNetSetJobCopies", 4},
        {"WNetWatchQueue", 14}, {"WNetUnwatchQueue", 4},
        {"WNetLockQueueData", 12}, {"WNetUnlockQueueData", 4},
        {"WNetWriteJob", 8}, {"WNetErrorText", 10},
        {"WNetGetError", 8},
        {"mixerGetNumDevs", 0}, {"mixerOpen", 20},
        {"mixerClose", 2}, {"mixerGetDevCaps", 8},
        {"mixerGetLineInfo", 12}, {"mixerGetLineControls", 12},
        {"mixerGetControlDetails", 12},
        {"mixerSetControlDetails", 12}, {"mixerMessage", 12}, 
        {"IsChild", 4}, {"GetLastActivePopup", 2}, {"AnyPopup", 0}, {"MessageBeep", 2}, 
        {"FlashWindow", 4}, {"GetWindowTask", 2}, {"LockWindowUpdate", 2}, {"RedrawWindow", 10}, 
        {"ValidateRect", 6}, {"GetUpdateRect", 8}, {"GetUpdateRgn", 6}, {"ScrollDC", 20}, 
        {"SetRect", 12}, {"SetRectEmpty", 4}, {"IsRectEmpty", 4}, {"CopyRect", 8}, 
        {"EqualRect", 8}, {"InflateRect", 8}, {"OffsetRect", 8}, {"IntersectRect", 12}, 
        {"UnionRect", 12}, {"SubtractRect", 12}, {"PtInRect", 8}, {"CharUpper", 4}, 
        {"CharLower", 4}, {"CharUpperBuff", 6}, {"CharLowerBuff", 6}, {"IsCharAlpha", 2}, 
        {"IsCharAlphaNumeric", 2}, {"IsCharUpper", 2}, {"IsCharLower", 2}, {"ExtTextOut", 22}, 
        {"GetCharWidth", 10}, {"GetTextExtentPoint", 12}, {"SetTextJustification", 6}, {"GetCurrentObject", 4}, 
        {"UnrealizeObject", 2}, {"DPtoLP", 8}, {"LPtoDP", 8}, {"GetViewportExt", 2}, 
        {"GetWindowExt", 2}, {"GetViewportOrg", 2}, {"GetWindowOrg", 2}, {"OffsetViewportOrg", 6}, 
        {"OffsetWindowOrg", 6}, {"ScaleViewportExt", 10}, {"ScaleWindowExt", 10}, {"GetBrushOrg", 2}, 
        {"SetBrushOrg", 6}, {"GetROP2", 2}, {"GetPolyFillMode", 2}, {"SetPolyFillMode", 4}, 
        {"CreatePenIndirect", 4}, {"CreateBrushIndirect", 4}, {"SaveDC", 2}, {"RestoreDC", 4}, 
        {"SetMapperFlags", 6}, {"CreateDiscardableBitmap", 6}, {"GetBitmapBits", 10}, {"SetBitmapBits", 10}, 
        {"SetDIBits", 18}, {"GetDIBits", 18}, {"CreateDIBSection", 18}, {"GlobalCompact", 4}, 
        {"GlobalLRUNewest", 2}, {"GlobalLRUOldest", 2}, {"LocalCompact", 2}, {"Yield", 0}, 
        {"SetErrorMode", 2}, {"GetNumTasks", 0}, {"GlobalNotify", 4}, {"LocalNotify", 4}, 
        {"GlobalPageLock", 2}, {"GlobalPageUnlock", 2}, {"GlobalFix", 2}, {"GlobalUnfix", 2}, 
        {"LocalInit", 6}, {"lstrcpyn", 10}, {"OutputDebugString", 4}, {"DebugBreak", 0}, 
        {"FatalExit", 2}, {"WinExec", 6}, {"GetCurrentPDB", 0}, {"SetHandleCount", 2}, 
        {"AllocSelector", 2}, {"CreateSelector", 2}, {"FreeSelector", 2}, {"PrestoChangoSelector", 4}, 
        {"GetSelectorBase", 2}, {"SetSelectorBase", 6}, {"GetSelectorLimit", 2}, {"SetSelectorLimit", 6}, 
        {"_hread", 10}, {"_hwrite", 10}, {"GetFileAttributes", 4}, {"SetFileAttributes", 6}, 
        {"AnsiUpper", 4}, {"AnsiLower", 4}, {"AnsiUpperBuff", 6}, {"AnsiLowerBuff", 6}, 
        {"AnsiNext", 4}, {"AnsiPrev", 8}, {"AccessResource", 4}, {"AllocResource", 8}, 
        {"SetResourceHandler", 10}, {"LoadModule", 8}, {"FreeModule", 2}, {"DefineHandleTable", 2}, 
        {"LockSegment", 2}, {"UnlockSegment", 2}, {"GlobalDosAlloc", 4}, {"GlobalDosFree", 2}, 
        {"Dos3Call", 0}, {"GetCodeHandle", 4}, {"GetCodeInfo", 8}, {"GetInstanceData", 6}, 
        {"Catch", 4}, {"Throw", 6}, {"GetPrivateProfileSection", 14}, {"GetProfileSection", 10}, 
        {"WritePrivateProfileSection", 12}, {"WriteProfileSection", 8}, {"GetFreeMemInfo", 4}, {"ValidateCodeSegments", 0}, 
        {"ValidateFreeSpaces", 0}, {"DirectedYield", 2}, {"OpenComm", 8}, {"CloseComm", 2}, 
        {"FlushComm", 4}, {"SetCommBreak", 2}, {"ClearCommBreak", 2}, {"ReadComm", 8}, 
        {"WriteComm", 8}, {"GetCommError", 6}, {"SetCommState", 4}, {"GetCommState", 4}, 
        {"BuildCommDCB", 8}, {"EscapeCommFunction", 4}, {"TransmitCommChar", 4}, {"UngetCommChar", 4}, 
        {"EnableCommNotification", 8}, {"SetWindowPos", 14}, {"BeginDeferWindowPos", 2}, {"DeferWindowPos", 16}, 
        {"EndDeferWindowPos", 2}, {"GetNextWindow", 4}, {"CascadeWindows", 14}, {"TileWindows", 14}, 
        {"ArrangeIconicWindows", 2}, {"GetSystemMenu", 4}, {"HiliteMenuItem", 8}, {"PostAppMessage", 10}, 
        {"GetMessagePos", 0}, {"GetMessageTime", 0}, {"GetMessageExtraInfo", 0}, {"EnableHardwareInput", 2}, 
        {"GetKBCodePage", 0}, {"VkKeyScan", 2}, {"MapVirtualKey", 4}, {"ToAscii", 14}, 
        {"GetKeyboardType", 2}, {"OemKeyScan", 2}, {"OemToAnsi", 8}, {"AnsiToOem", 8}, 
        {"OemToAnsiBuff", 10}, {"AnsiToOemBuff", 10}, {"SetClipboardViewer", 2}, {"ChangeClipboardChain", 4}, 
        {"GetClipboardViewer", 0}, {"GetOpenClipboardWindow", 0}, {"GetPriorityClipboardFormat", 6}, {"GetClipboardFormatName", 8}, 
        {"ExcludeUpdateRgn", 4}, {"InvalidateRgn", 6}, {"ValidateRgn", 4}, {"GetWindowDC", 2}, 
        {"WindowFromDC", 2}, {"GetNextDlgTabItem", 6}, {"GetNextDlgGroupItem", 6}, {"MapDialogRect", 6}, 
        {"GetDialogBaseUnits", 0}, {"CreateDialogIndirect", 12}, {"DialogBoxIndirect", 12}, {"CreateDialogIndirectParam", 16}, 
        {"DialogBoxIndirectParam", 16}, {"SystemParametersInfo", 10}, {"ExitWindows", 6}, {"ExitWindowsExec", 8}, 
        {"SetSysModalWindow", 2}, {"GetSysModalWindow", 0}, {"EnumTaskWindows", 10}, {"GetProp", 6}, 
        {"SetProp", 8}, {"RemoveProp", 6}, {"EnumProps", 6}, {"GetClassWord", 4}, 
        {"SetClassWord", 6}, {"GetClassLong", 4}, {"SetClassLong", 8}, {"UnregisterClass", 6}, 
        {"CreateWindowEx", 34}, {"DefDlgProc", 10}, {"CallWindowProc", 14}, {"CheckRadioButton", 8}, 
        {"DlgDirList", 12}, {"DlgDirListComboBox", 12}, {"DlgDirSelect", 8}, {"DlgDirSelectComboBox", 8}, 
        {"IsDialogMessage", 6}, {"GetMenuCheckMarkDimensions", 0}, {"LoadMenuIndirect", 4}, {"ShowCursor", 2}, 
        {"GetCursor", 0}, {"SetParent", 4}, {"FindWindow", 8}, {"wvsprintf", 12}, 
        {"MaskBlt", 26}, {"PlgBlt", 22}, {"SetBitmapDimension", 6}, {"GetBitmapDimension", 6}, 
        {"CreateDIBPatternBrush", 4}, {"EnumObjects", 12}, {"EnumFonts", 14}, {"EnumFontFamilies", 14}, 
        {"GetFontData", 18}, {"CreateScalableFontResource", 14}, {"AddFontResource", 4}, {"RemoveFontResource", 4}, 
        {"GetOutlineTextMetrics", 8}, {"GetCharABCWidths", 10}, {"GetKerningPairs", 8}, {"GetAspectRatioFilter", 2}, 
        {"FillRgn", 6}, {"FrameRgn", 10}, {"InvertRgn", 4}, {"PaintRgn", 4}, 
        {"ExtSelectClipRgn", 6}, {"GetRandomRgn", 6}, {"OffsetClipRgn", 6}, {"IntersectClipRect", 10}, 
        {"ExcludeClipRect", 10}, {"PtVisible", 6}, {"RectVisible", 6}, {"SetMetaRgn", 2}, 
        {"GetClipRgn", 4}, {"CreatePolyPolygonRgn", 12}, {"CreateRectRgnIndirect", 4}, {"CreateEllipticRgnIndirect", 4}, 
        {"LineDDA", 16}, {"PolyPolygon", 12}, {"TabbedTextOut", 20}, {"GetTabbedTextExtent", 14}, 
        {"GrayString", 22}, {"SetTextCharacterExtra", 4}, {"GetTextCharacterExtra", 2}, {"CreateIC", 16}, 
        {"GetSystemPaletteEntries", 10}, {"GetSystemPaletteUse", 2}, {"SetSystemPaletteUse", 4}, {"UpdateColors", 2}, 
        {"GetColorAdjustment", 6}, {"SetColorAdjustment", 6}, {"CreateHalftonePalette", 2}, {"GetDeviceGammaRamp", 6}, 
        {"SetDeviceGammaRamp", 6}, {"waveInGetNumDevs", 0}, {"waveOutGetDevCaps", 8}, {"waveInGetDevCaps", 8}, 
        {"midiOutGetDevCaps", 8}, {"midiInGetDevCaps", 8}, {"auxGetDevCaps", 8}, {"joyGetDevCaps", 8}, 
        {"waveInOpen", 22}, {"waveInClose", 2}, {"waveInStart", 2}, {"waveInStop", 2}, 
        {"waveInReset", 2}, {"waveInPrepareHeader", 8}, {"waveInUnprepareHeader", 8}, {"waveInAddBuffer", 8}, 
        {"waveInGetPosition", 8}, {"waveInGetID", 6}, {"waveOutGetID", 6}, {"midiOutGetID", 6}, 
        {"midiInGetID", 6}, {"waveInMessage", 12}, {"waveOutMessage", 12}, {"midiOutMessage", 12}, 
        {"midiInMessage", 12}, {"auxOutMessage", 12}, {"waveOutGetVolume", 6}, {"waveOutSetVolume", 6}, 
        {"auxGetVolume", 6}, {"auxSetVolume", 6}, {"midiOutGetVolume", 6}, {"midiOutSetVolume", 6}, 
        {"waveOutGetPitch", 6}, {"waveOutSetPitch", 6}, {"waveOutGetPlaybackRate", 6}, {"waveOutSetPlaybackRate", 6}, 
        {"waveOutPause", 2}, {"waveOutRestart", 2}, {"waveOutBreakLoop", 2}, {"waveOutGetPosition", 8}, 
        {"midiOutGetNumDevs", 0}, {"midiInGetNumDevs", 0}, {"auxGetNumDevs", 0}, {"joyGetNumDevs", 0}, 
        {"midiOutOpen", 18}, {"midiInOpen", 18}, {"midiOutClose", 2}, {"midiOutReset", 2}, 
        {"midiInClose", 2}, {"midiInStart", 2}, {"midiInStop", 2}, {"midiInReset", 2}, 
        {"midiOutPrepareHeader", 8}, {"midiOutUnprepareHeader", 8}, {"midiOutLongMsg", 8}, {"midiInPrepareHeader", 8}, 
        {"midiInUnprepareHeader", 8}, {"midiInAddBuffer", 8}, {"midiOutShortMsg", 6}, {"joyGetPos", 6}, 
        {"joyGetThreshold", 6}, {"joySetThreshold", 4}, {"joySetCapture", 8}, {"joyReleaseCapture", 2}, 
        {"mciSendCommand", 12}, {"mciGetDeviceID", 4}, {"mciGetErrorString", 10}, {"mciGetCreatorTask", 2}, 
        {"mciExecute", 4}, {"mmioOpen", 12}, {"mmioClose", 4}, {"mmioRead", 10}, 
        {"mmioWrite", 10}, {"mmioSeek", 8}, {"mmioGetInfo", 8}, {"mmioSetInfo", 8}, 
        {"mmioSetBuffer", 12}, {"mmioFlush", 4}, {"mmioAdvance", 8}, {"mmioDescend", 12}, 
        {"mmioAscend", 8}, {"mmioCreateChunk", 12}, {"mmioRename", 16}, {"mmioStringToFOURCC", 6}, 
        {"mmioInstallIOProc", 12}, {"timeGetDevCaps", 6}, {"timeGetSystemTime", 6}, {"timeBeginPeriod", 2}, 
        {"timeEndPeriod", 2}, {"timeSetEvent", 14}, {"timeKillEvent", 2}, {"ShellAbout", 12}, 
        {"FindExecutable", 12}, {"ExtractAssociatedIcon", 10}, {"RegOpenKey", 10}, {"RegCreateKey", 10}, 
        {"RegCloseKey", 2}, {"RegQueryValue", 14}, {"RegSetValue", 18}, {"RegDeleteKey", 6}, 
        {"RegEnumKey", 14}, {"GetFileVersionInfoSize", 8}, {"GetFileVersionInfo", 16}, {"VerQueryValue", 16}, 
        {"VerLanguageName", 8}, {"VerFindFile", 30}, {"VerInstallFile", 30}, {"LZStart", 0}, 
        {"LZDone", 0}, {"LZInit", 2}, {"LZOpenFile", 10}, {"LZRead", 8}, 
        {"LZSeek", 8}, {"LZCopy", 4}, {"LZClose", 2}, {"GetExpandedName", 8}, 
        {"GetWindowModuleFileName", 8}, {"GetShellWindow", 0}, {"SwitchToThisWindow", 4}, {"LockSetForegroundWindow", 2}, 
        {"AttachThreadInput", 10}, {"GetGUIThreadInfo", 8}, {"TrackMouseEvent", 4}, {"GetScrollInfo", 8}, 
        {"SetScrollInfo", 10}, {"GetMenuDefaultItem", 6}, {"SetMenuDefaultItem", 6}, {"GetMenuItemInfo", 10}, 
        {"SetMenuItemInfo", 10}, {"InsertMenuItem", 10}, {"CheckMenuRadioItem", 10}, {"MenuItemFromPoint", 8}, 
        {"EndMenu", 0}, {"GetMenuContextHelpId", 2}, {"SetMenuContextHelpId", 6}, {"GetWindowThreadProcessId", 6}, 
        {"IsHungAppWindow", 2}, {"ChildWindowFromPointEx", 8}, {"RealChildWindowFromPoint", 6}, {"GetAncestor", 4}, 
        {"GetWindowInfo", 6}, {"BlockInput", 2}, {"GetLastInputInfo", 4}, {"DrawAnimatedRects", 12}, 
        {"SetWindowContextHelpId", 6}, {"GetWindowContextHelpId", 2}, {"GetScrollBarInfo", 10}, {"GetTitleBarInfo", 6}, 
        {"GetMenuBarInfo", 12}, {"GetComboBoxInfo", 6}, {"GetListBoxInfo", 2}, {"GetDCEx", 8}, 
        {"GetObjectType", 2}, {"ExtCreatePen", 16}, {"GetBrushOrgEx", 6}, {"SetBrushOrgEx", 10}, 
        {"CreateFontIndirectEx", 4}, {"GetFontUnicodeRanges", 6}, {"GetGlyphOutline", 22}, {"GetTextCharset", 2}, 
        {"TranslateCharsetInfo", 12}, {"GetCharacterPlacement", 18}, {"PolyTextOut", 8}, {"PolyPolyline", 12}, 
        {"AngleArc", 18}, {"SetArcDirection", 4}, {"GetArcDirection", 2}, {"SetMiterLimit", 10}, 
        {"GetMiterLimit", 6}, {"BeginPath", 2}, {"EndPath", 2}, {"StrokePath", 2}, 
        {"FillPath", 2}, {"StrokeAndFillPath", 2}, {"SelectClipPath", 4}, {"FlattenPath", 2}, 
        {"WidenPath", 2}, {"GetPath", 12}, {"PathToRegion", 2}, {"SetGraphicsMode", 4}, 
        {"GetGraphicsMode", 2}, {"SetWorldTransform", 6}, {"ModifyWorldTransform", 8}, {"CombineTransform", 12}, 
        {"GetWorldTransform", 6}, {"AbortPath", 2}, {"CloseFigure", 2}, {"GetTextExtentExPoint", 22}, 
        {"GetTextExtentPoint32", 12}, {"SetDIBColorTable", 10}, {"GetDIBColorTable", 10}, {"GetTextCharsetInfo", 8}, 
        {"GetFontLanguageInfo", 2}, {"AddFontMemResourceEx", 16}, {"GetVersionEx", 4}, {"GetSystemInfo", 4}, 
        {"GlobalMemoryStatus", 4}, {"GetLogicalDrives", 0}, {"GetLogicalDriveStrings", 6}, {"GetDiskFreeSpace", 20}, 
        {"GetVolumeInformation", 28}, {"SetCurrentDirectory", 4}, {"GetCurrentDirectory", 6}, {"CreateDirectory", 8}, 
        {"RemoveDirectory", 4}, {"DeleteFile", 4}, {"MoveFile", 8}, {"CopyFile", 10}, 
        {"FindFirstFile", 8}, {"FindNextFile", 6}, {"FindClose", 2}, {"GetFileSize", 6}, 
        {"SetFilePointer", 12}, {"ReadFile", 18}, {"WriteFile", 18}, {"CreateFile", 26}, 
        {"CloseHandle", 2}, {"GetStdHandle", 4}, {"AllocConsole", 0}, {"GetConsoleTitle", 6}, 
        {"SetConsoleTitle", 4}, {"QueryPerformanceCounter", 4}, {"QueryPerformanceFrequency", 4}, {"GetLocalTime", 4}, 
        {"GetSystemTime", 4}, {"SystemTimeToFileTime", 8}, {"FileTimeToSystemTime", 8}, {"CompareFileTime", 8}, 
        {"GetFileTime", 14}, {"SetFileTime", 14}, {"DosDateTimeToFileTime", 8}, {"FileTimeToDosDateTime", 12}, 
        {"GetTimeZoneInformation", 4}, {"Sleep", 4}, {"WaitForSingleObject", 6}, {"CreateEvent", 12}, 
        {"SetEvent", 2}, {"ResetEvent", 2}, {"PulseEvent", 2}, {"CreateMutex", 10}, 
        {"ReleaseMutex", 2}, {"CreateSemaphore", 16}, {"ReleaseSemaphore", 10}, {"InitializeCriticalSection", 4}, 
        {"EnterCriticalSection", 4}, {"LeaveCriticalSection", 4}, {"DeleteCriticalSection", 4}, {"TlsAlloc", 0}, 
        {"TlsFree", 4}, {"TlsGetValue", 4}, {"TlsSetValue", 8}, {"GetCurrentProcessId", 0}, 
        {"GetCurrentThreadId", 0}, {"GetCurrentProcess", 0}, {"GetCurrentThread", 0}, {"ExitProcess", 4}, 
        {"TerminateProcess", 6}, {"GetExitCodeProcess", 6}, {"OpenProcess", 10}, {"GetCommandLine", 0}, 
        {"GetEnvironmentStrings", 0}, {"FreeEnvironmentStrings", 4}, {"GetEnvironmentVariable", 10}, {"SetEnvironmentVariable", 8}, 
        {"ExpandEnvironmentStrings", 10}, {"GetStartupInfo", 4}, {"FormatMessage", 26}, {"HeapCreate", 12}, 
        {"HeapDestroy", 2}, {"HeapAlloc", 10}, {"HeapFree", 10}, {"HeapReAlloc", 14}, 
        {"HeapSize", 10}, {"VirtualAlloc", 16}, {"VirtualFree", 12}, {"VirtualProtect", 16}, 
        {"VirtualQuery", 12}, {"IsBadReadPtr", 6}, {"IsBadWritePtr", 6}, {"IsBadStringPtr", 6}, 
        {"IsBadCodePtr", 4}, {"SetLastError", 4}, {"GetLastError", 0}, {"GetFileInformationByHandle", 6}, 
        {"SetEndOfFile", 2}, {"FlushFileBuffers", 2}, {"LockFile", 18}, {"UnlockFile", 18}, 
        {"GetShortPathName", 10}, {"GetLongPathName", 10}, {"SearchPath", 22}, {"GetFullPathName", 14}, 
        {"CreatePipe", 14}, {"DuplicateHandle", 20}, {"GetHandleInformation", 6}, {"SetHandleInformation", 6}, 
        {"WaitForMultipleObjects", 12}, {"MsgWaitForMultipleObjects", 14}, {"GetThreadPriority", 2}, {"SetThreadPriority", 4}, 
        {"SuspendThread", 2}, {"ResumeThread", 2}, {"GetProcessVersion", 4}, {"GetSystemDefaultLangID", 0}, 
        {"GetUserDefaultLangID", 0}, {"GetACP", 0}, {"GetOEMCP", 0}, {"IsDBCSLeadByte", 2}, 
        {"GetCPInfo", 6}, {"MultiByteToWideChar", 18}, {"WideCharToMultiByte", 26}, {"LCMapString", 20}, 
        {"GetStringTypeA", 18}, {"CompareString", 20}, {"GetLocaleInfo", 14}, {"SetLocaleInfo", 12}, 
        {"GetDateFormat", 22}, {"GetTimeFormat", 22}, {"GetNumberFormat", 22}, {"GetCurrencyFormat", 22}, 
        {"EnumSystemLocales", 8}, {"EnumCalendarInfo", 16}, {"IsValidLocale", 8}, {"GetCalendarInfo", 22}, 
        {"SetCalendarInfo", 16}, {"GetTempPath", 6}, {"GetSystemWindowsDirectory", 6}, {"GetSystemDirectoryA", 6}, 
        {"GetWindowsDirectoryA", 6}, {"Beep", 8}, {"GetDiskFreeSpaceEx", 16}, {"MoveFileEx", 12}, 
        {"CreateHardLink", 12}, {"GetFileAttributesEx", 12}, {"SetFileAttributesA", 8}, {"GetFileAttributesA", 4}, 
        {"FindFirstFileA", 8}, {"CreateFileA", 26}, {"DeleteFileA", 4}, {"CopyFileA", 10}, 
        {"MoveFileA", 8}, {"CreateDirectoryA", 8}, {"RemoveDirectoryA", 4}, {"SetCurrentDirectoryA", 4}, 
        {"GetCurrentDirectoryA", 6}, {"CreateProcess", 38}, {"CreateThread", 24}, {"ExitThread", 4}, 
        {"FreeConsole", 0}, {"AttachConsole", 4}, {"OleBuildVersion", 0}, {"OleInitialize", 4}, 
        {"OleUninitialize", 0}, {"OleQueryCreateFromData", 4}, {"OleQueryLinkFromData", 4}, {"OleSetClipboard", 4}, 
        {"OleGetClipboard", 4}, {"OleFlushClipboard", 0}, {"OleIsCurrentClipboard", 4}, {"OleTranslateAccelerator", 12}, 
        {"IsAccelerator", 12}, {"OleSetContainedObject", 6}, {"OleNoteObjectVisible", 6}, {"OleDuplicateData", 6}, 
        {"OleGetIconOfFile", 6}, {"OleGetIconOfClass", 10}, {"GetClassFile", 8}, {"OleRegGetUserType", 10}, 
        {"OleRegGetMiscStatus", 12}, {"ReadClassStg", 8}, {"WriteClassStg", 8}, {"ReadClassStm", 8}, 
        {"WriteClassStm", 8}, {"CreateDataAdviseHolder", 4}, {"CreateOleAdviseHolder", 4}, {"OleCreateMenuDescriptor", 6}, 
        {"OleSetMenuDescriptor", 10}, {"OleDestroyMenuDescriptor", 2}, {"RegisterDragDrop", 6}, {"RevokeDragDrop", 2}, 
        {"OleRun", 4}, {"OleIsRunning", 4}, {"OleLockRunning", 8}, {"ReleaseStgMedium", 4}, 
        {"CreateStreamOnHGlobal", 8}, {"GetHGlobalFromStream", 8}, {"CreateILockBytesOnHGlobal", 8}, {"GetHGlobalFromILockBytes", 8}, 
        {"OleGetAutoConvert", 8}, {"OleSetAutoConvert", 8}, {"GetConvertStg", 8}, {"SetConvertStg", 8}, 
        {"OleDoAutoConvert", 8}, {"WriteFmtUserTypeStg", 10}, {"ReadFmtUserTypeStg", 12}, {"WriteOleStg", 20}, 
        {"ReadOleStg", 20}, {"SetDocumentBitStg", 6}, {"GetDocumentBitStg", 4}, {"OleConvertIStorageToOLESTREAM", 8}, 
        {"OleConvertOLESTREAMToIStorage", 8}, {"OleConvertIStorageToOLESTREAMEx", 28}, {"OleConvertOLESTREAMToIStorageEx", 28}, {"BindMoniker", 16}, 
        {"MkParseDisplayName", 16}, {"CreateBindCtx", 8}, {"CreateItemMoniker", 12}, {"CreateFileMoniker", 8}, 
        {"CreateGenericComposite", 12}, {"CreateAntiMoniker", 4}, {"CreatePointerMoniker", 8}, {"MonikerRelativePathTo", 14}, 
        {"MonikerCommonPrefixWith", 12}, {"GetRunningObjectTable", 8}, {"OleGetMalloc", 8}, {"ReadStringStream", 8}, 
        {"WriteStringStream", 8}, {"OpenOrCreateStream", 12}, {"OleMetafilePictFromIconAndLabel", 12}, {"OleCreateStaticFromData", 32}, 
        {"OleCreateDefaultHandler", 16}, {"OleCreateEmbeddingHelper", 20}, {"CreateDataCache", 20}, {"OleRegEnumFormatEtc", 12}, 
        {"OleRegEnumVerbs", 8}, {"OleGetEnumFormatEtc", 12}, {"OleCreateFromFile", 32}, {"OleCreateLinkToFile", 32}, 
        {"OleCreate", 32}, {"OleCreateLink", 32}, {"OleCreateFromData", 32}, {"OleCreateLinkFromData", 32}, 
        {"OleLoad", 16}, {"OleSave", 10}, {"OleDraw", 14}, {"DoDragDrop", 16}, 
        {"OleSaveToStream", 8}, {"OleLoadFromStream", 12}, {"CoBuildVersion", 0}, {"CoInitialize", 4}, 
        {"CoUninitialize", 0}, {"CoGetMalloc", 8}, {"CoCreateGuid", 4}, {"StringFromGUID2", 10}, 
        {"CLSIDFromString", 8}, {"IIDFromString", 8}, {"StringFromCLSID", 8}, {"CLSIDFromProgID", 8}, 
        {"ProgIDFromCLSID", 8}, {"IsEqualGUID", 8}, {"CoFileTimeToDosDateTime", 12}, {"CoDosDateTimeToFileTime", 8}, 
        {"CoGetCurrentProcess", 0}, {"CoIsOle1Class", 4}, {"CoGetTreatAsClass", 8}, {"CoTreatAsClass", 8}, 
        {"CoLockObjectExternal", 8}, {"CoRegisterMessageFilter", 8}, {"CoIsHandlerConnected", 4}, {"CoDisconnectObject", 8}, 
        {"CoFreeUnusedLibraries", 0}, {"CoLoadLibrary", 6}, {"CoFreeLibrary", 2}, {"CoFreeAllLibraries", 0}, 
        {"IsValidPtrIn", 6}, {"IsValidPtrOut", 6}, {"IsValidInterface", 4}, {"IsValidIid", 4}, 
        {"ResultFromScode", 4}, {"GetScode", 4}, {"CoFileTimeNow", 4}, {"GUIDFromString", 8}, 
        {"CoCreateStandardMalloc", 8}, {"CoGetStandardMarshal", 24}, {"CoMarshalInterface", 24}, {"CoUnmarshalInterface", 12}, 
        {"CoReleaseMarshalData", 4}, {"CoRegisterClassObject", 20}, {"CoRevokeClassObject", 4}, {"CoGetClassObject", 20}, 
        {"CoCreateInstance", 20}, {"StgCreateDocfile", 14}, {"StgCreateDocfileOnILockBytes", 14}, {"StgOpenStorage", 22}, 
        {"StgOpenStorageOnILockBytes", 22}, {"StgIsStorageFile", 4}, {"StgIsStorageILockBytes", 4}, {"StgSetTimes", 16}, 
        {"OleQueryClientVersion", 0}, {"OleIsDcMeta", 2}, {"OleQueryCreateFromClip", 0}, {"OleQueryLinkFromClip", 0}, 
        {"OleRegisterClientDoc", 16}, {"OleRevokeClientDoc", 4}, {"OleRenameClientDoc", 8}, {"OleRevertClientDoc", 4}, 
        {"OleSavedClientDoc", 4}, {"OleLockServer", 6}, {"OleUnlockServer", 4}, {"OleDelete", 4}, 
        {"OleClone", 20}, {"OleCopyFromLink", 20}, {"OleEqual", 8}, {"OleCreateLinkFromClip", 20}, 
        {"OleCreateFromClip", 20}, {"OleCopyToClipboard", 4}, {"OleQueryType", 8}, {"OleSetHostNames", 12}, 
        {"OleSetTargetDevice", 8}, {"OleSetBounds", 8}, {"OleQueryBounds", 8}, {"OleQueryOpen", 4}, 
        {"OleActivate", 16}, {"OleUpdate", 4}, {"OleReconnect", 4}, {"OleGetLinkUpdateOptions", 8}, 
        {"OleSetLinkUpdateOptions", 6}, {"OleEnumFormats", 6}, {"OleClose", 4}, {"OleGetData", 10}, 
        {"OleSetData", 8}, {"OleQueryProtocol", 8}, {"OleQueryOutOfDate", 4}, {"OleObjectConvert", 16}, 
        {"OleCreateFromTemplate", 20}, {"OleQueryReleaseStatus", 4}, {"OleQueryReleaseError", 4}, {"OleQueryReleaseMethod", 4}, 
        {"OleRelease", 4}, {"OleRename", 8}, {"OleEnumObjects", 6}, {"OleQueryName", 8}, 
        {"OleSetColorScheme", 8}, {"OleRequestData", 6}, {"OleQuerySize", 8}, {"OleExecute", 8}, 
        {"OleCreateInvisible", 22}, {"OleRegisterServer", 16}, {"OleRevokeServer", 4}, {"OleBlockServer", 4}, 
        {"OleUnblockServer", 4}, {"OleRegisterServerDoc", 16}, {"OleRevokeServerDoc", 4}, {"OleRenameServerDoc", 8}, 
        {"OleRevertServerDoc", 4}, {"OleSavedServerDoc", 4}, {"OleRevokeObject", 4}, {"OleQueryServerVersion", 0}, 
        {"accept", 10}, {"bind", 8}, {"closesocket", 2}, {"connect", 8}, 
        {"getpeername", 10}, {"getsockname", 10}, {"getsockopt", 14}, {"htonl", 4}, 
        {"htons", 2}, {"inet_addr", 4}, {"inet_ntoa", 4}, {"ioctlsocket", 10}, 
        {"listen", 4}, {"ntohl", 4}, {"ntohs", 2}, {"recv", 10}, 
        {"recvfrom", 18}, {"select", 18}, {"send", 10}, {"sendto", 16}, 
        {"setsockopt", 12}, {"shutdown", 4}, {"socket", 6}, {"gethostbyaddr", 8}, 
        {"gethostbyname", 4}, {"getprotobyname", 4}, {"getprotobynumber", 2}, {"getservbyname", 8}, 
        {"getservbyport", 6}, {"gethostname", 6}, {"WSAGetLastError", 0}, {"WSASetLastError", 2}, 
        {"WSAIsBlocking", 0}, {"WSAStartup", 6}, {"WSACleanup", 0}, {"__WSAFDIsSet", 6}, 
        {"WSACancelBlockingCall", 0}, {"WSAUnhookBlockingHook", 0}, {"WSAAsyncSelect", 10}, {"WSAAsyncGetHostByAddr", 18}, 
        {"WSAAsyncGetHostByName", 14}, {"WSAAsyncGetProtoByNumber", 12}, {"WSAAsyncGetProtoByName", 14}, {"WSAAsyncGetServByPort", 16}, 
        {"WSAAsyncGetServByName", 18}, {"WSACancelAsyncRequest", 2}, {"WSASetBlockingHook", 4}, {"TimerCount", 4}, 
        {"MemoryRead", 14}, {"MemoryWrite", 14}, {"GlobalHandleToSel", 2}, {"TaskGetCSIP", 10}, 
        {"GlobalFirst", 6}, {"GlobalNext", 6}, {"GlobalInfo", 6}, {"GlobalEntryHandle", 6}, 
        {"GlobalEntryModule", 8}, {"LocalInfo", 6}, {"LocalFirst", 6}, {"LocalNext", 6}, 
        {"ModuleFirst", 4}, {"ModuleNext", 4}, {"ModuleFindName", 8}, {"ModuleFindHandle", 6}, 
        {"TaskFirst", 4}, {"TaskNext", 4}, {"TaskFindHandle", 6}, {"StackTraceFirst", 6}, 
        {"StackTraceCSIPFirst", 10}, {"StackTraceNext", 4}, {"ClassFirst", 4}, {"ClassNext", 4}, 
        {"SystemHeapInfo", 4}, {"MemManInfo", 4}, {"NotifyRegister", 8}, {"NotifyUnRegister", 2}, 
        {"InterruptRegister", 6}, {"InterruptUnRegister", 2}, {"TerminateApp", 4}, {"TaskSetCSIP", 6}, 
        {"TaskSwitch", 4}, {"ToolHelpHook", 4}, 
    };
    for (const auto& e : table)
        if (name == e.name) return e.bytes;
    return 0;
}

// 單步執行（含 thunk 攔截）；回傳 false 表示結束（sentinel/停機）
bool StepWithThunk() {
    Cpu& c = g_cpu;
    if (c.halted) return false;
    if (c.CS() == SEL_SENTINEL) return false;
    if (c.CS() == SEL_THUNK) {
        auto it = g_thunkMap.find(c.ip);
        if (it == g_thunkMap.end()) {
            c.Fault("未知 thunk", c.ip, 0);
            return false;
        }
        int moduleKey = it->second.first;
        const NeModule& owner = moduleKey < 0 ? g_ne : *g_dlls[moduleKey];
        const Import& im = owner.imports[it->second.second];
        std::string name = im.name;
        if (name.empty() && im.ordinal >= 0)
            name = OrdinalName(im.module, im.ordinal);
        uint32_t ret = DispatchApi(im);
        // 分派後重讀 return 位址（Throw 會改寫 stack 跳回 Catch 點）
        uint16_t retIp = g_mem.Read16(c.SS(), c.SP());
        uint16_t retCs = g_mem.Read16(c.SS(), (uint16_t)(c.SP() + 2));
        c.AX() = ret & 0xFFFF;
        c.DX() = ret >> 16;
        int paramBytes = ApiParamBytes(name);
        if (paramBytes < 0) paramBytes = 0;  // 未實作：無法清 stack，記錄於上
        c.SP() += 4 + paramBytes;
        c.CS() = retCs;
        c.ip = retIp;
        return !c.halted;
    }
    CpuStep(c);
    return !c.halted;
}

// ---------------------------------------------------------------------------
// 自我測試：CPU 指令子集
// ---------------------------------------------------------------------------
static int SelfTest() {
    int fails = 0;
    auto check = [&](bool cond, const char* what) {
        printf("[SELFTEST] %s: %s\n", what, cond ? "PASS" : "FAIL");
        if (!cond) ++fails;
    };
    // 在 segment 0x2000 放一小段程式
    g_mem.Set(0x2000, 0x1000);
    g_mem.Set(0x3000, 0x1000);  // stack
    g_mem.Set(0x4000, 0x1000);  // data
    auto put = [&](int off, std::vector<uint8_t> bytes) {
        for (size_t i = 0; i < bytes.size(); ++i)
            g_mem.Write8(0x2000, off + i, bytes[i]);
    };
    // mov ax, 5 ; mov bx, 7 ; add ax, bx ; cmp ax, 12 ; jne fail
    // push ax ; pop cx ; shl cx, 1 ; mov [0x100], cx (DS) ; retf
    put(0, {0xB8, 5, 0, 0xBB, 7, 0, 0x01, 0xD8, 0x3D, 12, 0,
            0x75, 0x0B, 0x50, 0x59, 0xD1, 0xE1, 0x89, 0x0E, 0x00, 0x01,
            0xCB, 0xB8, 0xFF, 0xFF, 0xCB});
    Cpu& c = g_cpu;
    c = Cpu{};
    c.CS() = 0x2000; c.ip = 0; c.DS() = 0x4000;
    c.SS() = 0x3000; c.SP() = 0x0FFE;
    c.Push16(SEL_SENTINEL); c.Push16(0);
    long guard = 0;
    while (!c.halted && c.CS() != SEL_SENTINEL && ++guard < 10000)
        StepWithThunk();
    check(c.AX() == 12, "mov/add/cmp/jne");
    check(c.CX() == 24, "push/pop/shl");
    check(g_mem.Read16(0x4000, 0x100) == 24, "mov [mem], reg");
    check(!c.halted, "retf to sentinel");

    // string ops: rep movsb
    const char* src = "Win16";
    for (int i = 0; i < 5; ++i) g_mem.Write8(0x4000, 0x200 + i, src[i]);
    put(0x40, {0xBE, 0x00, 0x02,        // mov si, 0x200
               0xBF, 0x00, 0x03,        // mov di, 0x300
               0xB9, 5, 0,              // mov cx, 5
               0xF3, 0xA4,              // rep movsb
               0xCB});                  // retf
    c = Cpu{};
    c.CS() = 0x2000; c.ip = 0x40; c.DS() = 0x4000; c.ES() = 0x4000;
    c.SS() = 0x3000; c.SP() = 0x0FFE;
    c.Push16(SEL_SENTINEL); c.Push16(0);
    guard = 0;
    while (!c.halted && c.CS() != SEL_SENTINEL && ++guard < 10000)
        StepWithThunk();
    check(g_mem.ReadStr(0x4000, 0x300, 5) == "Win16", "rep movsb");

    // 未實作 opcode 應停機記錄
    put(0x60, {0x0F, 0x0B});  // UD2
    c = Cpu{};
    c.CS() = 0x2000; c.ip = 0x60; c.SS() = 0x3000; c.SP() = 0x0FFE;
    StepWithThunk();
    check(c.halted && !c.fault.empty(), "unimplemented opcode halts with record");

    // --- 第二輪：記憶體管理 ---
    {
        uint16_t h = GuestGlobalAlloc(0, 64);
        check(h != 0, "GlobalAlloc");
        g_mem.Write8(h, 0, 'W');
        g_mem.Write8(h, 1, '1');
        check(g_mem.Read8(h, 0) == 'W' && g_mem.Read8(h, 1) == '1',
              "GlobalAlloc guest read/write");
        check(g_globalBlocks[h].size == 64, "GlobalSize record");
        g_globalBlocks.erase(h);
        g_mem.Free(h);
        g_cpu.DS() = 0x4000;
        g_ne.autoDataSeg = 0;
        uint16_t lh = GuestLocalAlloc(0, 32);
        check(lh != 0, "LocalAlloc");
        g_mem.Write8(0x4000, lh, 'L');
        check(g_mem.Read8(0x4000, lh) == 'L', "LocalAlloc guest read/write");
    }
    // --- 第二輪：資源表解析 ---
    {
        std::vector<uint8_t> d;
        auto put16 = [&](uint16_t v) {
            d.push_back(v & 0xFF); d.push_back(v >> 8);
        };
        put16(0);              // shift
        put16(0x8006); put16(1); put16(0); put16(0);  // RT_STRING, count 1
        // resource entry: offset, length, flags, id, reserved
        size_t entryPos = d.size();
        put16(0); put16(4); put16(0x1030); put16(0x8002); put16(0); put16(0);
        put16(0);              // 終止
        size_t dataOff = d.size();
        d[entryPos] = dataOff & 0xFF;
        d[entryPos + 1] = dataOff >> 8;
        d.insert(d.end(), {3, 'a', 'b', 'c'});
        g_ne.resources.clear();
        ParseResources(g_ne, d, 0, 0, (uint16_t)dataOff);
        const NeResource* r = FindRes(6, 2);
        check(r && r->data.size() == 4 && r->data[1] == 'a',
              "resource table parse");
    }
    // --- 第二輪：選單範本解析 ---
    {
        std::vector<uint8_t> d = {0, 0, 0, 0};
        auto item = [&](uint16_t flags, uint16_t id, const char* text) {
            d.push_back(flags & 0xFF); d.push_back(flags >> 8);
            if (!(flags & MF_POPUP)) {
                d.push_back(id & 0xFF); d.push_back(id >> 8);
            }
            while (*text) d.push_back(*text++);
            d.push_back(0);
        };
        item(MF_POPUP, 0, "File");
        item(0, 201, "Open");
        item(MF_END, 203, "Exit");
        item(MF_POPUP | MF_END, 0, "Help");
        item(MF_END, 202, "About");
        uint16_t menu = ParseMenuTemplate(d);
        check(menu && g_menus[menu].items.size() == 2,
              "menu template top level");
        GuestMenuItem* found = FindMenuItemRec(menu, 202);
        check(found && found->text == L"About", "menu template submenu item");
    }
    // --- 第二輪：控制項訊息 ---
    {
        HWND parent = CreateWindowExW(0, L"STATIC", L"selftest",
                                      WS_POPUP, 0, 0, 300, 200, nullptr,
                                      nullptr, g_inst, nullptr);
        check(parent != nullptr, "control parent window");
        HWND list = CreateGuestControl(L"LISTBOX", L"",
                                       WS_BORDER | LBS_NOTIFY,
                                       0, 0, 150, 80, parent, 104);
        HWND edit = CreateGuestControl(L"EDIT", L"", WS_BORDER,
                                       0, 90, 150, 24, parent, 102);
        check(list && edit, "create listbox/edit controls");
        const char* itemText = "ItemOne";
        for (int i = 0; itemText[i]; ++i)
            g_mem.Write8(0x4000, 0x500 + i, itemText[i]);
        g_mem.Write8(0x4000, 0x500 + 7, 0);
        GuestSendMessage(list, 0x401, 0, (0x4000u << 16) | 0x500);  // Win16 LB_ADDSTRING
        uint32_t count = GuestSendMessage(list, 0x40C, 0, 0);  // Win16 LB_GETCOUNT=WM_USER+12
        check(count == 1, "LB_ADDSTRING/LB_GETCOUNT");
        GuestSendMessage(edit, WM_SETTEXT, 0, (0x4000u << 16) | 0x500);
        g_mem.Write8(0x4000, 0x600, 0);
        GuestSendMessage(edit, WM_GETTEXT, 32, (0x4000u << 16) | 0x600);
        check(g_mem.ReadStr(0x4000, 0x600) == "ItemOne",
              "EDIT WM_SETTEXT/WM_GETTEXT");
        check(GetDlgItem(parent, 104) == list, "GetDlgItem");
        DestroyWindow(parent);
    }


    // --- 第三輪：atom ---
    {
        uint16_t a1 = GuestAddAtom("Win16LayerAtom");
        uint16_t a2 = GuestFindAtom("win16layeratom");
        check(a1 != 0 && a1 == a2, "AddAtom/FindAtom");
        check(g_atoms.count(a1) && g_atoms[a1].name == "Win16LayerAtom",
              "GetAtomName data");
    }
    // --- 第三輪：INI profile（宿主檔案往返）---
    {
        std::string big5ok = "\xC5\xAA\xBC\x67 OK";  // 「讀寫 OK」Big5
        IniSetString("win16layer_selftest.ini", "Win16Layer", "TestV3",
                     big5ok, false);
        std::string value;
        IniGetString("win16layer_selftest.ini", "Win16Layer", "TestV3",
                     "(none)", value);
        check(value == big5ok, "INI profile write/read (Big5)");
        check(!IniGetString("win16layer_selftest.ini", "Win16Layer",
                            "Missing", "", value),
              "INI profile int default");
    }
    // --- 第三輪：剪貼簿 CF_TEXT 往返 ---
    {
        bool ok = false;
        if (OpenClipboard(nullptr)) {
            EmptyClipboard();
            const wchar_t* text = L"ClipOK";
            HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE,
                                     (wcslen(text) + 1) * sizeof(wchar_t));
            wchar_t* dst = (wchar_t*)GlobalLock(hg);
            memcpy(dst, text, (wcslen(text) + 1) * sizeof(wchar_t));
            GlobalUnlock(hg);
            ok = SetClipboardData(CF_UNICODETEXT, hg) != nullptr;
            HANDLE got = GetClipboardData(CF_UNICODETEXT);
            if (got) {
                const wchar_t* src = (const wchar_t*)GlobalLock(got);
                ok = ok && src && std::wstring(src) == L"ClipOK";
                GlobalUnlock(got);
            } else ok = false;
            ok = ok && IsClipboardFormatAvailable(CF_UNICODETEXT);
            CloseClipboard();
        }
        check(ok, "clipboard CF_TEXT roundtrip");
    }
    // --- 第三輪：guest DLL 載入與匯出呼叫 ---
    {
        // 搜尋 TESTDLL.DLL：exe 目錄、目前目錄、dist/
        wchar_t exePathW[MAX_PATH] = {};
        GetModuleFileNameW(nullptr, exePathW, MAX_PATH);
        std::string exePath = FromWide(exePathW);
        size_t slash = exePath.find_last_of("\\/");
        std::string exeDir = slash == std::string::npos
                                 ? "" : exePath.substr(0, slash + 1);
        g_ne.path = exeDir + "test16v3.exe";  // DLL 搜尋基準
        std::string err;
        NeModule* dll = LoadGuestDll("TESTDLL.DLL", err);
        if (!dll) dll = LoadGuestDll("dist/TESTDLL.DLL", err);
        check(dll != nullptr, "LoadLibrary guest DLL");
        if (dll) {
            auto it = dll->exportsByName.find("ADDNUMBERS");
            check(it != dll->exportsByName.end(), "DLL export by name");
            if (it != dll->exportsByName.end()) {
                uint32_t r = CallGuestDS((uint16_t)(it->second >> 16),
                                         (uint16_t)it->second, {20, 22},
                                         dll->DataSel());
                check((r & 0xFFFF) == 42, "DLL AddNumbers(20,22)=42");
            }
            check(dll->exportsByOrdinal.count(3) == 1,
                  "DLL export by ordinal");
            check(dll->entryCalled, "DLL LibEntry called");
        }
    }
    // --- 第三輪：圖示 DIB 建立 ---
    {
        // 最小 32x32 4bpp 圖示 DIB（全白 XOR、全不透明 mask）
        std::vector<uint8_t> dib;
        auto put32 = [&](uint32_t v) {
            for (int i = 0; i < 4; ++i) dib.push_back((v >> (i * 8)) & 0xFF);
        };
        auto put16 = [&](uint16_t v) {
            dib.push_back(v & 0xFF); dib.push_back(v >> 8);
        };
        put32(40); put32(32); put32(64); put16(1); put16(4);
        put32(0); put32(0); put32(0); put32(0); put32(16); put32(0);
        for (int i = 0; i < 16; ++i) put32(0x00FFFFFF);
        dib.insert(dib.end(), 16 * 32, 0xFF);  // XOR
        dib.insert(dib.end(), 4 * 32, 0x00);   // AND mask
        HICON icon = IconFromDib(dib, false, 0, 0);
        check(icon != nullptr, "IconFromDib creates HICON");
        if (icon) DestroyIcon(icon);
    }

    // --- 第四輪：region / StretchBlt ---
    {
        HDC screen = GetDC(nullptr);
        HDC memDc = CreateCompatibleDC(screen);
        HBITMAP bmp = CreateCompatibleBitmap(screen, 16, 16);
        HGDIOBJ oldBmp = SelectObject(memDc, bmp);
        HBRUSH red = CreateSolidBrush(RGB(255, 0, 0));
        RECT all{0, 0, 16, 16};
        FillRect(memDc, &all, red);
        HDC dstDc = CreateCompatibleDC(screen);
        HBITMAP dstBmp = CreateCompatibleBitmap(screen, 32, 32);
        HGDIOBJ oldDst = SelectObject(dstDc, dstBmp);
        BOOL stretched = StretchBlt(dstDc, 0, 0, 32, 32, memDc, 0, 0, 16, 16,
                                    SRCCOPY);
        COLORREF px = GetPixel(dstDc, 20, 20);
        check(stretched && px == RGB(255, 0, 0), "StretchBlt pixel");
        HRGN r1 = CreateRectRgn(0, 0, 20, 20);
        HRGN r2 = CreateRectRgn(10, 10, 30, 30);
        HRGN both = CreateRectRgn(0, 0, 1, 1);
        int combine = CombineRgn(both, r1, r2, RGN_AND);
        check(combine == SIMPLEREGION && PtInRegion(both, 15, 15) &&
                  !PtInRegion(both, 5, 5),
              "CombineRgn/PtInRegion");
        SelectClipRgn(dstDc, both);
        RECT clip{};
        int clipType = GetClipBox(dstDc, &clip);
        check(clipType == SIMPLEREGION && clip.left == 10 && clip.top == 10 &&
                  clip.right == 20 && clip.bottom == 20,
              "SelectClipRgn/GetClipBox");
        SelectClipRgn(dstDc, nullptr);
        DeleteObject(r1); DeleteObject(r2); DeleteObject(both);
        DeleteObject(red);
        SelectObject(memDc, oldBmp); SelectObject(dstDc, oldDst);
        DeleteObject(bmp); DeleteObject(dstBmp);
        DeleteDC(memDc); DeleteDC(dstDc);
        ReleaseDC(nullptr, screen);
    }
    // --- 第四輪：計時器回呼 + 鍵盤/滑鼠訊息格式 ---
    {
        // guest 程序：記錄 msg/wParam/lParam 到 DS:0x700..，計數 DS:0x710++
        // push bp; mov bp,sp; mov ax,[bp+12]; mov [0x700],ax;
        // mov ax,[bp+10]; mov [0x702],ax; mov ax,[bp+6]; mov [0x704],ax;
        // mov ax,[bp+8]; mov [0x706],ax; inc word [0x710];
        // xor ax,ax; pop bp; retf 10
        put(0x80, {0x55, 0x89, 0xE5,
                   0x8B, 0x46, 12, 0xA3, 0x00, 0x07,
                   0x8B, 0x46, 10, 0xA3, 0x02, 0x07,
                   0x8B, 0x46, 6, 0xA3, 0x04, 0x07,
                   0x8B, 0x46, 8, 0xA3, 0x06, 0x07,
                   0xFF, 0x06, 0x10, 0x07,
                   0x31, 0xC0, 0x5D, 0xCA, 10, 0});
        g_mem.Write16(0x4000, 0x710, 0);
        g_cpu.DS() = 0x4000;
        // 直接回呼驗證訊息格式（WM_KEYDOWN VK_RETURN, lParam 掃描碼）
        CallGuest(0x2000, 0x80,
                  {0x1234, (uint16_t)WM_KEYDOWN, VK_RETURN, 0x001C, 0x0001});
        check(g_mem.Read16(0x4000, 0x700) == WM_KEYDOWN &&
                  g_mem.Read16(0x4000, 0x702) == VK_RETURN &&
                  g_mem.Read16(0x4000, 0x704) == 0x0001 &&
                  g_mem.Read16(0x4000, 0x706) == 0x001C,
              "keyboard message format (msg/wParam/lParam)");
        // HostWndProc 轉送：建立宿主視窗掛 guest 程序，SendMessage 滑鼠訊息
        static bool selfClassReg = false;
        if (!selfClassReg) {
            WNDCLASSW wc{};
            wc.lpfnWndProc = HostWndProc;
            wc.hInstance = g_inst;
            wc.lpszClassName = L"Win16SelfTest";
            RegisterClassW(&wc);
            selfClassReg = true;
        }
        HWND hwnd = CreateWindowExW(0, L"Win16SelfTest", L"selftest",
                                    WS_POPUP, 0, 0, 200, 120, nullptr,
                                    nullptr, g_inst, nullptr);
        GuestClass gc;
        gc.wndProcSel = 0x2000;
        gc.wndProcOff = 0x80;
        gc.name = L"Win16SelfTest";
        g_windowClass[hwnd] = &gc;
        g_mem.Write16(0x4000, 0x710, 0);
        SendMessageW(hwnd, WM_MOUSEMOVE, MK_LBUTTON, MAKELONG(33, 44));
        check(g_mem.Read16(0x4000, 0x700) == WM_MOUSEMOVE &&
                  g_mem.Read16(0x4000, 0x702) == MK_LBUTTON &&
                  g_mem.Read16(0x4000, 0x704) == 33 &&
                  g_mem.Read16(0x4000, 0x706) == 44,
              "mouse message forward (coords/MK flags)");
        SendMessageW(hwnd, WM_CHAR, 'A', 0x001E0001);
        check(g_mem.Read16(0x4000, 0x700) == WM_CHAR &&
                  g_mem.Read16(0x4000, 0x702) == 'A',
              "WM_CHAR forward");
        // 計時器回呼：host timer 100ms，pump 訊息等回呼計數增加
        UINT_PTR hostId = g_nextTimerId++;
        g_guestTimers[hostId] = {0x2000, 0x80, hwnd, 7};
        g_mem.Write16(0x4000, 0x710, 0);
        UINT_PTR timer = SetTimer(hwnd, hostId, 100, HostTimerProc);
        check(timer != 0, "SetTimer with TimerProc");
        DWORD start = GetTickCount();
        MSG msg{};
        while (GetTickCount() - start < 3000 &&
               g_mem.Read16(0x4000, 0x710) == 0) {
            while (PeekMessageW(&msg, nullptr, 0, 0, PM_REMOVE)) {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
            Sleep(10);
        }
        KillTimer(hwnd, hostId);
        g_guestTimers.erase(hostId);
        check(g_mem.Read16(0x4000, 0x710) > 0 &&
                  g_mem.Read16(0x4000, 0x700) == WM_TIMER &&
                  g_mem.Read16(0x4000, 0x702) == 7,
              "TimerProc callback into guest");
        g_windowClass.erase(hwnd);
        DestroyWindow(hwnd);
    }
    // --- 第四輪：DDE loopback / FindReplace 結構 / 列印呼叫鏈 ---
    {
        g_ddeServices[UpperStr("Win16LayerSvc")] = true;
        uint32_t conv = GuestDdeConnect("Win16LayerSvc", "TestTopic");
        check(conv != 0, "DDE connect (loopback)");
        check(g_ddeConvs.count(conv) &&
                  g_ddeConvs[conv].lastData == "DDE-OK",
              "DDE transaction data");
        g_ddeConvs.erase(conv);
        // FINDREPLACE16 結構解析
        const char* findText = "FindMe";
        for (int i = 0; findText[i]; ++i)
            g_mem.Write8(0x4000, (uint16_t)(0x800 + i), findText[i]);
        g_mem.Write8(0x4000, 0x800 + 6, 0);
        uint16_t frOff = 0x900;
        for (int i = 0; i < 40; ++i) g_mem.Write8(0x4000, frOff + i, 0);
        g_mem.Write32(0x4000, frOff, 40);
        g_mem.Write32(0x4000, frOff + 8, FR_DOWN | FR_FINDNEXT);
        g_mem.Write16(0x4000, frOff + 12, 0x800);
        g_mem.Write16(0x4000, frOff + 14, 0x4000);
        HWND owner = nullptr;
        DWORD flags = 0;
        std::string find, replace;
        bool parsed = ParseFindReplace16(0x4000, frOff, owner, flags,
                                         find, replace);
        check(parsed && find == "FindMe" && (flags & FR_FINDNEXT),
              "FINDREPLACE16 parse");
        // 列印模擬 DC 呼叫鏈
        HDC screen = GetDC(nullptr);
        HDC memDc = CreateCompatibleDC(screen);
        ReleaseDC(nullptr, screen);
        uint16_t guestDc = GuestHdc(memDc);
        g_dcPrinterSim[guestDc] = true;
        int job = GuestStartDoc(guestDc, "SelfTestDoc");
        int page = GuestPrintPageOp(guestDc, "StartPage");
        int endPage = GuestPrintPageOp(guestDc, "EndPage");
        int endDoc = GuestPrintPageOp(guestDc, "EndDoc");
        check(job > 0 && page > 0 && endPage > 0 && endDoc > 0,
              "print chain StartDoc/StartPage/EndPage/EndDoc (simulated)");
        g_dcPrinterSim.erase(guestDc);
        g_hdcMap.erase(guestDc);
        DeleteDC(memDc);
    }

    // --- 第五輪：386 CPU 擴充 ---
    {
        // mov eax,12345678h; add eax,11111111h; mov ebx,eax; shr ebx,4
        // movzx ecx,bl; mov al,80h; movsx edx,al; mov [814h],edx
        // bt eax,3; setc byte [800h]; push imm32 DEADBEEFh; pop esi
        // imul edi,esi,2; mov [810h],eax; mov [818h],ecx
        // mov ebx,820h; mov byte [ebx],5Ah (67h)
        // mov esi,830h; mov ecx,4; mov byte [esi+ecx*2],A5h (67h SIB)
        // mov ecx,3; xor edx,edx; L: inc edx; loop L (67h ECX)
        // bswap esi; retf
        put(0x100, {
            0x66, 0xB8, 0x78, 0x56, 0x34, 0x12,
            0x66, 0x05, 0x11, 0x11, 0x11, 0x11,
            0x66, 0xA3, 0x10, 0x08,              // mov [810h],eax
            0x66, 0x89, 0xC3,
            0x66, 0xC1, 0xEB, 0x04,
            0x0F, 0xB6, 0xCB,
            0x66, 0x89, 0x0E, 0x18, 0x08,        // mov [818h],ecx
            0x66, 0x0F, 0xBA, 0xE0, 0x03,        // bt eax,3
            0x0F, 0x92, 0x06, 0x00, 0x08,        // setc [800h]
            0xB0, 0x80,
            0x66, 0x0F, 0xBE, 0xD0,  // movsx edx,al
            0x66, 0x89, 0x16, 0x14, 0x08,
            0x66, 0x68, 0xEF, 0xBE, 0xAD, 0xDE,  // push imm32
            0x66, 0x5E,                          // pop esi
            0x66, 0x69, 0xFE, 0x02, 0x00, 0x00, 0x00,  // imul edi,esi,2
            0x66, 0xBB, 0x20, 0x08, 0x00, 0x00,  // mov ebx,820h
            0x67, 0xC6, 0x03, 0x5A,              // mov byte [ebx],5Ah
            0x66, 0xBE, 0x30, 0x08, 0x00, 0x00,  // mov esi,830h
            0x66, 0xB9, 0x04, 0x00, 0x00, 0x00,  // mov ecx,4
            0x67, 0xC6, 0x04, 0x4E, 0xA5,        // mov [esi+ecx*2],A5h
            0x66, 0xB9, 0x03, 0x00, 0x00, 0x00,  // mov ecx,3
            0x66, 0x31, 0xD2,                    // xor edx,edx
            0x66, 0x42,                          // L: inc edx
            0x67, 0xE2, 0xFB,                    // loop L
            0x0F, 0xCE,                          // bswap esi
            0xCB});                              // retf
        c = Cpu{};
        c.CS() = 0x2000; c.ip = 0x100; c.DS() = 0x4000; c.ES() = 0x4000;
        c.SS() = 0x3000; c.SP() = 0x0FFE;
        c.Push16(SEL_SENTINEL); c.Push16(0);
        guard = 0;
        while (!c.halted && c.CS() != SEL_SENTINEL && ++guard < 10000)
            StepWithThunk();
        check(!c.halted && g_mem.Read32(0x4000, 0x810) == 0x23456789,
              "386 mov/add eax imm32 (66h)");
        check(g_mem.Read32(0x4000, 0x810) == 0x23456789 &&
                  g_mem.Read32(0x4000, 0x814) == 0xFFFFFF80 &&
                  g_mem.Read32(0x4000, 0x818) == 0x78,
              "386 movzx/movsx + dword store");
        check(g_mem.Read8(0x4000, 0x800) == 1, "386 bt/setcc");
        check(c.GetR32(7) == 0xBD5B7DDE, "386 push imm32/imul imm");
        check(g_mem.Read8(0x4000, 0x820) == 0x5A &&
                  g_mem.Read8(0x4000, 0x838) == 0xA5,
              "386 67h addressing + SIB");
        check(c.GetR32(2) == 3 && c.GetR32(6) == 0x30080000,
              "386 loop ECX (67h)");
        // SHLD/SHRD 與 Jcc rel32
        put(0x180, {
            0x66, 0xB8, 0x00, 0x00, 0x00, 0x80,  // mov eax,80000000h
            0x66, 0xBB, 0x00, 0x00, 0x00, 0xF0,  // mov ebx,F0000000h
            0x66, 0x0F, 0xA4, 0xD8, 0x04,        // shld eax,ebx,4
            0x66, 0x0F, 0xAC, 0xC3, 0x04,        // shrd ebx,eax,4
            0x66, 0x83, 0xF8, 0x00,              // cmp eax,0
            0x0F, 0x85, 0x03, 0x00,              // jne +3 (rel16)
            0xB8, 0xFF, 0xFF,                    // mov ax,FFFFh (應跳過)
            0xCB});
        c = Cpu{};
        c.CS() = 0x2000; c.ip = 0x180; c.DS() = 0x4000;
        c.SS() = 0x3000; c.SP() = 0x0FFE;
        c.Push16(SEL_SENTINEL); c.Push16(0);
        guard = 0;
        while (!c.halted && c.CS() != SEL_SENTINEL && ++guard < 10000)
            StepWithThunk();
        check(!c.halted && c.GetR32(0) == 0x0000000F &&
                  c.GetR32(3) == 0xFF000000,
              "386 shld/shrd + jcc rel16");
    }
    // --- 第五輪：alias selector / AH 常數 ---
    {
        uint16_t sel = GuestGlobalAlloc(0, 64);
        g_mem.Write8(sel, 0, 'A');
        uint16_t alias = g_mem.Alias(sel);
        bool ok = alias && g_mem.Read8(alias, 0) == 'A';
        g_mem.Write8(alias, 1, 'B');
        ok = ok && g_mem.Read8(sel, 1) == 'B';
        check(ok, "AllocDStoCSAlias shared memory");
        g_globalBlocks.erase(sel);
        g_mem.Free(sel); g_mem.Free(alias);
    }
    // --- 第五輪：捲軸 / MDI / hook / SHELL / MM（經 DispatchApi）---
    {
        // 以假 stack 呼叫 DispatchApi（Pascal push 順序 words）
        auto callApi = [&](const char* module, const char* name,
                           std::vector<uint16_t> pushed) -> uint32_t {
            Import im;
            im.module = module;
            im.name = name;
            Cpu saved = g_cpu;
            g_cpu = Cpu{};
            g_cpu.SS() = 0x3000;
            g_cpu.SP() = 0x0E00;
            g_cpu.DS() = 0x4000;
            g_mem.Write16(0x3000, 0x0E00, 0);            // ret IP
            g_mem.Write16(0x3000, 0x0E02, SEL_SENTINEL);  // ret CS
            int n = (int)pushed.size();
            for (int i = 0; i < n; ++i)
                g_mem.Write16(0x3000,
                              (uint16_t)(0x0E04 + (n - 1 - i) * 2),
                              pushed[i]);
            uint32_t r = DispatchApi(im);
            g_cpu = saved;
            return r;
        };
        HWND frame = CreateWindowExW(0, L"STATIC", L"v5frame",
                                     WS_POPUP | WS_VSCROLL | WS_HSCROLL,
                                     0, 0, 640, 440, nullptr, nullptr,
                                     g_inst, nullptr);
        uint16_t guestFrame = GuestHwnd(frame);
        callApi("USER", "SetScrollRange", {guestFrame, SB_VERT, 0, 100, 1});
        uint32_t prev = callApi("USER", "SetScrollPos",
                                {guestFrame, SB_VERT, 42, 1});
        uint32_t pos = callApi("USER", "GetScrollPos",
                               {guestFrame, SB_VERT});
        check(prev == 0 && pos == 42, "scroll SetScrollRange/Pos/GetPos");
        // MDI client 建立（CreateWindow MDICLIENT）
        const char* mdiCls = "MDICLIENT";
        for (int i = 0; mdiCls[i]; ++i)
            g_mem.Write8(0x4000, (uint16_t)(0xA00 + i), mdiCls[i]);
        g_mem.Write8(0x4000, 0xA00 + 9, 0);
        g_mem.Write16(0x4000, 0xA20, 0);        // ccs.hWindowMenu
        g_mem.Write16(0x4000, 0xA22, 0xFF00);   // ccs.idFirstChild
        uint32_t guestClient = callApi(
            "USER", "CreateWindow",
            {0x4000, 0xA00,          // class far ptr
             0, 0,                   // title NULL
             0x5330, 0x0000,         // style dword（高,低 push 順序）
             0, 0, 620, 400,         // x y w h
             guestFrame, 0, FAKE_HINSTANCE,
             0x4000, 0xA20});        // lParam far ptr
        HWND client = HostHwnd((uint16_t)guestClient);
        check(client && g_mdiClients.count(client),
              "MDI MDICLIENT create");
        // WM_MDICREATE 兩個子視窗（STATIC 類別）
        const char* docCls = "STATIC";
        const char* docTitle = "Doc";
        for (int i = 0; docCls[i]; ++i)
            g_mem.Write8(0x4000, (uint16_t)(0xA40 + i), docCls[i]);
        g_mem.Write8(0x4000, 0xA40 + 6, 0);
        for (int i = 0; docTitle[i]; ++i)
            g_mem.Write8(0x4000, (uint16_t)(0xA60 + i), docTitle[i]);
        g_mem.Write8(0x4000, 0xA60 + 3, 0);
        auto mdiCreate = [&]() -> uint32_t {
            uint16_t base = 0xA80;  // MDICREATESTRUCT16
            for (int i = 0; i < 28; ++i) g_mem.Write8(0x4000, base + i, 0);
            g_mem.Write16(0x4000, base, 0xA40);
            g_mem.Write16(0x4000, base + 2, 0x4000);
            g_mem.Write16(0x4000, base + 4, 0xA60);
            g_mem.Write16(0x4000, base + 6, 0x4000);
            g_mem.Write16(0x4000, base + 10, (uint16_t)-32768);
            g_mem.Write16(0x4000, base + 12, (uint16_t)-32768);
            g_mem.Write16(0x4000, base + 14, (uint16_t)-32768);
            g_mem.Write16(0x4000, base + 16, (uint16_t)-32768);
            return GuestSendMessage(client, WM_MDICREATE, 0,
                                    (0x4000u << 16) | base);
        };
        uint32_t doc1 = mdiCreate();
        uint32_t doc2 = mdiCreate();
        check(doc1 && doc2 && doc1 != doc2 &&
                  g_mdiClients[client].children.size() == 2 &&
                  g_mdiClients[client].active == HostHwnd((uint16_t)doc2),
              "MDI WM_MDICREATE x2 + active");
        check(GetWindow(HostHwnd((uint16_t)doc2), GW_HWNDFIRST) ==
                  HostHwnd((uint16_t)doc2),
              "MDI active child on top");
        GuestSendMessage(client, WM_MDICASCADE, 0, 0);
        GuestSendMessage(client, WM_MDIACTIVATE, (uint16_t)doc1, 0);
        check(g_mdiClients[client].active == HostHwnd((uint16_t)doc1),
              "MDI cascade/activate");
        // DefFrameProc Window 選單命令啟用第二個子視窗
        callApi("USER", "DefFrameProc",
                {guestFrame, (uint16_t)guestClient, WM_COMMAND,
                 0xFF01, 0, 0});
        check(g_mdiClients[client].active == HostHwnd((uint16_t)doc2),
              "MDI DefFrameProc window menu command");
        GuestSendMessage(client, WM_MDIDESTROY, (uint16_t)doc2, 0);
        check(g_mdiClients[client].children.size() == 1 &&
                  g_mdiClients[client].active == HostHwnd((uint16_t)doc1),
              "MDI WM_MDIDESTROY");
        // hook：WH_KEYBOARD 回呼 guest 程序（0x2000:0x80 計數器）
        g_mem.Write16(0x4000, 0x710, 0);
        g_cpu.DS() = 0x4000;
        uint32_t hookId = callApi("USER", "SetWindowsHook",
                                  {WH_KEYBOARD, 0x2000, 0x80});
        check(hookId != 0, "SetWindowsHook WH_KEYBOARD");
        ShowWindow(frame, SW_SHOW);
        SetForegroundWindow(frame);
        SetFocus(frame);
        Sleep(200);
        keybd_event('A', 0x1E, 0, 0);
        keybd_event('A', 0x1E, KEYEVENTF_KEYUP, 0);
        DWORD start = GetTickCount();
        MSG msg{};
        while (GetTickCount() - start < 3000 &&
               g_mem.Read16(0x4000, 0x710) == 0) {
            while (PeekMessageW(&msg, nullptr, 0, 0, PM_REMOVE)) {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
            Sleep(10);
        }
        check(g_mem.Read16(0x4000, 0x710) > 0,
              "WH_KEYBOARD hook callback into guest");
        uint32_t unhooked = callApi("USER", "UnhookWindowsHook",
                                    {WH_KEYBOARD, 0x2000, 0x80});
        check(unhooked == 1 && g_hooks.empty(), "UnhookWindowsHook");
        // SHELL：DragQueryFile / ShellExecute 不存在檔案
        uint16_t dropId = g_nextDropId++;
        g_dropFiles[dropId] = {L"C:\\test\\a.txt", L"C:\\test\\b.txt"};
        uint32_t dropCount = callApi("SHELL", "DragQueryFile",
                                     {dropId, 0xFFFF, 0, 0, 0});
        callApi("SHELL", "DragQueryFile", {dropId, 1, 0x4000, 0xB00, 64});
        check(dropCount == 2 &&
                  g_mem.ReadStr(0x4000, 0xB00) == "C:\\test\\b.txt",
              "DragQueryFile count/name");
        callApi("SHELL", "DragFinish", {dropId});
        const char* noFile = "win16layer_nonexist_v5.txt";
        const char* openOp = "open";
        for (int i = 0; noFile[i]; ++i)
            g_mem.Write8(0x4000, (uint16_t)(0xB40 + i), noFile[i]);
        g_mem.Write8(0x4000, 0xB40 + 26, 0);
        for (int i = 0; openOp[i]; ++i)
            g_mem.Write8(0x4000, (uint16_t)(0xB80 + i), openOp[i]);
        g_mem.Write8(0x4000, 0xB80 + 4, 0);
        uint32_t shellRet = callApi(
            "SHELL", "ShellExecute",
            {0, 0x4000, 0xB80, 0x4000, 0xB40, 0, 0, 0, 0, 1});
        check(shellRet <= 32, "ShellExecute missing file returns error");
        // MM / KERNEL 雜項
        uint32_t tick = callApi("MMSYSTEM", "timeGetTime", {});
        check(tick > 0, "timeGetTime");
        callApi("KERNEL", "GetWindowsDirectory", {0x4000, 0xBA0, 64});
        check(!g_mem.ReadStr(0x4000, 0xBA0).empty(),
              "GetWindowsDirectory");
        uint32_t ah = callApi("KERNEL", "__AHINCR", {});
        check(ah == 8, "__AHINCR constant");
        // 第十二輪 PBRUSH 靜態分析補齊
        check(callApi("KERNEL", "__WINFLAGS", {}) == 0x0C25,
              "__WINFLAGS constant");
        check(OrdinalName("KERNEL", 178) == "__WINFLAGS" &&
              OrdinalName("WINNLS", 16) == "WINNLSEnableIME",
              "PBRUSH ordinals");
        check(callApi("WINNLS", "WINNLSEnableIME", {0x100, 0}) == 1 &&
              callApi("WINNLS", "WINNLSGetEnableStatus", {0x100}) == 0,
              "WINNLS IME stub");
        DestroyWindow(frame);
    }

    // --- 第六輪：FPU x87 ---
    {
        auto runCode = [&](int off, std::vector<uint8_t> bytes) {
            put(off, bytes);
            c = Cpu{};
            c.CS() = 0x2000; c.ip = (uint16_t)off; c.DS() = 0x4000;
            c.ES() = 0x4000;
            c.SS() = 0x3000; c.SP() = 0x0FFE;
            c.Push16(SEL_SENTINEL); c.Push16(0);
            long g = 0;
            while (!c.halted && c.CS() != SEL_SENTINEL && ++g < 10000)
                StepWithThunk();
            return !c.halted;
        };
        // 資料：r=10（word）、1.5f、2.25f、-7、144、pi tbyte、1.9f、cw
        g_mem.Write16(0x4000, 0xC00, 10);
        float f15 = 1.5f, f225 = 2.25f, f19 = 1.9f;
        uint32_t bits;
        memcpy(&bits, &f15, 4); g_mem.Write32(0x4000, 0xC04, bits);
        memcpy(&bits, &f225, 4); g_mem.Write32(0x4000, 0xC08, bits);
        memcpy(&bits, &f19, 4); g_mem.Write32(0x4000, 0xC0C, bits);
        g_mem.Write16(0x4000, 0xC10, (uint16_t)-7);
        g_mem.Write16(0x4000, 0xC12, 144);
        const uint8_t piTbyte[10] = {0x35, 0xC2, 0x68, 0x21, 0xA2,
                                     0xDA, 0x0F, 0xC9, 0x00, 0x40};
        for (int i = 0; i < 10; ++i) g_mem.Write8(0x4000, 0xC20 + i, piTbyte[i]);
        g_mem.Write16(0x4000, 0xC30, 0x0C7F);  // RC=trunc
        // 圓面積：finit; fldpi; fild word [0xC00]; fmul st,st; fmulp st(1); fistp dword [0xC40]
        bool ok = runCode(0x200, {
            0xDB, 0xE3,                    // finit
            0xD9, 0xEB,                    // fldpi
            0xDF, 0x06, 0x00, 0x0C,        // fild word [0xC00]
            0xD8, 0xC8,                    // fmul st, st(0)
            0xDE, 0xC9,                    // fmulp st(1), st
            0xDB, 0x1E, 0x40, 0x0C,        // fistp dword [0xC40]
            0xCB});
        check(ok && (int32_t)g_mem.Read32(0x4000, 0xC40) == 314,
              "FPU fldpi/fild/fmul/fistp circle area=314");
        // fld m32 + faddp + fstp m64 = 3.75
        ok = runCode(0x220, {
            0xDB, 0xE3,
            0xD9, 0x06, 0x04, 0x0C,        // fld dword [1.5f]
            0xD9, 0x06, 0x08, 0x0C,        // fld dword [2.25f]
            0xDE, 0xC1,                    // faddp st(1), st
            0xDD, 0x1E, 0x48, 0x0C,        // fstp qword [0xC48]
            0xCB});
        check(ok && FpuReadDouble(0x4000, 0xC48) == 3.75,
              "FPU fld m32/faddp/fstp m64=3.75");
        // fabs/fchs/fistp word；fsqrt；fld tbyte
        ok = runCode(0x240, {
            0xDB, 0xE3,
            0xDF, 0x06, 0x10, 0x0C,        // fild word [-7]
            0xD9, 0xE1,                    // fabs
            0xD9, 0xE0,                    // fchs
            0xDF, 0x1E, 0x50, 0x0C,        // fistp word [0xC50]
            0xDF, 0x06, 0x12, 0x0C,        // fild word [144]
            0xD9, 0xFA,                    // fsqrt
            0xDF, 0x1E, 0x52, 0x0C,        // fistp word [0xC52]
            0xDB, 0x2E, 0x20, 0x0C,        // fld tbyte [pi]
            0xDB, 0x1E, 0x54, 0x0C,        // fistp dword [0xC54]
            0xCB});
        check(ok && (int16_t)g_mem.Read16(0x4000, 0xC50) == -7 &&
                  (int16_t)g_mem.Read16(0x4000, 0xC52) == 12 &&
                  (int32_t)g_mem.Read32(0x4000, 0xC54) == 3,
              "FPU fabs/fchs/fsqrt/fld tbyte");
        // fcompp + fnstsw；fucomi + setc；fldcw trunc
        ok = runCode(0x270, {
            0xDB, 0xE3,
            0xD9, 0xEB, 0xD9, 0xEB,        // fldpi; fldpi
            0xDE, 0xD9,                    // fcompp
            0xDD, 0x3E, 0x58, 0x0C,        // fnstsw word [0xC58]
            0xD9, 0xE8,                    // fld1
            0xD9, 0xEE,                    // fldz
            0xDB, 0xE9,                    // fucomi st, st(1)（0<1, CF=1）
            0x0F, 0x92, 0x06, 0x5A, 0x0C,  // setc byte [0xC5A]
            0xD9, 0x2E, 0x30, 0x0C,        // fldcw [0xC30]（trunc）
            0xD9, 0x06, 0x0C, 0x0C,        // fld dword [1.9f]
            0xDF, 0x1E, 0x5C, 0x0C,        // fistp word [0xC5C]
            0xCB});
        check(ok && (g_mem.Read16(0x4000, 0xC58) & 0x4000) != 0 &&
                  g_mem.Read8(0x4000, 0xC5A) == 1 &&
                  (int16_t)g_mem.Read16(0x4000, 0xC5C) == 1,
              "FPU fcompp/fnstsw/fucomi/fldcw trunc");
        // fxch + fsubr：fild 3; fild 10; fxch; fsub st,st(1) => 3-10=-7
        g_mem.Write16(0x4000, 0xC60, 3);
        g_mem.Write16(0x4000, 0xC62, 10);
        ok = runCode(0x2C0, {
            0xDB, 0xE3,
            0xDF, 0x06, 0x60, 0x0C,        // fild word [3]
            0xDF, 0x06, 0x62, 0x0C,        // fild word [10]
            0xD9, 0xC9,                    // fxch st(1)
            0xD8, 0xE1,                    // fsub st, st(1)
            0xDF, 0x1E, 0x64, 0x0C,        // fistp word [0xC64]
            0xCB});
        check(ok && (int16_t)g_mem.Read16(0x4000, 0xC64) == -7,
              "FPU fxch/fsub");
    }
    // --- 第六輪：快捷鍵 / 中繼檔 / 批次 API（經 DispatchApi）---
    {
        auto callApi = [&](const char* module, const char* name,
                           std::vector<uint16_t> pushed) -> uint32_t {
            Import im;
            im.module = module;
            im.name = name;
            Cpu saved = g_cpu;
            g_cpu = Cpu{};
            g_cpu.SS() = 0x3000;
            g_cpu.SP() = 0x0E00;
            g_cpu.DS() = 0x4000;
            g_mem.Write16(0x3000, 0x0E00, 0);
            g_mem.Write16(0x3000, 0x0E02, SEL_SENTINEL);
            int n = (int)pushed.size();
            for (int i = 0; i < n; ++i)
                g_mem.Write16(0x3000,
                              (uint16_t)(0x0E04 + (n - 1 - i) * 2),
                              pushed[i]);
            uint32_t r = DispatchApi(im);
            g_cpu = saved;
            return r;
        };
        // 快捷鍵解析與比對
        const uint8_t accelBytes[] = {
            0x09, 'O', 0, 201, 0,        // FVIRTKEY|FCONTROL, 'O', 201
            0x81, 0x70, 0, 202, 0,       // FVIRTKEY|FLAST, F1, 202
        };
        auto entries = ParseAccelerators(accelBytes, sizeof(accelBytes), 0);
        uint16_t cmd = 0;
        bool m1 = AccelMatch(entries, WM_KEYDOWN, 'O', false, true, false,
                             cmd) && cmd == 201;
        bool m2 = !AccelMatch(entries, WM_KEYDOWN, 'O', false, false,
                              false, cmd);
        bool m3 = AccelMatch(entries, WM_KEYDOWN, VK_F1, false, false,
                             false, cmd) && cmd == 202;
        check(entries.size() == 2 && m1 && m2 && m3,
              "accelerator parse/match Ctrl+O/F1");
        // LoadAccelerators（資源）+ Copy/Destroy
        NeResource ar;
        ar.type = 9; ar.id = 7;
        ar.data.assign(accelBytes, accelBytes + sizeof(accelBytes));
        g_ne.resources.push_back(ar);
        uint32_t hAccel = callApi("USER", "LoadAccelerators",
                                  {FAKE_HINSTANCE, 0, 7});
        uint32_t accelCount = callApi("USER", "CopyAcceleratorTable",
                                      {(uint16_t)hAccel, 0, 0, 0});
        check(hAccel && accelCount == 2,
              "LoadAccelerators/CopyAcceleratorTable");
        check(callApi("USER", "DestroyAcceleratorTable",
                      {(uint16_t)hAccel}) == 1,
              "DestroyAcceleratorTable");
        // 中繼檔：記錄紅矩形 + 文字，重播到記憶體 DC 驗像素
        const char* metaText = "Meta";
        for (int i = 0; i < 4; ++i)
            g_mem.Write8(0x4000, (uint16_t)(0xD00 + i), metaText[i]);
        uint32_t metaDc = callApi("GDI", "CreateMetaFile", {0, 0});
        uint32_t redBrush = callApi("GDI", "CreateSolidBrush",
                                    {0, 0x00FF});
        callApi("GDI", "SelectObject", {(uint16_t)metaDc,
                                        (uint16_t)redBrush});
        callApi("GDI", "Rectangle",
                {(uint16_t)metaDc, 10, 10, 60, 60});
        callApi("GDI", "TextOut",
                {(uint16_t)metaDc, 10, 70, 0x4000, 0xD00, 4});
        uint32_t hmf = callApi("GDI", "CloseMetaFile", {(uint16_t)metaDc});
        uint32_t screenDc = callApi("USER", "GetDC", {0});
        uint32_t memDc = callApi("GDI", "CreateCompatibleDC",
                                 {(uint16_t)screenDc});
        // 相容點陣圖要用螢幕 DC 建（用記憶體 DC 會得到單色圖）
        uint32_t memBmp = callApi("GDI", "CreateCompatibleBitmap",
                                  {(uint16_t)screenDc, 100, 100});
        uint32_t selPrev = callApi("GDI", "SelectObject",
                                   {(uint16_t)memDc, (uint16_t)memBmp});
        callApi("GDI", "GetObject",
                {(uint16_t)memBmp, 14, 0x4000, 0xD30});
        printf("[SELFTEST] metafile memDc=%u memBmp=%u selPrev=%u "
               "bmp %dx%d bpp=%d\n", memDc, memBmp, selPrev,
               (int16_t)g_mem.Read16(0x4000, 0xD32),
               (int16_t)g_mem.Read16(0x4000, 0xD34),
               g_mem.Read8(0x4000, 0xD39));
        callApi("GDI", "PatBlt",
                {(uint16_t)memDc, 0, 0, 100, 100, 0x00FF, 0x0062});
        uint32_t played = callApi("GDI", "PlayMetaFile",
                                  {(uint16_t)memDc, (uint16_t)hmf});
        uint32_t pixel = callApi("GDI", "GetPixel",
                                 {(uint16_t)memDc, 30, 30});
        int pr = pixel & 0xFF, pg = (pixel >> 8) & 0xFF,
            pb = (pixel >> 16) & 0xFF;
        printf("[SELFTEST] metafile pixel=%06X played=%u hmf=%u\n",
               pixel, played, hmf);
        check(metaDc && hmf && played && pr > 200 && pg < 80 && pb < 80,
              "metafile record/playback red pixel");
        callApi("GDI", "DeleteMetaFile", {(uint16_t)hmf});
        // ExtTextOut / GetTextExtentPoint / GetCharWidth
        uint32_t extOk = callApi(
            "GDI", "ExtTextOut",
            {(uint16_t)memDc, 5, 80, 0, 0, 0, 0x4000, 0xD00, 4, 0, 0});
        callApi("GDI", "GetTextExtentPoint",
                {(uint16_t)memDc, 0x4000, 0xD00, 4, 0x4000, 0xD20});
        callApi("GDI", "GetCharWidth",
                {(uint16_t)memDc, 'A', 'A', 0x4000, 0xD24});
        check(extOk && g_mem.Read16(0x4000, 0xD20) > 0 &&
                  g_mem.Read16(0x4000, 0xD24) > 0,
              "ExtTextOut/GetTextExtentPoint/GetCharWidth");
        callApi("GDI", "DeleteObject", {(uint16_t)memBmp});
        callApi("GDI", "DeleteDC", {(uint16_t)memDc});
        callApi("GDI", "DeleteObject", {(uint16_t)redBrush});
        // CreateDIBSection：guest bits 寫紅，BitBlt 後驗像素（同步）
        for (int i = 0; i < 40; ++i) g_mem.Write8(0x4000, 0xF00 + i, 0);
        g_mem.Write32(0x4000, 0xF00, 40);       // biSize
        g_mem.Write32(0x4000, 0xF04, 4);        // width
        g_mem.Write32(0x4000, 0xF08, 4);        // height
        g_mem.Write16(0x4000, 0xF0C, 1);        // planes
        g_mem.Write16(0x4000, 0xF0E, 32);       // bpp
        uint32_t dib = callApi(
            "GDI", "CreateDIBSection",
            {0, 0x4000, 0xF00, 0, 0x4000, 0xF40, 0, 0, 0});
        uint16_t bitsSel = g_mem.Read16(0x4000, 0xF42);
        bool dibOk = dib && bitsSel;
        if (dibOk) {
            for (int i = 0; i < 16; ++i) {  // BGRA 紅
                g_mem.Write8(bitsSel, (uint16_t)(i * 4 + 0), 0);
                g_mem.Write8(bitsSel, (uint16_t)(i * 4 + 1), 0);
                g_mem.Write8(bitsSel, (uint16_t)(i * 4 + 2), 0xFF);
                g_mem.Write8(bitsSel, (uint16_t)(i * 4 + 3), 0);
            }
            uint32_t scrDc = callApi("USER", "GetDC", {0});
            uint32_t srcDc = callApi("GDI", "CreateCompatibleDC",
                                     {(uint16_t)scrDc});
            uint32_t dstDc = callApi("GDI", "CreateCompatibleDC",
                                     {(uint16_t)scrDc});
            uint32_t dstBmp = callApi("GDI", "CreateCompatibleBitmap",
                                      {(uint16_t)scrDc, 8, 8});
            callApi("GDI", "SelectObject", {(uint16_t)srcDc,
                                            (uint16_t)dib});
            callApi("GDI", "SelectObject", {(uint16_t)dstDc,
                                            (uint16_t)dstBmp});
            callApi("GDI", "BitBlt",
                    {(uint16_t)dstDc, 0, 0, 4, 4, (uint16_t)srcDc, 0, 0,
                     0x00CC, 0x0020});  // SRCCOPY
            uint32_t px = callApi("GDI", "GetPixel",
                                  {(uint16_t)dstDc, 1, 1});
            printf("[SELFTEST] dibsection pixel=%06X\n", px);
            dibOk = (px & 0xFF) > 200 && ((px >> 8) & 0xFF) < 80;
            callApi("GDI", "DeleteObject", {(uint16_t)dstBmp});
            callApi("GDI", "DeleteDC", {(uint16_t)srcDc});
            callApi("GDI", "DeleteDC", {(uint16_t)dstDc});
        }
        check(dibOk, "CreateDIBSection guest bits sync via BitBlt");
        if (dib) callApi("GDI", "DeleteObject", {(uint16_t)dib});
        // PeekMessage / 視窗放置 / caret
        HWND win = CreateWindowExW(0, L"STATIC", L"v6win",
                                   WS_POPUP, 10, 10, 320, 200, nullptr,
                                   nullptr, g_inst, nullptr);
        uint16_t guestWin = GuestHwnd(win);
        PostMessageW(win, WM_USER + 7, 0x1234, 0);
        uint32_t peeked = callApi(
            "USER", "PeekMessage",
            {0x4000, 0xE00, guestWin, 0, 0, 1});  // PM_REMOVE
        check(peeked == 1 &&
                  g_mem.Read16(0x4000, 0xE02) == WM_USER + 7 &&
                  g_mem.Read16(0x4000, 0xE04) == 0x1234,
              "PeekMessage PM_REMOVE");
        callApi("USER", "GetWindowPlacement", {guestWin, 0x4000, 0xE20});
        int placeW = (int16_t)g_mem.Read16(0x4000, 0xE20 + 18) -
                     (int16_t)g_mem.Read16(0x4000, 0xE20 + 14);
        check(placeW == 320, "GetWindowPlacement rcNormal width");
        ShowWindow(win, SW_SHOW);
        SetFocus(win);
        uint32_t caretOk = callApi("USER", "CreateCaret",
                                   {guestWin, 0, 2, 16});
        callApi("USER", "SetCaretPos", {30, 40});
        callApi("USER", "GetCaretPos", {0x4000, 0xE40});
        check(caretOk && g_mem.Read16(0x4000, 0xE40) == 30 &&
                  g_mem.Read16(0x4000, 0xE42) == 40,
              "CreateCaret/SetCaretPos/GetCaretPos");
        callApi("USER", "DestroyCaret", {});
        DestroyWindow(win);
        // 矩形工具 + 選單補強
        callApi("USER", "SetRect", {0x4000, 0xE60, 0, 0, 50, 50});
        uint32_t inRect = callApi("USER", "PtInRect",
                                  {0x4000, 0xE60, 20, 10});
        callApi("USER", "SetRect", {0x4000, 0xE68, 25, 25, 80, 80});
        callApi("USER", "IntersectRect",
                {0x4000, 0xE70, 0x4000, 0xE60, 0x4000, 0xE68});
        check(inRect == 1 && g_mem.Read16(0x4000, 0xE70) == 25 &&
                  g_mem.Read16(0x4000, 0xE74) == 50,
              "SetRect/PtInRect/IntersectRect");
        const char* openText = "Open";
        for (int i = 0; i < 4; ++i)
            g_mem.Write8(0x4000, (uint16_t)(0xE80 + i), openText[i]);
        g_mem.Write8(0x4000, 0xE84, 0);
        uint32_t menu = callApi("USER", "CreateMenu", {});
        uint32_t sub = callApi("USER", "CreatePopupMenu", {});
        callApi("USER", "AppendMenu",
                {(uint16_t)sub, 0, 201, 0x4000, 0xE80});
        callApi("USER", "AppendMenu",
                {(uint16_t)menu, MF_POPUP, (uint16_t)sub, 0, 0});
        uint32_t menuCount = callApi("USER", "GetMenuItemCount",
                                     {(uint16_t)menu});
        uint32_t menuState = callApi("USER", "GetMenuState",
                                     {(uint16_t)menu, 0, MF_BYPOSITION});
        callApi("USER", "GetMenuString",
                {(uint16_t)menu, 201, 0x4000, 0xE90, 32, 0});
        check(menuCount == 1 && ((menuState >> 8) & 0xFF) == 1 &&
                  g_mem.ReadStr(0x4000, 0xE90) == "Open",
              "GetMenuItemCount/GetMenuState/GetMenuString");
    }

    // --- 第七輪：大輪次批次 API（經 DispatchApi）---
    {
        auto callApi = [&](const char* module, const char* name,
                           std::vector<uint16_t> pushed) -> uint32_t {
            Import im;
            im.module = module;
            im.name = name;
            Cpu saved = g_cpu;
            g_cpu = Cpu{};
            g_cpu.SS() = 0x3000;
            g_cpu.SP() = 0x0E00;
            g_cpu.DS() = 0x4000;
            g_mem.Write16(0x3000, 0x0E00, 0);
            g_mem.Write16(0x3000, 0x0E02, SEL_SENTINEL);
            int n = (int)pushed.size();
            for (int i = 0; i < n; ++i)
                g_mem.Write16(0x3000,
                              (uint16_t)(0x0E04 + (n - 1 - i) * 2),
                              pushed[i]);
            uint32_t r = DispatchApi(im);
            g_cpu = saved;
            return r;
        };
        auto putStr = [&](uint16_t off, const char* s) {
            int i = 0;
            for (; s[i]; ++i) g_mem.Write8(0x4000, (uint16_t)(off + i), s[i]);
            g_mem.Write8(0x4000, (uint16_t)(off + i), 0);
        };
        // KERNEL selector 組
        uint32_t sel = callApi("KERNEL", "AllocSelector", {0x4000});
        callApi("KERNEL", "SetSelectorBase", {(uint16_t)sel, 0x0010, 0x0000});
        uint32_t base = callApi("KERNEL", "GetSelectorBase",
                                {(uint16_t)sel});
        callApi("KERNEL", "SetSelectorLimit",
                {(uint16_t)sel, 0x0000, 0x0FFF});
        uint32_t limit = callApi("KERNEL", "GetSelectorLimit",
                                 {(uint16_t)sel});
        check(sel && base == 0x100000 && limit == 0x0FFF,
              "AllocSelector/Set+GetSelectorBase/Limit");
        callApi("KERNEL", "FreeSelector", {(uint16_t)sel});
        check(callApi("KERNEL", "GetCurrentPDB", {}) != 0 &&
                  callApi("KERNEL", "SetHandleCount", {40}) >= 20,
              "GetCurrentPDB/SetHandleCount");
        // Ansi 字串組（Big5 雙位元組步進）
        putStr(0x1000, "AbC");
        callApi("KERNEL", "AnsiUpper", {0x4000, 0x1000});
        bool ansiOk = g_mem.ReadStr(0x4000, 0x1000) == "ABC";
        g_mem.Write8(0x4000, 0x1010, 0xA4);  // Big5 lead byte
        g_mem.Write8(0x4000, 0x1011, 0x40);
        g_mem.Write8(0x4000, 0x1012, 'x');
        g_mem.Write8(0x4000, 0x1013, 0);
        uint32_t next = callApi("KERNEL", "AnsiNext", {0x4000, 0x1010});
        uint32_t prev = callApi("KERNEL", "AnsiPrev",
                                {0x4000, 0x1010, 0x4000, 0x1012});
        check(ansiOk && (next & 0xFFFF) == 0x1012 &&
                  (prev & 0xFFFF) == 0x1010,
              "AnsiUpper/AnsiNext/AnsiPrev Big5 step");
        // BuildCommDCB
        putStr(0x1020, "COM1:9600,N,8,1");
        callApi("KERNEL", "BuildCommDCB", {0x4000, 0x1020, 0x4000, 0x1040});
        check(g_mem.Read16(0x4000, 0x1041) == 9600 &&
                  g_mem.Read8(0x4000, 0x1043) == 8,
              "BuildCommDCB parse 9600/8/N/1");
        // Dos3Call AH=30 取版本、AH=2A 取日期
        {
            Import im; im.module = "KERNEL"; im.name = "Dos3Call";
            Cpu saved = g_cpu;
            g_cpu = Cpu{};
            g_cpu.SS() = 0x3000; g_cpu.SP() = 0x0E00; g_cpu.DS() = 0x4000;
            g_cpu.AX() = 0x3000;
            DispatchApi(im);
            bool verOk = (g_cpu.AX() & 0xFF) == 6 && !g_cpu.cf;
            g_cpu.AX() = 0x2A00;
            DispatchApi(im);
            bool dateOk = g_cpu.CX() >= 2024 && !g_cpu.cf;
            g_cpu = saved;
            check(verOk && dateOk, "Dos3Call AH=30 version / AH=2A date");
        }
        // INI section 組
        putStr(0x1060, "Win16Layer7");
        putStr(0x1080, "KeyA=1");
        g_mem.Write8(0x4000, 0x1087, 0);
        // WritePrivateProfileSection(section, entries, file)
        putStr(0x10A0, "win16layer_selftest.ini");
        callApi("KERNEL", "WritePrivateProfileSection",
                {0x4000, 0x1060, 0x4000, 0x1080, 0x4000, 0x10A0});
        callApi("KERNEL", "GetPrivateProfileSection",
                {0x4000, 0x1060, 0x4000, 0x10C0, 128, 0x4000, 0x10A0});
        check(g_mem.ReadStr(0x4000, 0x10C0) == "KeyA=1",
              "Write/GetPrivateProfileSection");
        // USER：視窗 + DeferWindowPos + SetWindowPos
        HWND win = CreateWindowExW(0, L"STATIC", L"v7win", WS_POPUP,
                                   10, 10, 300, 200, nullptr, nullptr,
                                   g_inst, nullptr);
        ShowWindow(win, SW_SHOW);
        uint16_t guestWin = GuestHwnd(win);
        uint32_t hdwp = callApi("USER", "BeginDeferWindowPos", {1});
        uint32_t deferred = callApi(
            "USER", "DeferWindowPos",
            {(uint16_t)hdwp, guestWin, 0, 60, 70, 320, 220, 0});
        uint32_t ended = callApi("USER", "EndDeferWindowPos",
                                 {(uint16_t)hdwp});
        RECT rc{}; GetWindowRect(win, &rc);
        check(hdwp && deferred && ended && rc.left == 60 && rc.top == 70 &&
                  rc.right - rc.left == 320,
              "Begin/Defer/EndDeferWindowPos moves window");
        callApi("USER", "SetWindowPos",
                {guestWin, 0, 20, 30, 300, 200, SWP_NOZORDER});
        GetWindowRect(win, &rc);
        check(rc.left == 20 && rc.top == 30, "SetWindowPos");
        // 系統選單 + HiliteMenuItem
        uint32_t sysMenu = callApi("USER", "GetSystemMenu",
                                   {guestWin, 0});
        uint32_t hilite = callApi("USER", "HiliteMenuItem",
                                  {guestWin, (uint16_t)sysMenu, 0xF060,
                                   MF_HILITE});
        check(sysMenu && g_menus[(uint16_t)sysMenu].items.size() == 7 &&
                  hilite == 1,
              "GetSystemMenu/HiliteMenuItem");
        // Prop / ClassWord / FindWindow
        putStr(0x1100, "MyProp");
        callApi("USER", "SetProp", {guestWin, 0x4000, 0x1100, 0x1234});
        uint32_t prop = callApi("USER", "GetProp",
                                {guestWin, 0x4000, 0x1100});
        uint32_t removed = callApi("USER", "RemoveProp",
                                   {guestWin, 0x4000, 0x1100});
        callApi("USER", "SetClassWord", {guestWin, 0, 0x5678});
        uint32_t classWord = callApi("USER", "GetClassWord",
                                     {guestWin, 0});
        putStr(0x1120, "v7win");
        uint32_t found = callApi("USER", "FindWindow",
                                 {0, 0, 0x4000, 0x1120});
        check(prop == 0x1234 && removed == 0x1234 &&
                  classWord == 0x5678 && found == guestWin,
              "Set/Get/RemoveProp, Set/GetClassWord, FindWindow");
        // wvsprintf
        putStr(0x1140, "v=%d s=%s x=%x");
        putStr(0x1160, "ok");
        g_mem.Write16(0x4000, 0x1180, 42);          // %d
        g_mem.Write16(0x4000, 0x1182, 0x1160);      // %s off
        g_mem.Write16(0x4000, 0x1184, 0x4000);      // %s sel
        g_mem.Write16(0x4000, 0x1186, 255);         // %x
        callApi("USER", "wvsprintf",
                {0x4000, 0x11A0, 0x4000, 0x1140, 0x4000, 0x1180});
        check(g_mem.ReadStr(0x4000, 0x11A0) == "v=42 s=ok x=ff",
              "wvsprintf %d/%s/%x");
        // 剪貼簿 viewer chain / 鍵盤對映
        uint32_t prevViewer = callApi("USER", "SetClipboardViewer",
                                      {guestWin});
        uint32_t viewer = callApi("USER", "GetClipboardViewer", {});
        callApi("USER", "ChangeClipboardChain", {guestWin, 0});
        check(viewer == guestWin && prevViewer == 0,
              "Set/GetClipboardViewer + ChangeClipboardChain");
        uint32_t vk = callApi("USER", "VkKeyScan", {'a'});
        uint32_t scan = callApi("USER", "MapVirtualKey", {'A', 0});
        check((vk & 0xFF) == 'A' && scan != 0,
              "VkKeyScan/MapVirtualKey");
        check(callApi("USER", "GetKBCodePage", {}) == 950 &&
                  callApi("USER", "GetDialogBaseUnits", {}) != 0,
              "GetKBCodePage/GetDialogBaseUnits");
        DestroyWindow(win);
        // GDI：region 組 + EnumObjects/Fonts + 字型資訊
        uint32_t scrDc = callApi("USER", "GetDC", {0});
        uint32_t memDc = callApi("GDI", "CreateCompatibleDC",
                                 {(uint16_t)scrDc});
        uint32_t memBmp = callApi("GDI", "CreateCompatibleBitmap",
                                  {(uint16_t)scrDc, 80, 80});
        callApi("GDI", "SelectObject", {(uint16_t)memDc, (uint16_t)memBmp});
        callApi("GDI", "PatBlt",
                {(uint16_t)memDc, 0, 0, 80, 80, 0x00FF, 0x0062});
        uint32_t blueBrush = callApi("GDI", "CreateSolidBrush",
                                     {0x00FF, 0x0000});  // BGR 藍
        uint32_t rgn = callApi("GDI", "CreateRectRgn", {5, 5, 40, 40});
        uint32_t filled = callApi("GDI", "FillRgn",
                                  {(uint16_t)memDc, (uint16_t)rgn,
                                   (uint16_t)blueBrush});
        uint32_t px = callApi("GDI", "GetPixel", {(uint16_t)memDc, 20, 20});
        check(filled && (px & 0xFF) < 80 && ((px >> 16) & 0xFF) > 200,
              "FillRgn blue pixel");
        uint32_t clipType = callApi("GDI", "IntersectClipRect",
                                    {(uint16_t)memDc, 0, 0, 50, 50});
        uint32_t ptVis = callApi("GDI", "PtVisible",
                                 {(uint16_t)memDc, 20, 20});
        uint32_t ptOut = callApi("GDI", "PtVisible",
                                 {(uint16_t)memDc, 70, 70});
        check(clipType != 0 && ptVis == 1 && ptOut == 0,
              "IntersectClipRect/PtVisible");
        uint32_t objCount = callApi("GDI", "EnumObjects",
                                    {(uint16_t)memDc, OBJ_BRUSH, 0, 0, 0, 0});
        uint32_t fontCount = callApi("GDI", "EnumFontFamilies",
                                     {(uint16_t)memDc, 0, 0, 0, 0, 0, 0});
        check(objCount >= 1 && fontCount >= 5,
              "EnumObjects/EnumFontFamilies count");
        uint32_t abcOk = callApi("GDI", "GetCharABCWidths",
                                 {(uint16_t)memDc, 'A', 'C', 0x4000, 0x1200});
        uint32_t tabOk = callApi(
            "GDI", "TabbedTextOut",
            {(uint16_t)memDc, 5, 60, 0x4000, 0x1160, 2, 0, 0, 0, 0});
        check(abcOk == 1 && tabOk != 0,
              "GetCharABCWidths/TabbedTextOut");
        callApi("GDI", "DeleteObject", {(uint16_t)rgn});
        callApi("GDI", "DeleteObject", {(uint16_t)blueBrush});
        callApi("GDI", "DeleteObject", {(uint16_t)memBmp});
        callApi("GDI", "DeleteDC", {(uint16_t)memDc});
        // MMSYSTEM：裝置數 / joy / time / mmio
        uint32_t devCounts = callApi("MMSYSTEM", "waveInGetNumDevs", {}) +
                             callApi("MMSYSTEM", "midiOutGetNumDevs", {}) +
                             callApi("MMSYSTEM", "auxGetNumDevs", {}) +
                             callApi("MMSYSTEM", "joyGetNumDevs", {});
        printf("[SELFTEST] mm device counts sum=%u (Wine may be 0)\n",
               devCounts);
        check(callApi("MMSYSTEM", "timeBeginPeriod", {1}) == 0 &&
                  callApi("MMSYSTEM", "timeEndPeriod", {1}) == 0,
              "timeBeginPeriod/timeEndPeriod");
        putStr(0x1240, "win16layer_selftest_mmio.wav");
        uint32_t mmio = callApi("MMSYSTEM", "mmioOpen",
                                {0x4000, 0x1240, 0, 0, 0, 0x1000});
        bool mmioOk = mmio != 0;
        if (mmioOk) {
            putStr(0x1280, "MMIO7");
            uint32_t written = callApi(
                "MMSYSTEM", "mmioWrite",
                {(uint16_t)mmio, 0x4000, 0x1280, 0, 5});
            callApi("MMSYSTEM", "mmioSeek",
                    {(uint16_t)mmio, 0, 0, 0});
            uint32_t readBack = callApi(
                "MMSYSTEM", "mmioRead",
                {(uint16_t)mmio, 0x4000, 0x12A0, 0, 5});
            mmioOk = written == 5 && readBack == 5 &&
                     g_mem.ReadStr(0x4000, 0x12A0, 5) == "MMIO7";
            callApi("MMSYSTEM", "mmioClose", {(uint16_t)mmio, 0});
        }
        check(mmioOk, "mmioOpen/Write/Seek/Read/Close");
        putStr(0x12C0, "WAVE");
        uint32_t fourcc = callApi("MMSYSTEM", "mmioStringToFOURCC",
                                  {0x4000, 0x12C0, 0});
        check(fourcc == mmioFOURCC('W', 'A', 'V', 'E'),
              "mmioStringToFOURCC WAVE");
        uint32_t joyRet = callApi("MMSYSTEM", "joyGetPos",
                                  {0, 0x4000, 0x12E0});
        printf("[SELFTEST] joyGetPos ret=%u (no joystick expected)\n",
               joyRet);
        // VER：kernel32 版本資訊大小
        putStr(0x1300, "C:\\windows\\system32\\kernel32.dll");
        uint32_t verSize = callApi("VER", "GetFileVersionInfoSize",
                                   {0x4000, 0x1300, 0x4000, 0x1340});
        printf("[SELFTEST] GetFileVersionInfoSize kernel32=%u\n", verSize);
        check(verSize > 0, "GetFileVersionInfoSize kernel32.dll");
        // SHELL registry：HKCU 建立/寫/讀/刪
        putStr(0x1360, "Software\\Win16LayerSelfTest");
        uint32_t regRet = callApi("SHELL", "RegCreateKey",
                                  {2, 0x4000, 0x1360, 0x4000, 0x13A0});
        uint16_t regKey = g_mem.Read16(0x4000, 0x13A0);
        bool regOk = regRet == 0 && regKey != 0;
        if (regOk) {
            putStr(0x13C0, "Hello7");
            g_mem.Write32(0x4000, 0x13E0, 16);
            callApi("SHELL", "RegSetValue",
                    {regKey, 0, 0, 0, 1, 0x4000, 0x13C0, 0, 7});
            uint32_t qRet = callApi(
                "SHELL", "RegQueryValue",
                {regKey, 0, 0, 0x4000, 0x1400, 0x4000, 0x13E0});
            regOk = qRet == 0 &&
                    g_mem.ReadStr(0x4000, 0x1400) == "Hello7";
            callApi("SHELL", "RegCloseKey", {regKey});
            callApi("SHELL", "RegDeleteKey", {2, 0x4000, 0x1360});
        }
        check(regOk, "RegCreateKey/SetValue/QueryValue/DeleteKey");
        // LZEXPAND：SZDD 解壓自產壓縮檔
        {
            FILE* f = fopen("win16layer_selftest.lz_", "wb");
            const char* payload = "LZ77-OK-LZ77-OK!";
            int payloadLen = 16;
            uint8_t header[14] = {'S', 'Z', 'D', 'D', 0x88, 0xF0,
                                  0x27, 0x33, 't', 0,
                                  (uint8_t)payloadLen, 0, 0, 0};
            fwrite(header, 1, 14, f);
            fputc(0xFF, f);  // 8 個 literal
            fwrite(payload, 1, 8, f);
            fputc(0xFF, f);
            fwrite(payload + 8, 1, 8, f);
            fclose(f);
            putStr(0x1420, "win16layer_selftest.lz_");
            uint32_t lz = callApi("LZEXPAND", "LZOpenFile",
                                  {0x4000, 0x1420, 0, 0, 0});
            uint32_t lzRead = lz != 0xFFFF
                                  ? callApi("LZEXPAND", "LZRead",
                                            {(uint16_t)lz, 0x4000, 0x1440,
                                             16})
                                  : 0;
            check(lz != 0xFFFF && lzRead == 16 &&
                      g_mem.ReadStr(0x4000, 0x1440, 16) == payload,
                  "LZOpenFile/LZRead SZDD decompress");
            if (lz != 0xFFFF) callApi("LZEXPAND", "LZClose", {(uint16_t)lz});
        }
        // MDI 選單合併 WM_MDISETMENU
        {
            HWND frame = CreateWindowExW(0, L"STATIC", L"v7mdi",
                                         WS_POPUP, 0, 0, 640, 440,
                                         nullptr, nullptr, g_inst,
                                         nullptr);
            uint16_t guestFrame = GuestHwnd(frame);
            putStr(0x1460, "MDICLIENT");
            g_mem.Write16(0x4000, 0x1480, 0);
            g_mem.Write16(0x4000, 0x1482, 0xFF00);
            uint32_t guestClient = callApi(
                "USER", "CreateWindow",
                {0x4000, 0x1460, 0, 0, 0x5330, 0x0000, 0, 0, 620, 400,
                 guestFrame, 0, FAKE_HINSTANCE, 0x4000, 0x1480});
            HWND client = HostHwnd((uint16_t)guestClient);
            putStr(0x14A0, "STATIC");
            putStr(0x14C0, "Doc7");
            uint16_t base = 0x14E0;
            for (int i = 0; i < 28; ++i)
                g_mem.Write8(0x4000, (uint16_t)(base + i), 0);
            g_mem.Write16(0x4000, base, 0x14A0);
            g_mem.Write16(0x4000, base + 2, 0x4000);
            g_mem.Write16(0x4000, base + 4, 0x14C0);
            g_mem.Write16(0x4000, base + 6, 0x4000);
            g_mem.Write16(0x4000, base + 10, (uint16_t)-32768);
            g_mem.Write16(0x4000, base + 12, (uint16_t)-32768);
            g_mem.Write16(0x4000, base + 14, (uint16_t)-32768);
            g_mem.Write16(0x4000, base + 16, (uint16_t)-32768);
            uint32_t doc = GuestSendMessage(client, WM_MDICREATE, 0,
                                            (0x4000u << 16) | base);
            uint32_t frameMenu = callApi("USER", "CreateMenu", {});
            uint32_t winMenu = callApi("USER", "CreatePopupMenu", {});
            putStr(0x1500, "Cascade");
            callApi("USER", "AppendMenu",
                    {(uint16_t)winMenu, 0, 301, 0x4000, 0x1500});
            putStr(0x1520, "Window");
            callApi("USER", "AppendMenu",
                    {(uint16_t)frameMenu, MF_POPUP, (uint16_t)winMenu,
                     0x4000, 0x1520});
            uint32_t merged = GuestSendMessage(
                client, WM_MDISETMENU, (uint16_t)frameMenu, winMenu);
            bool mergeOk = doc && merged &&
                           g_menus.count((uint16_t)merged);
            if (mergeOk) {
                auto& items = g_menus[(uint16_t)merged].items;
                mergeOk = items.size() == 1 && items[0].submenu &&
                          g_menus[items[0].submenu].items.size() == 3 &&
                          g_menus[items[0].submenu].items[2].id == 0xFF00;
            }
            check(mergeOk, "WM_MDISETMENU merge + child list");
            GuestSendMessage(client, WM_MDIREFRESHMENU, 0, 0);
            DestroyWindow(frame);
        }
        // DDE advise/poke ack
        {
            putStr(0x1540, "Win16LayerSvc");
            uint32_t svcAtom = callApi("DDEML", "DdeCreateStringHandle",
                                       {0, 0x4000, 0x1540, 0});
            callApi("DDEML", "DdeNameService",
                    {0, (uint16_t)svcAtom, 0, 1});
            putStr(0x1560, "Topic7");
            uint32_t topicAtom = callApi("DDEML", "DdeCreateStringHandle",
                                         {0, 0x4000, 0x1560, 0});
            uint32_t conv = callApi(
                "DDEML", "DdeConnect",
                {0, (uint16_t)svcAtom, (uint16_t)topicAtom, 0, 0});
            putStr(0x1580, "PokeData7");
            uint32_t poke = callApi(
                "DDEML", "DdeClientTransaction",
                {0x4000, 0x1580, 0, 10, (uint16_t)(conv >> 16), (uint16_t)conv,
                 (uint16_t)topicAtom, 1, 0x4090, 0, 1000, 0, 0});
            uint32_t adv = callApi(
                "DDEML", "DdeClientTransaction",
                {0, 0, 0, 0, (uint16_t)(conv >> 16), (uint16_t)conv,
                 (uint16_t)topicAtom, 1, 0x4030, 0, 1000, 0, 0});
            uint32_t req = callApi(
                "DDEML", "DdeClientTransaction",
                {0, 0, 0, 0, (uint16_t)(conv >> 16), (uint16_t)conv,
                 (uint16_t)topicAtom, 1, 0x20B0, 0, 1000, 0, 0});
            bool ddeOk = conv && poke == 1 && adv == 1 && req &&
                         g_mem.ReadStr((uint16_t)req, 0) == "PokeData7";
            check(ddeOk, "DDE XTYP_POKE/ADVSTART ack + REQUEST data");
            callApi("DDEML", "DdeDisconnect", {(uint16_t)conv, 0});
        }
    }

    // --- 第八輪：ordinal / OLE / WinSock / TOOLHELP / Win32s ---
    {
        auto callApi = [&](const char* module, const char* name,
                           std::vector<uint16_t> pushed) -> uint32_t {
            Import im;
            im.module = module;
            im.name = name;
            Cpu saved = g_cpu;
            g_cpu = Cpu{};
            g_cpu.SS() = 0x3000;
            g_cpu.SP() = 0x0E00;
            g_cpu.DS() = 0x4000;
            g_mem.Write16(0x3000, 0x0E00, 0);
            g_mem.Write16(0x3000, 0x0E02, SEL_SENTINEL);
            int n = (int)pushed.size();
            for (int i = 0; i < n; ++i)
                g_mem.Write16(0x3000,
                              (uint16_t)(0x0E04 + (n - 1 - i) * 2),
                              pushed[i]);
            uint32_t r = DispatchApi(im);
            g_cpu = saved;
            return r;
        };
        auto callOrdinal = [&](const char* module, int ordinal,
                               std::vector<uint16_t> pushed) -> uint32_t {
            Import im;
            im.module = module;
            im.ordinal = ordinal;
            Cpu saved = g_cpu;
            g_cpu = Cpu{};
            g_cpu.SS() = 0x3000;
            g_cpu.SP() = 0x0E00;
            g_cpu.DS() = 0x4000;
            g_mem.Write16(0x3000, 0x0E00, 0);
            g_mem.Write16(0x3000, 0x0E02, SEL_SENTINEL);
            int n = (int)pushed.size();
            for (int i = 0; i < n; ++i)
                g_mem.Write16(0x3000,
                              (uint16_t)(0x0E04 + (n - 1 - i) * 2),
                              pushed[i]);
            uint32_t r = DispatchApi(im);
            g_cpu = saved;
            return r;
        };
        auto putStr = [&](uint16_t off, const char* s) {
            int i = 0;
            for (; s[i]; ++i) g_mem.Write8(0x4000, (uint16_t)(off + i), s[i]);
            g_mem.Write8(0x4000, (uint16_t)(off + i), 0);
        };
        // ordinal 路徑（Wine spec 校正值）：USER.13 GetTickCount、
        // KERNEL.47 GetModuleHandle、GDI.87 GetStockObject、
        // USER.114 DispatchMessage 對照名稱、KERNEL.85 _lopen
        check(OrdinalName("USER", 13) == "GetTickCount" &&
                  OrdinalName("KERNEL", 47) == "GetModuleHandle" &&
                  OrdinalName("USER", 114) == "DispatchMessage" &&
                  OrdinalName("USER", 111) == "SendMessage" &&
                  OrdinalName("KERNEL", 85) == "_lopen" &&
                  OrdinalName("KERNEL", 5) == "LocalAlloc" &&
                  OrdinalName("WINSOCK", 115) == "WSAStartup" &&
                  OrdinalName("TOOLHELP", 80) == "TimerCount" &&
                  OrdinalName("OLE2", 2) == "OleInitialize" &&
                  OrdinalName("MMSYSTEM", 2) == "sndPlaySound",
              "ordinal table Wine spec values");
        // 第十三輪：舊樣本缺口 ordinal + PBRUSH 參數表修正值
        check(OrdinalName("GDI", 181) == "RectInRegion" &&
                  OrdinalName("GDI", 196) == "SetMetaFileBitsBetter" &&
                  OrdinalName("GDI", 472) == "GetViewportExtEx" &&
                  OrdinalName("GDI", 473) == "GetViewportOrgEx" &&
                  OrdinalName("GDI", 474) == "GetWindowExtEx" &&
                  OrdinalName("GDI", 475) == "GetWindowOrgEx" &&
                  OrdinalName("GDI", 479) == "SetViewportExtEx" &&
                  OrdinalName("USER", 235) == "DefHookProc" &&
                  OrdinalName("USER", 265) == "ShowOwnedPopups",
              "round13 ordinal additions");
        check(ApiParamBytes("CreateIcon") == 18 &&
                  ApiParamBytes("CreateCursor") == 18 &&
                  ApiParamBytes("PolyPolygon") == 12 &&
                  ApiParamBytes("CallNextHookEx") == 12 &&
                  ApiParamBytes("OleRegisterServer") == 16 &&
                  ApiParamBytes("OleRegisterServerDoc") == 16 &&
                  ApiParamBytes("OleRegisterClientDoc") == 16 &&
                  ApiParamBytes("OleRevokeServer") == 4 &&
                  ApiParamBytes("OleRenameServerDoc") == 8,
              "round13 ApiParamBytes stack cleanup values");
        uint32_t tickOrd = callOrdinal("USER", 13, {});
        uint32_t modOrd = callOrdinal("KERNEL", 47, {0, 0});
        uint32_t stockOrd = callOrdinal("GDI", 87, {0});
        check(tickOrd != 0 && modOrd == FAKE_HINSTANCE && stockOrd != 0,
              "call by ordinal GetTickCount/GetModuleHandle/GetStockObject");
        // OLE 基本
        uint32_t oleInit = callApi("OLE2", "OleInitialize", {0, 0});
        callApi("COMPOBJ", "CoCreateGuid", {0x4000, 0x1600});
        uint32_t guidLen = callApi("COMPOBJ", "StringFromGUID2",
                                   {0x4000, 0x1600, 0x4000, 0x1620, 64});
        std::string guidStr = g_mem.ReadStr(0x4000, 0x1620);
        putStr(0x1660, guidStr.c_str());
        uint32_t clsidRet = callApi("COMPOBJ", "CLSIDFromString",
                                    {0x4000, 0x1660, 0x4000, 0x1690});
        bool guidOk = oleInit == 0 && guidLen == 39 &&
                      guidStr.size() == 38 && clsidRet == 0 &&
                      g_mem.Read32(0x4000, 0x1600) ==
                          g_mem.Read32(0x4000, 0x1690);
        check(guidOk, "OleInitialize/CoCreateGuid/StringFromGUID2/CLSIDFromString");
        uint32_t oleCreate = callApi(
            "OLE2", "OleCreateFromFile",
            {0x4000, 0x1600, 0, 0, 0x4000, 0x1600, 0, 0, 0, 0, 0, 0, 0, 0,
             0x4000, 0x16B0});
        check(oleCreate == 0x80004001,
              "OleCreateFromFile E_NOTIMPL (partial)");
        putStr(0x16C0, "SelfTestDoc");
        uint32_t regDoc = callApi("OLESVR", "OleRegisterServerDoc",
                                  {0, 0x4000, 0x16C0, 0, 0, 0x4000, 0x16E0});
        uint16_t docHandle = g_mem.Read16(0x4000, 0x16E0);
        uint32_t revokeDoc =
            callApi("OLESVR", "OleRevokeServerDoc", {docHandle});
        check(regDoc == 0 && docHandle != 0 && revokeDoc == 0,
              "OleRegisterServerDoc/RevokeServerDoc");
        callApi("OLE2", "OleUninitialize", {});
        // WinSock loopback
        {
            uint32_t wsaRet = callApi("WINSOCK", "WSAStartup",
                                      {0x0101, 0x4000, 0x1700});
            uint32_t ver = g_mem.Read16(0x4000, 0x1700);
            uint32_t server = callApi("WINSOCK", "socket", {2, 1, 6});
            // sockaddr_in: family=2, port=0, addr=127.0.0.1
            for (int i = 0; i < 16; ++i)
                g_mem.Write8(0x4000, (uint16_t)(0x1900 + i), 0);
            g_mem.Write16(0x4000, 0x1900, 2);
            g_mem.Write8(0x4000, 0x1904, 127);
            g_mem.Write8(0x4000, 0x1907, 1);
            uint32_t bindRet = callApi("WINSOCK", "bind",
                                       {(uint16_t)server, 0x4000, 0x1900, 16});
            uint32_t listenRet =
                callApi("WINSOCK", "listen", {(uint16_t)server, 1});
            g_mem.Write16(0x4000, 0x1920, 16);
            callApi("WINSOCK", "getsockname",
                    {(uint16_t)server, 0x4000, 0x1910, 0x4000, 0x1920});
            uint16_t portNet = g_mem.Read16(0x4000, 0x1912);
            uint32_t client = callApi("WINSOCK", "socket", {2, 1, 6});
            for (int i = 0; i < 16; ++i)
                g_mem.Write8(0x4000, (uint16_t)(0x1930 + i), 0);
            g_mem.Write16(0x4000, 0x1930, 2);
            g_mem.Write16(0x4000, 0x1932, portNet);
            g_mem.Write8(0x4000, 0x1934, 127);
            g_mem.Write8(0x4000, 0x1937, 1);
            uint32_t connRet = callApi("WINSOCK", "connect",
                                       {(uint16_t)client, 0x4000, 0x1930, 16});
            uint32_t accepted = callApi("WINSOCK", "accept",
                                        {(uint16_t)server, 0, 0, 0, 0});
            putStr(0x1950, "PING8");
            uint32_t sent = callApi("WINSOCK", "send",
                                    {(uint16_t)client, 0x4000, 0x1950, 5, 0});
            uint32_t received = callApi("WINSOCK", "recv",
                                        {(uint16_t)accepted, 0x4000, 0x1960,
                                         16, 0});
            bool sockOk = wsaRet == 0 && ver == 0x0101 &&
                          server != 0xFFFF && bindRet == 0 &&
                          listenRet == 0 && portNet != 0 &&
                          client != 0xFFFF && connRet == 0 &&
                          accepted != 0xFFFF && sent == 5 && received == 5 &&
                          g_mem.ReadStr(0x4000, 0x1960, 5) == "PING8";
            check(sockOk, "WinSock WSAStartup/socket/bind/listen/connect/"
                          "accept/send/recv loopback");
            callApi("WINSOCK", "closesocket", {(uint16_t)accepted});
            callApi("WINSOCK", "closesocket", {(uint16_t)client});
            callApi("WINSOCK", "closesocket", {(uint16_t)server});
            callApi("WINSOCK", "WSACleanup", {});
        }
        // TOOLHELP
        uint32_t timerRet = callApi("TOOLHELP", "TimerCount", {0x4000, 0x1980});
        check(timerRet == 1 && g_mem.Read32(0x4000, 0x1984) != 0,
              "TOOLHELP TimerCount");
        putStr(0x19A0, "MEM8");
        uint32_t memRead = callApi("TOOLHELP", "MemoryRead",
                                   {0, 0x4000, 0x19C0, 0x4000, 0x19A0, 0, 4});
        check(memRead == 4 && g_mem.ReadStr(0x4000, 0x19C0, 4) == "MEM8",
              "TOOLHELP MemoryRead");
        // KERNEL Win32s 子集：檔案
        putStr(0x19E0, "win16layer_selftest8.txt");
        uint32_t file = callApi("KERNEL", "CreateFile",
                                {0x4000, 0x19E0, 0xC000, 0x0000, 0, 0, 0, 0,
                                 0, 2, 0, 0x0080, 0});
        putStr(0x1A00, "HELLO8");
        g_mem.Write32(0x4000, 0x1A20, 0);
        uint32_t written = file != 0xFFFF
                               ? callApi("KERNEL", "WriteFile",
                                         {(uint16_t)file, 0x4000, 0x1A00, 0, 6,
                                          0x4000, 0x1A20, 0, 0})
                               : 0;
        callApi("KERNEL", "SetFilePointer",
                {(uint16_t)file, 0, 0, 0, 0, 0});
        uint32_t readBack = file != 0xFFFF
                                ? callApi("KERNEL", "ReadFile",
                                          {(uint16_t)file, 0x4000, 0x1A40, 0,
                                           6, 0x4000, 0x1A20, 0, 0})
                                : 0;
        uint32_t fileSize = file != 0xFFFF
                                ? callApi("KERNEL", "GetFileSize",
                                          {(uint16_t)file, 0, 0})
                                : 0;
        check(file != 0xFFFF && written == 1 && readBack == 1 &&
                  fileSize == 6 &&
                  g_mem.ReadStr(0x4000, 0x1A40, 6) == "HELLO8",
              "Win32s CreateFile/WriteFile/SetFilePointer/ReadFile");
        if (file != 0xFFFF) callApi("KERNEL", "CloseHandle", {(uint16_t)file});
        putStr(0x1A60, "win16layer_selftest8.*");
        uint32_t find = callApi("KERNEL", "FindFirstFile",
                                {0x4000, 0x1A60, 0x4000, 0x1A80});
        bool findOk = find != 0xFFFF &&
                      g_mem.ReadStr(0x4000, 0x1A80 + 44) ==
                          "win16layer_selftest8.txt";
        check(findOk, "Win32s FindFirstFile");
        if (find != 0xFFFF) callApi("KERNEL", "FindClose", {(uint16_t)find});
        // GetVersionEx / Heap / Virtual / Event / TLS / 環境變數
        callApi("KERNEL", "GetVersionEx", {0x4000, 0x1C00});
        check(g_mem.Read32(0x4000, 0x1C04) == 3 &&
                  g_mem.Read32(0x4000, 0x1C08) == 10,
              "GetVersionEx 3.10");
        uint32_t heap = callApi("KERNEL", "HeapCreate", {0, 0, 0x1000, 0, 0});
        uint32_t block = callApi("KERNEL", "HeapAlloc",
                                 {(uint16_t)heap, 0, 0, 0, 64});
        uint32_t blockSize = callApi("KERNEL", "HeapSize",
                                     {(uint16_t)heap, 0, 0,
                                      (uint16_t)(block >> 16),
                                      (uint16_t)block});
        uint32_t heapFree = callApi("KERNEL", "HeapFree",
                                    {(uint16_t)heap, 0, 0,
                                     (uint16_t)(block >> 16),
                                     (uint16_t)block});
        callApi("KERNEL", "HeapDestroy", {(uint16_t)heap});
        check(heap && block && blockSize == 64 && heapFree == 1,
              "HeapCreate/HeapAlloc/HeapSize/HeapFree");
        uint32_t vmem = callApi("KERNEL", "VirtualAlloc",
                                {0, 0, 0, 0x1000, 0, 0x1000, 0, 0x0004});
        uint32_t vfree = callApi("KERNEL", "VirtualFree",
                                 {(uint16_t)(vmem >> 16), (uint16_t)vmem, 0,
                                  0, 0, 0x8000});
        check(vmem && vfree == 1, "VirtualAlloc/VirtualFree");
        uint32_t event = callApi("KERNEL", "CreateEvent", {0, 0, 1, 0, 0, 0});
        callApi("KERNEL", "SetEvent", {(uint16_t)event});
        uint32_t waited = callApi("KERNEL", "WaitForSingleObject",
                                  {(uint16_t)event, 0, 1000});
        check(event && waited == 0, "CreateEvent/SetEvent/WaitForSingleObject");
        if (event) callApi("KERNEL", "CloseHandle", {(uint16_t)event});
        uint32_t tls = callApi("KERNEL", "TlsAlloc", {});
        callApi("KERNEL", "TlsSetValue", {0, (uint16_t)tls, 0, 0x1234});
        uint32_t tlsVal = callApi("KERNEL", "TlsGetValue", {0, (uint16_t)tls});
        check(tlsVal == 0x1234, "TlsAlloc/TlsSetValue/TlsGetValue");
        callApi("KERNEL", "TlsFree", {0, (uint16_t)tls});
        putStr(0x1C40, "WIN16LAYER8");
        putStr(0x1C60, "OK8");
        callApi("KERNEL", "SetEnvironmentVariable",
                {0x4000, 0x1C40, 0x4000, 0x1C60});
        callApi("KERNEL", "GetEnvironmentVariable",
                {0x4000, 0x1C40, 0x4000, 0x1C80, 64});
        check(g_mem.ReadStr(0x4000, 0x1C80) == "OK8",
              "Set/GetEnvironmentVariable");
        // USER 選單預設項目 + 捲軸資訊
        uint32_t menu8 = callApi("USER", "CreateMenu", {});
        putStr(0x1CA0, "Open8");
        callApi("USER", "AppendMenu", {(uint16_t)menu8, 0, 801, 0x4000, 0x1CA0});
        callApi("USER", "SetMenuDefaultItem", {(uint16_t)menu8, 801, 0});
        uint32_t defItem = callApi("USER", "GetMenuDefaultItem",
                                   {(uint16_t)menu8, 0, 0});
        check(defItem == 801, "Set/GetMenuDefaultItem");
        callApi("USER", "DestroyMenu", {(uint16_t)menu8});
        // GDI 路徑 + 世界轉換
        uint32_t scrDc8 = callApi("USER", "GetDC", {0});
        uint32_t memDc8 = callApi("GDI", "CreateCompatibleDC",
                                  {(uint16_t)scrDc8});
        uint32_t bmp8 = callApi("GDI", "CreateCompatibleBitmap",
                                {(uint16_t)scrDc8, 60, 60});
        callApi("GDI", "SelectObject", {(uint16_t)memDc8, (uint16_t)bmp8});
        uint32_t objType = callApi("GDI", "GetObjectType", {(uint16_t)bmp8});
        callApi("GDI", "SetGraphicsMode", {(uint16_t)memDc8, 2});
        // XFORM identity: eM11=1 eM12=0 eM21=0 eM22=1 eDx=0 eDy=0
        float ident[6] = {1, 0, 0, 1, 0, 0};
        for (int i = 0; i < 6; ++i) {
            uint32_t bits;
            memcpy(&bits, &ident[i], 4);
            g_mem.Write32(0x4000, (uint16_t)(0x1CC0 + i * 4), bits);
        }
        uint32_t xfOk = callApi("GDI", "SetWorldTransform",
                                {(uint16_t)memDc8, 0x4000, 0x1CC0});
        uint32_t pathOk = callApi("GDI", "BeginPath", {(uint16_t)memDc8});
        callApi("GDI", "Rectangle", {(uint16_t)memDc8, 5, 5, 40, 40});
        callApi("GDI", "EndPath", {(uint16_t)memDc8});
        uint32_t strokeOk = callApi("GDI", "StrokePath", {(uint16_t)memDc8});
        check(objType == OBJ_BITMAP && xfOk == 1 && pathOk == 1 &&
                  strokeOk == 1,
              "GetObjectType/SetWorldTransform/BeginPath/StrokePath");
        callApi("GDI", "DeleteObject", {(uint16_t)bmp8});
        callApi("GDI", "DeleteDC", {(uint16_t)memDc8});
        callApi("USER", "ReleaseDC", {0, (uint16_t)scrDc8});
    }


    printf("[SELFTEST] %s（fail=%d）\n", fails ? "FAIL" : "ALL PASS", fails);
    return fails ? 1 : 0;
}

// ---------------------------------------------------------------------------
// 主程式
// ---------------------------------------------------------------------------
// Wine 下桌面初始化慢時第一次 CreateWindow 可能失敗（err=2），
// 先建一個隱藏視窗暖機、失敗重試，確保 user32 桌面就緒。
static void WarmUpDesktop() {
    WNDCLASSW wc{};
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = g_inst;
    wc.lpszClassName = L"Win16WarmUp";
    RegisterClassW(&wc);
    for (int i = 0; i < 480; ++i) {
        HWND h = CreateWindowExW(0, L"Win16WarmUp", L"", WS_POPUP,
                                 0, 0, 10, 10, nullptr, nullptr, g_inst,
                                 nullptr);
        if (h) { DestroyWindow(h); return; }
        Sleep(250);
    }
}

int main(int argc, char** argv) {
    g_inst = GetModuleHandleW(nullptr);
    WarmUpDesktop();
    SetConsoleOutputCP(65001);
    std::string exePath;
    bool selftest = false;
    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--selftest") selftest = true;
        else if (a == "--native-frame") g_win31Frame = false;
        else if (a == "--win31-frame") g_win31Frame = true;
        else if (a == "--quiet") g_logApi = false;
        else exePath = a;
    }
    if (selftest) return SelfTest();
    if (exePath.empty()) {
        printf("Win16 轉換層最小原型\n");
        printf("用法：Win16Layer.exe [--win31-frame|--native-frame] [--quiet] <Win16 exe>\n");
        printf("      Win16Layer.exe --selftest\n");
        printf("預設使用 Win3.1 風格視窗框，--native-frame 切回 Win11 原生框。\n");
        return 1;
    }
    std::string err;
    if (!LoadNE(exePath, err)) {
        printf("載入失敗：%s\n", err.c_str());
        return 2;
    }
    { size_t sl = exePath.find_last_of("\\/");
      if (sl != std::string::npos) g_dosBaseDir = exePath.substr(0, sl + 1); }
    // local heap 起點 = DGROUP 靜態資料尾（真實佈局
    // data|heap|stack）。舊版下限 0x2400 只適用 self-load
    // 壓縮 header minAlloc 不可信（第十二輪 Chinese
    // Solitaire）；一般程式套下限會讓 heap 落入 guest
    // 自管的 near heap/stack 區互相覆寫（第十九輪
    // NOTEPAD/CALENDAR 跳無效 segment 根因）
    g_localHeapNext = (uint16_t)((g_ne.autoDataMinAlloc + 15) & ~15);
    if (g_ne.selfLoad)
        g_localHeapNext = (uint16_t)std::max<int>(g_localHeapNext, 0x2400);
    // 第二十輪：DGROUP 佈局依 NE header（data|heap|stack），
    // 第十九輪固定 SP=0xBFFE/heap 上限 0xA000 使 Leonardo
    // （minAlloc 0xB590）首次 LocalAlloc 失敗、Chinese
    // Solitaire GlobalReAlloc 截掉 stack return address
    {
        uint32_t heapEnd = (uint32_t)g_ne.autoDataMinAlloc + g_ne.heapSize;
        uint32_t spCalc = heapEnd + g_ne.stackSize;
        uint32_t ceil = heapEnd;
        uint32_t room = spCalc > 0x800 ? spCalc - 0x800 : 0;
        if (room > ceil) ceil = std::min<uint32_t>(room, 0xA000);
        if (ceil < (uint32_t)g_localHeapNext + 0x400)
            ceil = (uint32_t)g_localHeapNext + 0x400;
        g_localHeapCeiling = std::min<uint32_t>(ceil, 0xF000);
    }
    if (g_ne.entrySeg < 1 || g_ne.entrySeg > (int)g_ne.segSelectors.size()) {
        printf("entry segment 不合法\n");
        return 2;
    }
    Cpu& c = g_cpu;
    c = Cpu{};
    c.CS() = g_ne.segSelectors[g_ne.entrySeg - 1];
    c.ip = g_ne.entryOff;
    uint16_t dataSel = 0;
    if (g_ne.autoDataSeg >= 1 && g_ne.autoDataSeg <= (int)g_ne.segSelectors.size())
        dataSel = g_ne.segSelectors[g_ne.autoDataSeg - 1];
    c.DS() = dataSel;
    // 入口 ES=PSP（SDK 規格）：MS CRT 在 InitTask 前就從
    // ES:0081 讀 command tail，ES=DGROUP 會把 DGROUP 字串
    // 當檔名（TEXTMAN 檔名亂碼根因，第十一輪）
    if (!g_mem.Valid(0x0AB0)) {
        g_mem.Set(0x0AB0, 0x100);
        g_mem.Write8(0x0AB0, 0x80, 0);
        g_mem.Write8(0x0AB0, 0x81, 0);
        if (!g_mem.Valid(0x0AB8)) g_mem.Set(0x0AB8, 0x100);
        g_mem.Write16(0x0AB0, 0x2C, 0x0AB8);
    }
    c.ES() = 0x0AB0;
    if (g_ne.stackSeg >= 1 && g_ne.stackSeg <= (int)g_ne.segSelectors.size()) {
        c.SS() = g_ne.segSelectors[g_ne.stackSeg - 1];
        if (g_ne.stackOff) c.SP() = g_ne.stackOff;
        else if (g_ne.stackSeg == g_ne.autoDataSeg) {
            // SP = minAlloc+heap+stack（真載入器佈局，第二十輪）
            uint32_t spCalc = (uint32_t)g_ne.autoDataMinAlloc +
                              g_ne.heapSize + g_ne.stackSize;
            c.SP() = (spCalc >= 0x1000 && spCalc <= 0xFFFE)
                         ? (uint16_t)spCalc : 0xBFFE;
        } else c.SP() = 0xBFFE;
    } else {
        // stack 在 auto data segment 尾端
        c.SS() = dataSel;
        c.SP() = 0xFFFE;
    }
    // KERNEL 呼叫 entry 的規格（SDK）：AX=0 BX=stack size
    // CX=heap size DI=hInstance SI=hPrevInstance ES=PSP DS=DGROUP，
    // stack 上只有 far return address；WinMain 參數由 CRT 啟動段
    // 用 InitTask 暫存器自行組裝。舊版預 push WinMain 參數會讓
    // MFC/CRT 啟動段 stack 佈局錯位（TEXTMAN 跳入無效 segment）。
    c.AX() = dataSel;  // Borland/Delphi entry 以 AX=DGROUP 為慣例
    c.BX() = g_ne.stackSize;
    c.CX() = g_ne.heapSize;
    c.DI() = g_ne.handle ? g_ne.handle : FAKE_HINSTANCE;
    c.SI() = 0;
    c.Push16(SEL_SENTINEL);
    c.Push16(0);
    Logf("開始執行 guest：CS:IP=%04X:%04X DS=%04X SS:SP=%04X:%04X frame=%s\n",
         c.CS(), c.ip, c.DS(), c.SS(), c.SP(),
         g_win31Frame ? "Win3.1" : "native");
    long guard = 0;
    uint32_t trace[16] = {};
    int tracePos = 0;
    while (!c.halted && c.CS() != SEL_SENTINEL) {
        trace[tracePos++ & 15] = ((uint32_t)c.CS() << 16) | c.ip;
        if (c.CS() != SEL_THUNK && !g_mem.Valid(c.CS())) {
            Logf("[MAIN] 跳到無效 segment %04X:%04X SS:SP=%04X:%04X BP=%04X DS=%04X\n",
                 c.CS(), c.ip, c.SS(), c.SP(), c.BP(), c.DS());
            for (int i = 0; i < 16; ++i) {
                uint32_t t = trace[(tracePos + i) & 15];
                Logf("  trace[%d] %04X:%04X\n", i, t >> 16, t & 0xFFFF);
            }
            c.halted = true;
            c.fault = "跳到無效 segment";
            break;
        }
        if (++guard > 500000000L) {
            Logf("指令數超過上限，停機 now=%04X:%04X SS:SP=%04X:%04X "
                 "BP=%04X DS=%04X\n",
                 c.CS(), c.ip, c.SS(), c.SP(), c.BP(), c.DS());
            for (int i = 0; i < 16; ++i) {
                uint32_t t = trace[(tracePos + i) & 15];
                Logf("  trace[%d] %04X:%04X\n", i, t >> 16, t & 0xFFFF);
            }
            break;
        }
        // 忙迴圈診斷：每 200 萬指令印目前位置（TEXTMAN 卡點定位）
        if ((guard % 500000L) == 0)
            Logf("[MAIN] %ldK 指令 now=%04X:%04X SS:SP=%04X:%04X BP=%04X\n",
                 guard / 1000L, c.CS(), c.ip, c.SS(), c.SP(), c.BP());
        if (!StepWithThunk()) break;
    }
    if (c.halted) {
        Logf("guest 停機：%s\n", c.fault.c_str());
        // 停機診斷呈現（第十三輪）：缺檔後 guest 除零等情形，
        // 明示停機原因與最近開啟失敗的檔案，不偽造虛擬檔案
        if (c.fault.find("VB runtime") == std::string::npos &&
            c.fault.find("INT21 AH=00") == std::string::npos &&
            c.fault.find("INT21 AH=4C") == std::string::npos) {
            std::wstring msg = L"Win16 程式已停機：\n" +
                               ToWide(c.fault) + L"\n";
            if (!g_lastFileFail.empty())
                msg += L"最近開啟失敗的檔案：" + ToWide(g_lastFileFail) +
                       L"\n（樣本包缺檔時請把合法取得的檔案放到 exe 同目錄）\n";
            MessageBoxW(nullptr, msg.c_str(), L"Win16 轉換層診斷",
                        MB_OK | MB_ICONEXCLAMATION);
        }
    }
    else
        Logf("guest 結束，exit code（AX）=%u\n", c.AX());
    return c.halted ? 3 : 0;
}
