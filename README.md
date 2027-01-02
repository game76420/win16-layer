# Win16 轉換層（第三十二輪）

讓 16 位元 Windows 3.1（NE 格式）exe 在 Windows 11 上透過轉換層開出真視窗。
64 位元 Windows 沒有 NTVDM、CPU long mode 也沒有 VM86，所以走
**API 轉換層**路線：NE 載入器 + x86-16 CPU 模擬 + Win16 API thunk 轉 Win32，
不是整機模擬。視窗是 Win11 桌面上的真視窗，預設使用 **Win3.1 風格視窗框**。

> 這是子集原型，不宣稱能跑任意程式。未實作的 opcode 會記錄 CS:IP 與 opcode 後停機，
> 未實作的 API 會記錄模組與名稱/ordinal 並回傳 0，不假裝支援。

## 架構

```
Win16 exe (NE)
  │  NE 載入器：segment/entry/module ref/imported names/nonresident names
  │  relocation：internal ref、import by name/ordinal（OS fixup 標示未支援）
  │  resource table：選單/對話框/字串表/圖示/游標/點陣圖資源
  │  guest DLL：LoadLibrary 載入 NE DLL（entry table 匯出、import 遞迴解析、
  │             LibEntry/WEP），系統 DLL 名稱攔截為宿主 API
  ▼
模擬記憶體（selector -> segment，segment:offset 定址）
  │  x86-16 CPU 模擬子集 + 386 擴充（66h/67h、EAX 等 32 位元暫存器、0F 子集）
  │  + x87 FPU 子集（D8-DF，堆疊以 double 保存）
  │  far call 到 thunk segment F000:xxxx 時攔截
  ▼
API 分派（Pascal 慣例：參數左至右 push、callee 清 stack，DX:AX 回傳）
  │  字串 far pointer 從模擬記憶體讀取，Big5/CP950 轉寬字元
  ▼
Win32 API（真視窗、真控制項、真訊息迴圈）
  ▲
  │  WndProc/DlgProc 回呼：Win32 訊息 push 參數跳回模擬器執行 guest 程序，
  │  retf 到 sentinel 位址返回，CPU 狀態保存/還原、可重入
  │  WM_COMMAND 通知轉換 Win16 格式（wParam=id, lParam=MAKELONG(hwnd,code)）
```

## Win3.1 風格視窗框

預設開啟。宿主 frame 視窗自繪標題列／按鈕／邊框／選單列並包住 guest 子視窗
（不依賴作業系統 non-client area，Win11 與 Wine 外觀一致）：

- 標題列作用中深藍底白字置中、非作用中灰底，粗邊框
- 左邊系統選單方塊按鈕（粗橫槓），點了跳出繁中選單：
  還原／移動／大小／最小化／最大化／關閉（實際作用）
- 右邊最小化 ▼、最大化 ▲（最大化後變還原雙三角），點擊實際作用
- **選單列**（第二輪）：guest 選單掛在標題列下方，灰底黑字，
  點選單項目跳出子選單，WM_COMMAND 回呼 guest
- 拖曳標題列移動、邊框拖曳縮放、標題列右鍵系統選單
- `--native-frame` 切回 Win11 原生框；`--win31-frame` 明確開啟（預設）

## 第二輪新增

| 項目 | 內容 |
|---|---|
| KERNEL 記憶體 | GlobalAlloc/Free/Lock/Unlock/ReAlloc/Size/Handle/Flags（handle=selector，guest 可 far 讀寫）、LocalAlloc/Free/Lock/Unlock/Size/ReAlloc/Handle（auto data segment 內 local heap，handle=offset）、GetFreeSpace、GetWinFlags、GetCurrentTask |
| 資源載入 | NE resource table 解析；LoadString（字串表）、LoadMenu（選單範本）、LoadBitmap（DIB）、LoadIcon/LoadCursor（查資源、回傳 handle，圖示繪製未實作）、FindResource/LoadResource/LockResource/FreeResource/SizeofResource |
| 選單 | CreateMenu/CreatePopupMenu/AppendMenu/InsertMenu/DeleteMenu/RemoveMenu/CheckMenuItem/EnableMenuItem/GetSubMenu/GetMenu/SetMenu/TrackPopupMenu/DestroyMenu/DrawMenuBar |
| 控制項 | CreateWindow 支援 BUTTON/EDIT/STATIC/LISTBOX/COMBOBOX/SCROLLBAR 轉 Win32 控制項；WM_COMMAND 通知（BN_CLICKED 等）；GetDlgItem、SetDlgItemText/GetDlgItemText、SendDlgItemMessage、CheckDlgButton/IsDlgButtonChecked、SetDlgItemInt/GetDlgItemInt；SendMessage 字串訊息轉換（WM_SETTEXT/WM_GETTEXT、LB_ADDSTRING/INSERTSTRING/GETTEXT、CB_ADDSTRING/INSERTSTRING/GETLBTEXT，其餘數值訊息直通） |
| 對話框 | DialogBox/DialogBoxParam/CreateDialog/CreateDialogParam 從 RT_DIALOG 範本建立（解析 DLGTEMPLATE：caption、DS_SETFONT、控制項 atom 類別）；DlgProc 回呼、WM_INITDIALOG、EndDialog、modal 迴圈（父視窗 disable） |
| GDI 擴充 | CreatePen/CreateSolidBrush/CreateHatchBrush/DeleteObject/SelectObject（prev handle 追蹤）、Rectangle/Ellipse/RoundRect/LineTo/MoveTo/Polygon/Polyline、SetTextColor/SetBkColor/GetTextColor/GetBkColor/SetBkMode、GetTextExtent、BitBlt/PatBlt、SetPixel/GetPixel、CreateCompatibleDC/CreateCompatibleBitmap/DeleteDC、GetDeviceCaps、SetROP2；USER GetSystemMetrics |
| 檔案 I/O | OpenFile/_lopen/_lcreat/_lread/_lwrite/_lclose/_llseek 對映宿主檔案；lstrlen/lstrcpy/lstrcat/lstrcmp/lstrcmpi |
| 視窗雜項 | GetWindowText/Length、EnableWindow/IsWindowEnabled、SetFocus/GetFocus、GetActiveWindow、IsWindow、GetParent、GetDlgCtrlID、InvalidateRect、GetWindowRect、MoveWindow、SetTimer/KillTimer、ClientToScreen/ScreenToClient |

第一輪 API（視窗/訊息/TextOut 等 28 支）保留，Win3.1 框與
`--native-frame` 開關保留。

## 第三輪新增

| 項目 | 內容 |
|---|---|
| guest DLL 載入 | LoadLibrary/FreeLibrary/GetProcAddress/MakeProcInstance/FreeProcInstance；NE DLL 解析（segment、entry table 匯出 by name/ordinal、resident/nonresident names）、import 遞迴解析（系統 API 走 thunk、guest DLL 直接寫匯出 far ptr）、LibEntry 呼叫（hInstance/wDataSeg/wHeapSize/cmdline）、FreeLibrary refcount 歸零呼叫 WEP；系統 DLL 名稱（KERNEL/USER/GDI/COMMDLG/SHELL/KEYBOARD 等）攔截不載入真檔，未知 DLL 從 guest exe 同目錄找 .DLL |
| 剪貼簿 | OpenClipboard/CloseClipboard/EmptyClipboard/SetClipboardData/GetClipboardData/IsClipboardFormatAvailable/CountClipboardFormats/EnumClipboardFormats/RegisterClipboardFormat/GetClipboardOwner；CF_TEXT 與宿主剪貼簿互通（Big5↔Unicode），其他格式記錄未支援 |
| 圖示/游標繪製 | LoadIcon/LoadCursor 從 RT_ICON/RT_GROUP_ICON/RT_CURSOR 資源解析 DIB（XOR+AND mask）建立真 HICON/HCURSOR；DrawIcon、DestroyIcon、SetCursor、DestroyCursor；視窗類別圖示顯示在 Win3.1 框系統選單方塊上；系統圖示/游標（hInstance=NULL）對映宿主 stock |
| GDI 字型 | CreateFont/CreateFontIndirect（LOGFONT16 轉換）選入 DC、GetTextMetrics（TEXTMETRIC16）、GetTextFace、DrawText（DT_LEFT/CENTER/WORDBREAK/CALCRECT 等格式直通宿主）、SetMapMode/GetMapMode、SetViewportOrg/Ext、SetWindowOrg/Ext、GetBkMode、SetTextAlign/GetTextAlign |
| COMMDLG 子集 | GetOpenFileName/GetSaveFileName 轉 Win32 通用對話框（OPENFILENAME16 結構欄位轉換、filter 雙 null 字串、回寫檔名/標題/nFilterIndex/nFileOffset/nFileExtension；hook/template 旗標遮掉不支援）、ChooseColor/ChooseFont（CHOOSECOLOR16/CHOOSEFONT16 轉換）、GetFileTitle |
| KERNEL 補強 | atom（InitAtomTable/AddAtom/DeleteAtom/FindAtom/GetAtomName + Global 系列共用一張表）、INI（GetProfileString/WriteProfileString/GetProfileInt/GetPrivateProfileString/WritePrivateProfileString/GetPrivateProfileInt，自行解析 INI 保留 Big5 位元組，WIN.INI 對映 guest exe 目錄）、GetTickCount/GetCurrentTime |
| ordinal 對照 | 新增第三輪 API ordinal 並修正舊表錯誤（USER ShowWindow=42、DestroyWindow=53、UpdateWindow=124、SetWindowText=37；GDI SetBkColor=1、SetTextColor=9、GetDeviceCaps=80），多數以 Wine spec 公開文件核對（LoadLibrary=95、剪貼簿 137-142/193、CreateFont=56、COMMDLG 1/2/5/15/27、atom 68-72、profile 57-59/127-129 等）；少數標示推定（GetTickCount、Count/Enum/RegisterClipboardFormat、DestroyIcon/Cursor） |

## 第四輪新增

| 項目 | 內容 |
|---|---|
| GDI 補強 | StretchBlt/SetStretchBltMode/GetStretchBltMode、區域（CreateRectRgn/CreateEllipticRgn/CreateRoundRectRgn/CreatePolygonRgn/CombineRgn/SelectClipRgn/GetClipBox/GetRgnBox/PtInRegion/RectInRegion/OffsetRgn/EqualRgn/SetRectRgn）、調色盤（CreatePalette/SelectPalette/RealizePalette/GetPaletteEntries/SetPaletteEntries/AnimatePalette/GetNearestPaletteIndex/GetNearestColor/ResizePalette）、CreatePatternBrush/CreateBitmap/CreateBitmapIndirect/CreateDIBitmap/StretchDIBits/SetDIBitsToDevice/GetObject（BITMAP/PEN）、FloodFill/ExtFloodFill、Arc/Pie/Chord、GetCurrentPosition |
| 輸入訊息 | 鍵盤 WM_KEYDOWN/UP/CHAR/SYSKEY/DEADCHAR（VK 與 lParam 格式直通，WM_CHAR 非 ASCII 以 Big5 逐 byte 送出）、滑鼠 WM_MOUSEMOVE/LBUTTON/RBUTTON/MBUTTON down/up/dblclk（座標與 MK 旗標）、WM_SETCURSOR、WM_ACTIVATE/ENABLE/SHOWWINDOW/ERASEBKGND；Win3.1 框啟用/點擊時把鍵盤焦點交給 guest 子視窗 |
| 計時器回呼 | SetTimer 帶 TimerProc far ptr 時以 host timer callback 回呼 guest（MakeProcInstance 路徑），KillTimer 對映清除；無 proc 時維持 WM_TIMER 訊息 |
| 列印 | PrintDlg（PRINTDLG16 結構轉換、回寫 hDC/頁碼/份數）、StartDoc/StartPage/EndPage/EndDoc/AbortDoc/SetAbortProc/Escape、CreateDC/ResetDC；無真印表機時以相容 DC 模擬並記錄，呼叫鏈可驗證、未真印（部分實作） |
| DDE 基本 | DDEML 子集：DdeInitialize/Uninitialize/Connect/Disconnect/ClientTransaction/CreateStringHandle/FreeStringHandle/QueryString/NameService/GetLastError/GetData/AccessData/UnaccessData/FreeDataHandle；Connect 先找標題含 service 的 guest 視窗送 WM_DDE_INITIATE（傳統路徑），已註冊 service 走 loopback 最小路徑，XTYP_REQUEST 回資料 handle；完整 DDEML 對話（advise/ poke ack 等）未完成（部分實作） |
| COMMDLG 補 | FindText/ReplaceText（FINDREPLACE16 結構轉換、FINDMSGSTRING 通知同步回 guest 結構並回呼 WndProc）、CommDlgExtendedError |
| USER 補強 | GetAsyncKeyState/GetKeyState/GetKeyboardState/SetKeyboardState、GetCursorPos/SetCursorPos/ClipCursor/GetClipCursor、GetWindowLong/SetWindowLong/GetWindowWord/SetWindowWord（GWL_WNDPROC 覆寫回呼、STYLE/EXSTYLE/ID/PARENT/HINSTANCE）、EnumWindows/EnumChildWindows（guest enum proc 回呼）、GetWindow/IsWindowVisible/BringWindowToTop/SetForegroundWindow/SetActiveWindow/GetForegroundWindow/GetDesktopWindow/GetCapture/SetCapture/ReleaseCapture/IsIconic/IsZoomed/OpenIcon/CloseWindow、RegisterWindowMessage |

## 第五輪新增

| 項目 | 內容 |
|---|---|
| CPU 386 擴充 | 66h operand-size／67h address-size prefix、EAX..EDI 32 位元暫存器與運算（ALU／INC／DEC／PUSH／POP／PUSHA／PUSH imm32／IMUL imm／MUL／DIV 32 位元／string ops／LOOP ECX）、MOVZX／MOVSX、SETcc、Jcc rel16/rel32、BT／BTS／BTR／BTC（reg 與 imm）、SHLD／SHRD、IMUL reg,r/m、CMPXCHG、XADD、BSF／BSR、BSWAP、LSS／LFS／LGS、PUSH／POP FS／GS、FS／GS segment override、CWDE／CDQ、CPUID 基本回應；67h SIB 定址（有效位址截斷為 segment 內 offset）。FPU（D8-DF）仍未支援、記錄停機 |
| MMSYSTEM 音效 | PlaySound／sndPlaySound（WAV 檔、SND_MEMORY、SND_RESOURCE 的 WAVE 資源、SND_ALIAS、async/loop/purge）、waveOutOpen／PrepareHeader／Write／UnprepareHeader／Reset／Close／GetNumDevs（WAVEFORMAT16/WAVEHDR16 轉換，資料複製到宿主緩衝）、mciSendString 子集（open/play/stop/pause/close/status 等轉宿主 MCI，部分實作）、timeGetTime |
| SHELL | ShellExecute（轉宿主，結果 >32 回傳假 instance）、DragAcceptFiles／DragQueryFile／DragFinish（宿主拖放檔案轉 guest handle + WM_DROPFILES 回呼，含拖到 Win3.1 框轉送）、ExtractIcon 基本（ExtractIconEx 小圖示／計數） |
| MDI 基本 | MDICLIENT 預定義類別（CLIENTCREATESTRUCT 解析）、WM_MDICREATE／DESTROY／ACTIVATE／NEXT／RESTORE／MAXIMIZE／TILE／CASCADE／GETACTIVE（MDICREATESTRUCT16 解析、子視窗宿主化、WM_MDIACTIVATE／WM_CHILDACTIVATE 回呼）、DefFrameProc（WM_SIZE 佈局、WM_SETFOCUS、Window 選單命令啟用子視窗，部分實作）、DefMDIChildProc（WM_CLOSE 轉 WM_MDIDESTROY、啟用，部分實作）、TranslateMDISysAccel（F6 下一個）。MDI 子視窗標題列為宿主原生樣式，選單合併（WM_MDISETMENU）未實作 |
| USER 補強 | 捲軸 SetScrollPos／GetScrollPos／SetScrollRange／GetScrollRange／ShowScrollBar／EnableScrollBar／ScrollWindow（WM_HSCROLL／WM_VSCROLL 參數轉 Win16 格式；frame 子視窗保留 WS_HSCROLL／WS_VSCROLL）、SetWindowsHook／UnhookWindowsHook（WH_KEYBOARD／WH_MOUSE 回呼 guest，MOUSEHOOKSTRUCT16 轉換；CallNextHook 為基本空操作，部分實作）、GetClassInfo／GetClassName／AdjustWindowRect／MapWindowPoints／ChildWindowFromPoint／GetTopWindow／WindowFromPoint |
| KERNEL 補強 | GetModuleUsage、GetExeVersion、AllocDStoCSAlias／AllocCSToDSAlias（alias selector 與原 selector 共用記憶體）、__AHINCR／__AHSHIFT 匯入常數（relocation 指向常數段，值 8／3 與 selector 配置間隔一致）、GetDOSEnvironment、GetTempFileName、GetTempDrive、GetWindowsDirectory／GetSystemDirectory、GetDriveType |

## 第六輪新增

| 項目 | 內容 |
|---|---|
| FPU x87 子集 | D8-DF opcode：fld/fst/fstp（m32/m64/tbyte 與整數 m16/m32/m64、packed BCD）、fadd/fsub/fmul/fdiv（含 reverse 與 pop 形式）、fcom/fcomp/fcompp/fucom/fucomp/fucompp、fucomi/fcomi/fucomip/fcomip（設定 EFLAGS）、fstsw/fstcw/fldcw（RC 捨入模式）、fild/fist/fistp、fld1/fldz/fldpi 等常數、fsqrt/fabs/fchs、fxch、finit/fnclex、fsin/fcos/fsincos/fptan/fpatan/f2xm1/fyl2x/fyl2xp1/frndint/fscale/fprem/fprem1/fxtract、fldenv/fstenv/frstor/fsave（環境近似）、ffree。**堆疊以 double 保存，80 位元 extended 載入/儲存時轉換，精度上限約 15-16 位十進位數字（明標限制）**；未支援 FPU 指令記錄停機。回呼（WndProc 等）與主程式共用 FPU 狀態 |
| 快捷鍵 | LoadAccelerators（RT_ACCELERATOR 資源解析，每筆 5 bytes）、CreateAcceleratorTable/CopyAcceleratorTable/DestroyAcceleratorTable、TranslateAccelerator（FVIRTKEY/ASCII、FSHIFT/FCONTROL/FALT 比對，命中送 WM_COMMAND）；修飾鍵優先用 GetMessage/PeekMessage 取訊息當下的快照 |
| 中繼檔 | CreateMetaFile/CloseMetaFile/PlayMetaFile/DeleteMetaFile/GetMetaFile/CopyMetaFile/GetMetaFileBits/SetMetaFileBits，經宿主 GDI 記錄/重播真 WMF（guest 繪圖呼叫直接記錄進宿主中繼檔 DC） |
| USER 批次補強（72 支） | PeekMessage/WaitMessage/ReplyMessage/InSendMessage/GetInputState/GetQueueStatus、GetWindowPlacement/SetWindowPlacement、GetMenuState/GetMenuString/GetMenuItemID/GetMenuItemCount/ModifyMenu/SetMenuItemBitmaps、DrawFocusRect/FillRect/FrameRect/InvertRect、DrawIconEx/CreateIcon/CreateCursor/GetIconInfo、caret 全組（Create/Destroy/Show/Hide/SetPos/GetPos/SetBlinkTime/GetBlinkTime）、GetDoubleClickTime/SetDoubleClickTime/SwapMouseButton、GetSysColor/SetSysColors、GetFreeSystemResources（固定估計值，部分實作）、IsChild/GetLastActivePopup/AnyPopup/MessageBeep/FlashWindow/GetWindowTask/LockWindowUpdate/RedrawWindow/ValidateRect/GetUpdateRect/GetUpdateRgn/ScrollDC、矩形工具（SetRect/SetRectEmpty/IsRectEmpty/CopyRect/EqualRect/InflateRect/OffsetRect/IntersectRect/UnionRect/SubtractRect/PtInRect）、字元工具（CharUpper/CharLower/CharUpperBuff/CharLowerBuff/IsCharAlpha/IsCharAlphaNumeric/IsCharUpper/IsCharLower，ASCII 子集、Big5 位元組不轉換） |
| GDI 批次補強（40 支） | ExtTextOut/GetCharWidth/GetTextExtentPoint/SetTextJustification、GetCurrentObject/UnrealizeObject、DPtoLP/LPtoDP、GetViewportExt/GetWindowExt/GetViewportOrg/GetWindowOrg/OffsetViewportOrg/OffsetWindowOrg/ScaleViewportExt/ScaleWindowExt、GetBrushOrg/SetBrushOrg、GetROP2/GetPolyFillMode/SetPolyFillMode、CreatePenIndirect/CreateBrushIndirect、SaveDC/RestoreDC、SetMapperFlags、CreateDiscardableBitmap、GetBitmapBits/SetBitmapBits、SetDIBits/GetDIBits、CreateDIBSection（基本版：guest bits 段與宿主 DIB 在 BitBlt/StretchBlt 時同步，部分實作）、中繼檔 8 支（見上） |
| KERNEL 批次補強（19 支） | GlobalCompact/GlobalLRUNewest/GlobalLRUOldest/LocalCompact、Yield、SetErrorMode、GetNumTasks、GlobalNotify/LocalNotify、GlobalPageLock/GlobalPageUnlock/GlobalFix/GlobalUnfix、LocalInit、lstrcpyn、OutputDebugString、DebugBreak、FatalExit、WinExec |


## 第七輪新增（大輪次，新增 298 支）

| 項目 | 內容 |
|---|---|
| KERNEL（59 支） | 任務/模組/selector（GetCurrentPDB、SetHandleCount、AllocSelector、PrestoChangoSelector、FreeSelector、Get/SetSelectorBase、Get/SetSelectorLimit、CreateSelector、LockSegment/UnlockSegment、DefineHandleTable、LoadModule、GlobalDosAlloc/GlobalDosFree）、Catch/Throw（改寫 stack 跳回 Catch 點）、檔案（_hread/_hwrite、GetFileAttributes 對映、Get/SetHandleCount）、Ansi 字串（AnsiUpper/Lower/Next/Prev/UpperBuff/LowerBuff，Big5 雙位元組步進）、資源（AccessResource、AllocResource、SetResourceHandler）、INI section（Get/WritePrivateProfileSection、GetProfileSection）、wvsprintf、COMM 串列組（OpenComm/CloseComm/ReadComm/WriteComm/BuildCommDCB/GetCommState/SetCommState 等，無真串列裝置時 OpenComm 回 0xFFFE）、Dos3Call（INT 21h 子集：AH=30 版本、25/35 向量記錄、40/3F 寫讀檔、3E 關檔、42 seek、2A 日期、2C 時間，其餘 carry+AX=1，部分實作） |
| USER（75 支） | DeferWindowPos 組（Begin/Defer/End，Win3.1 框目標自動轉 frame）、GetNextWindow、GetLastActivePopup、AnyPopup、CascadeWindows/TileWindows/ArrangeIconicWindows、GetSystemMenu、HiliteMenuItem、DrawMenuBar 改真重繪 frame 選單列、PostAppMessage、GetMessagePos/Time/ExtraInfo、鍵盤對映組（VkKeyScan、MapVirtualKey、ToAscii、GetKeyboardType、OemKeyScan、GetKBCodePage、EnableHardwareInput）、剪貼簿 viewer chain（SetClipboardViewer/ChangeClipboardChain/GetClipboardViewer/GetOpenClipboardWindow/GetPriorityClipboardFormat）、ScrollWindow/ScrollDC、RedrawWindow、LockWindowUpdate、GetUpdateRect/GetUpdateRgn、ExcludeUpdateRgn、對話框間接組（CreateDialogIndirect/DialogBoxIndirect、GetNextDlgTabItem/GroupItem、MapDialogRect、GetDialogBaseUnits）、SystemParametersInfo、ExitWindows/ExitWindowsExec（只記錄不真關機、回傳 0，部分實作）、MessageBeep、FlashWindow、SetSysModalWindow/GetSysModalWindow、Set/Get/RemoveProp、Set/GetClassWord、FindWindow、wvsprintf 對應 USER 版、LoadMenuIndirect、SetCursorPos/GetCursorPos 補強 |
| GDI（49 支） | MaskBlt、PlgBlt、Set/GetBitmapDimension、CreateDIBPatternBrush、EnumObjects/EnumFontFamilies/EnumFonts 回呼 guest（字型清單為宿主常用字型，部分實作）、GetFontData、CreateScalableFontResource（誠實回傳 0 失敗，部分實作）、AddFontResource/RemoveFontResource、GetOutlineTextMetrics（結構近似，部分實作）、GetCharABCWidths、GetKerningPairs、GetAspectRatioFilter、FillRgn/FrameRgn/InvertRgn/PaintRgn、ExtSelectClipRgn、GetRandomRgn、OffsetClipRgn、IntersectClipRect/ExcludeClipRect、PtVisible/RectVisible、SetMetaRgn、GetClipRgn、GetSystemPaletteEntries/GetSystemPaletteUse/SetSystemPaletteUse、UpdateColors、Get/SetColorAdjustment、CreateHalftonePalette、GetDeviceGammaRamp/SetDeviceGammaRamp（Win32 GDI 擴充宿主對映，Win16 無此 API，部分實作）、TabbedTextOut/GetTabbedTextExtent |
| MMSYSTEM（90 支） | waveIn 組、midiOut/midiIn 組、aux 組、joy 組（joyGetPos 等）、mciSendCommand 子集（參數結構近似，部分實作）、mmio 組（mmioOpen/Read/Write/Close/Seek/Descend/Ascend/CreateChunk 等；mmioInstallIOProc guest proc 未支援回 0，部分實作）、timeBeginPeriod/timeEndPeriod、timeSetEvent（宿主 SetTimer 近似，部分實作）、waveOut 補強（Pause/Restart/Reset/BreakLoop/GetPosition/SetPitch/SetPlaybackRate 等）。多經宿主 winmm 呼叫，無裝置時回 MMSYSERR 錯誤碼（實作分派、非假成功） |
| SHELL/VER/LZ（25 支） | ShellAbout、FindExecutable、RegCreateKey/RegSetValue/RegQueryValue/RegCloseKey/RegDeleteKey（宿主 registry）、GetFileVersionInfoSize/GetFileVersionInfo/VerQueryValue/VerFindFile/VerInstallFile（VER.DLL，轉宿主 version API）、LZStart/LZDone/LZInit/LZOpenFile/LZRead/LZSeek/LZCopy/LZClose/GetExpandedName（LZEXPAND，支援未壓縮直通與 SZDD LZ77 解壓：header 14 bytes、window 4096） |
| MDI 選單合併 | WM_MDISETMENU 真合併 frame menu＋window menu 副本，window menu 末端附加分隔線與子視窗清單（idFirstChild 起、active 打勾、文字「N 標題」），掛到 frame 的 Win3.1 框選單列（或 native SetMenu），回傳 merged menu handle；WM_MDIREFRESHMENU 重繪 frame |
| DDE advise/poke | DdeClientTransaction 新增 XTYP_ADVSTART/ADVSTOP ack、XTYP_POKE/EXECUTE 存 payload 並 ack、通知 server 視窗 WM_DDE_DATA；XTYP_REQUEST 原行為保留。順修參數表 DdeClientTransaction 28→26 bytes |

## 第八輪新增（大輪次，新增 514 支）

| 項目 | 內容 |
|---|---|
| ordinal 對照校正 | 以 Wine 公開 spec 的 resident names 匯出表（krnl386/user/gdi/commdlg/shell/mmsystem/ddeml/ver/lzexpand/ole2/compobj/olecli/olesvr/storage/winsock/toolhelp/keyboard/win32s16）逐筆核對，取代前七輪推定值：既有表 157 筆衝突全數修正（如 USER TranslateMessage=109、DispatchMessage=114、SendMessage=111；KERNEL LocalAlloc=5、_lopen=85、GetModuleHandle=47），對照表擴為 1113 筆。Win32 專有名稱（CharUpper、CreateAcceleratorTable、MaskBlt、Win32s 批次等 162 支）無 Win16 ordinal，不登錄、明標。by ordinal import 路徑實測（test16v8 以 USER.#13 GetTickCount、KERNEL.#47 GetModuleHandle 呼叫，reloc flags=1） |
| OLE 基本（OLE2 88＋COMPOBJ 43＋OLECLI 49＋OLESVR 11＋STORAGE 7） | OleInitialize/OleUninitialize、CoInitialize/CoUninitialize 計數、Ole/CoBuildVersion（2.01）、CoCreateGuid（時間+計數近似，非密碼學隨機，明標）、StringFromGUID2/CLSIDFromString/IIDFromString/StringFromCLSID/ProgIDFromCLSID/CLSIDFromProgID（未知回 REGDB_E_CLASSNOTREG）、IsEqualGUID、CoFileTime 轉換、CoGetMalloc/OleGetMalloc（假 IMalloc far ptr）、剪貼簿狀態、OleTranslateAccelerator（S_FALSE）、Register/RevokeDragDrop（記錄成功、實際拖放未接，部分）、OleRun/IsRunning/LockRunning（記錄，部分）、CreateStreamOnHGlobal/CreateILockBytesOnHGlobal（假介面指標，部分）、OLECLI/OLESVR 版本與 ClientDoc/ServerDoc 登錄（OleRegisterServerDoc/RevokeServerDoc 真登錄）。物件建立類（OleCreateFromFile/OleCreate/OleLoad/OleSave/OleDraw/DoDragDrop、Stg* 複合文件、Moniker/BindCtx/RunningObjectTable、Read/WriteClassStg 等）誠實回 E_NOTIMPL（0x80004001，部分實作，不假成功）；StgIsStorageFile 只查檔案存在 |
| WinSock 基本（WINSOCK 47 支） | WINSOCK.DLL 攔截轉宿主 Winsock（ws2_32）：WSAStartup（WSADATA16 佈局寫入）/WSACleanup/WSAGet/SetLastError、socket/bind/listen/accept/connect/send/recv/sendto/recvfrom/closesocket/shutdown、getpeername/getsockname/getsockopt/setsockopt/ioctlsocket/select（fd_set16 轉換）/__WSAFDIsSet、htonl/ntohl/htons/ntohs、inet_addr/inet_ntoa、gethostbyname/gethostbyaddr/getprotobyname/number/getservbyname/port/gethostname（hostent/servent/protoent 在 guest 靜態段組裝 far ptr 欄位）、sockaddr_in 16 bytes 直接複製、socket handle 對映 guest uint16。WSAAsync* 與 WSASetBlockingHook 為部分實作（回假 task handle，guest 不會收到完成訊息，明標） |
| TOOLHELP（35 支） | TimerCount、MemoryRead/MemoryWrite（dwAddress 以 sel:off far ptr 解讀模擬記憶體）、GlobalHandleToSel、TaskGetCSIP 為真實作；Global/Local/Module/Task/StackTrace/Class 列舉、SystemHeapInfo、MemManInfo 為近似填寫（Next 回 0，部分）；NotifyRegister/UnRegister、InterruptRegister/UnRegister、ToolHelpHook 回 1（部分；ToolHelpHook 未在 Wine spec 匯出表找到，屬推定入口明標）；TerminateApp/TaskSetCSIP/TaskSwitch 誠實回失敗 |
| USER 補強（35 支） | GetWindowModuleFileName、GetShellWindow、SwitchToThisWindow、LockSetForegroundWindow、AttachThreadInput、GetGUIThreadInfo、TrackMouseEvent、Get/SetScrollInfo、Get/SetMenuDefaultItem、Get/SetMenuItemInfo、InsertMenuItem、CheckMenuRadioItem、MenuItemFromPoint（座標命中近似回 -1，部分）、EndMenu、Get/SetMenuContextHelpId、Get/SetWindowContextHelpId、GetWindowThreadProcessId、IsHungAppWindow、ChildWindowFromPointEx、RealChildWindowFromPoint、GetAncestor、GetWindowInfo、BlockInput、GetLastInputInfo、DrawAnimatedRects、GetScrollBarInfo/GetTitleBarInfo/GetComboBoxInfo/GetMenuBarInfo/GetListBoxInfo（結構近似，部分） |
| GDI 補強（43 支） | GetDCEx、GetObjectType、ExtCreatePen、Get/SetBrushOrgEx、CreateFontIndirectEx、AddFontMemResourceEx（真呼叫宿主）、GetFontUnicodeRanges、GetGlyphOutline、GetTextCharset/GetTextCharsetInfo、GetFontLanguageInfo、TranslateCharsetInfo、GetCharacterPlacement（近似，部分）、PolyTextOut、PolyPolyline、AngleArc、Set/GetArcDirection、Set/GetMiterLimit、路徑組（BeginPath/EndPath/StrokePath/FillPath/StrokeAndFillPath/SelectClipPath/FlattenPath/WidenPath/GetPath/PathToRegion/CloseFigure/AbortPath）、Set/GetGraphicsMode、Set/Modify/Combine/GetWorldTransform、GetTextExtentExPoint/GetTextExtentPoint32、Get/SetDIBColorTable |
| KERNEL/Win32s 子集（156 支，明標 Win32s 相容） | GetVersionEx（回 3.10/Win32s platform）、GetSystemInfo、GlobalMemoryStatus、GetLogicalDrives/Strings、GetDiskFreeSpace/Ex、GetVolumeInformation、目錄/檔案操作（Create/RemoveDirectory、DeleteFile、MoveFile/Ex、CopyFile、CreateHardLink、Get/SetFileAttributes/A/Ex）、FindFirstFile/FindNextFile/FindClose（WIN32_FIND_DATA guest 佈局近似）、CreateFile/ReadFile/WriteFile/CloseHandle/GetFileSize/SetFilePointer/SetEndOfFile/FlushFileBuffers/LockFile/UnlockFile/GetFileInformationByHandle、GetStdHandle、Alloc/Free/AttachConsole（宿主主控台共用，部分）、Get/SetConsoleTitle、QueryPerformanceCounter/Frequency、時間組（GetLocalTime/GetSystemTime/SystemTimeToFileTime/FileTimeToSystemTime/CompareFileTime/Get/SetFileTime/DosDateTimeToFileTime/FileTimeToDosDateTime/GetTimeZoneInformation）、Sleep/Beep、WaitForSingle/MultipleObject/MsgWaitForMultipleObjects、Event/Mutex/Semaphore、CriticalSection 組、TlsAlloc/Free/GetValue/SetValue、GetCurrentProcessId/ThreadId/Process/Thread、ExitProcess/ExitThread（停機，部分）、TerminateProcess（拒絕終止宿主自身）、OpenProcess、CreateProcess（轉 WinExec，部分）、CreateThread（記錄回失敗，部分）、ThreadPriority/Suspend/Resume、GetCommandLine、Environment 組、GetStartupInfo、FormatMessage、Heap 組（guest segment）、Virtual 組（guest segment，無保護）、IsBadRead/Write/StringPtr、Set/GetLastError、GetShort/Long/FullPathName、SearchPath、CreatePipe、DuplicateHandle、Get/SetHandleInformation、GetProcessVersion、LangID/ACP/OEMCP/IsDBCSLeadByte/GetCPInfo、MultiByteToWideChar/WideCharToMultiByte、LCMapString/GetStringTypeA/CompareString、Locale/Date/Time/Number/CurrencyFormat、EnumSystemLocales/EnumCalendarInfo（guest 回呼）、GetTempPath、GetSystemWindowsDirectory 等 |

## API 覆蓋矩陣

第八輪改用可稽核口徑，不再用估計分母：分母為 Wine 公開 spec
resident names 匯出表各模組總數（含 WOW/Win32s 擴充 ordinal，
比純 Win3.1 文件化 API 多，是保守口徑）；分子為本轉換層
ordinal 對照表實際登錄筆數（by ordinal 可呼叫者）。
另有 162 支 Win32/Win32s 子集 API 以名稱分派、無 Win16 ordinal，
不計入下表分子分母。

| 模組 | ordinal 登錄 | Wine 匯出表 | 比例 |
|---|---|---|---|
| KERNEL | 153 | 478 | 32% |
| USER | 317 | 538 | 59% |
| GDI | 190 | 409 | 46% |
| COMMDLG | 9 | 19 | 47% |
| SHELL | 15 | 27 | 56% |
| MMSYSTEM | 101 | 166 | 61% |
| DDEML | 14 | 27 | 52% |
| VER | 6 | 9 | 67% |
| LZEXPAND | 9 | 10 | 90% |
| OLE2 | 88 | 154 | 57% |
| COMPOBJ | 43 | 214 | 20% |
| OLECLI | 54 | 177 | 31% |
| OLESVR | 11 | 22 | 50% |
| STORAGE | 7 | 40 | 18% |
| WINSOCK | 47 | 48 | 98% |
| TOOLHELP | 34 | 37 | 92% |
| KEYBOARD | 10 | 22 | 45% |
| WIN32S16 | 5 | 53 | 9% |
| **合計** | **1113** | **2450** | **45%** |

分派表（by name）共 **1278 支**：第七輪 764 支＋第八輪新增 514 支
（KERNEL 156、OLE2 88、OLECLI 49、WINSOCK 47、GDI 43、COMPOBJ 43、
USER 35、TOOLHELP 35、OLESVR 11、STORAGE 7），其中部分實作約
126 支（前七輪 23＋第八輪約 103：OLE 物件建立/Stg 回 E_NOTIMPL、
WSAAsync 假 handle、TOOLHELP 列舉近似、MenuItemFromPoint 回 -1、
AllocConsole 共用宿主主控台、CreateThread 回失敗等，逐項見
第八輪表）。第七輪舊口徑 764/1210≈63% 為估計分母，
與本表不可直接比較（分母定義不同，特此說明）。
未實作 API 被呼叫時記錄模組與名稱/ordinal 並回傳 0
（參數大小未知者無法清 stack，記錄中標示，已知限制）。

| 子系統 | 狀態 |
|---|---|
| NE 載入（segment/relocation/import/resource） | 支援（OS fixup 未支援；import by name 與 by ordinal 皆可） |
| CPU 指令子集 | x86-16 子集 + 386 擴充（66h/67h、32 位元暫存器、0F 子集）+ x87 FPU 子集（double 精度） |
| USER 視窗/訊息/選單/控制項/對話框 | 基本子集（見上） |
| GDI 繪圖 | 基本形狀與物件、字型、區域/剪裁、調色盤、StretchBlt/DIB、中繼檔、路徑/世界轉換 |
| KERNEL 記憶體/檔案 | 基本子集 + atom + INI profile + Win32s 檔案/Heap/Virtual/Event/TLS 子集 |
| 剪貼簿 | CF_TEXT 與宿主互通；其他格式未支援 |
| DDE/OLE/列印 | DDEML 最小路徑（含 advise/poke ack）；OLE 基本（初始化/GUID/登錄，物件建立回 E_NOTIMPL）；列印呼叫鏈（未真印） |
| WinSock/TOOLHELP | WinSock 轉宿主 ws2_32（WSAAsync 部分）；TOOLHELP TimerCount/MemoryRead 真實作、列舉近似 |
| MDI/音效/SHELL | MDI 基本子集＋選單合併；PlaySound/waveOut/waveIn/midi/aux/joy/mmio/mci 子集；ShellExecute/拖放/ExtractIcon/registry；VER 版本資訊；LZEXPAND SZDD 解壓 |
| DLL 載入（guest DLL） | 支援（NE DLL、匯出、LibEntry/WEP、遞迴 import）；DLL 卸載不釋放 segment |

## CPU 指令子集

mov（reg/imm/mem/seg）、push/pop/pusha/popa/pushf/popf、
call near/far/indirect、ret/retn/retf、jmp/jcc/loop/jcxz、
cmp/test/add/sub/adc/sbb/and/or/xor/inc/dec/neg/not、
shl/shr/sar/rol/ror/rcl/rcr、lea/les/lds、xchg、cbw/cwd、
mul/imul/div/idiv（基本）、enter/leave、nop、int3（停機記錄）、
string ops movs/cmps/stos/lods/scas（rep 前綴）、segment override 前綴。
第五輪 386 擴充：66h/67h prefix、EAX..EDI 32 位元運算、PUSH imm32、
MOVZX/MOVSX、SETcc、BT/BTS/BTR/BTC、SHLD/SHRD、IMUL imm 與 reg,r/m、
CMPXCHG、XADD、BSF/BSR、BSWAP、LSS/LFS/LGS、FS/GS、CWDE/CDQ、
Jcc rel16/rel32、67h SIB 定址。
第六輪 x87 FPU 子集：D8-DF 全組常用指令（見第六輪表），堆疊以 double
保存，80 位元 extended 轉換精度上限約 15-16 位十進位數字。
未實作 opcode（如 INT、HLT、少數 FPU 指令）記錄後停機。

## 如何跑測試

```
Win16Layer.exe test16v8.exe            # 第八輪綜合測試（迷你記事本）
Win16Layer.exe test16v7.exe            # 第七輪測試（Defer/Scroll/EnumFonts/VER/LZ/joy/mmio，需 test16v7.lz_ 同目錄）
Win16Layer.exe test16v6.exe            # 第六輪測試（FPU/快捷鍵/矩形繪圖/caret）
Win16Layer.exe test16v5.exe            # 第五輪測試（386/MDI/捲軸/音效，需 test16v5.wav 同目錄）
Win16Layer.exe test16v4.exe            # 第四輪測試（計時器/輸入/GDI 補強）
Win16Layer.exe test16v3.exe            # 第三輪測試（guest DLL/剪貼簿/圖示/字型）
Win16Layer.exe test16v2.exe            # 第二輪測試（選單/控制項/對話框）
Win16Layer.exe test16.exe              # 第一輪測試（開窗畫字）
Win16Layer.exe --native-frame test16v2.exe
Win16Layer.exe --quiet test16v2.exe    # 關閉 API 呼叫記錄
Win16Layer.exe --selftest              # CPU/記憶體/資源/選單/控制項單元測試
```

`test16v2.exe` 是自己產生的 Win16 NE 程式（不用微軟原版 exe，
產生器 `tools/make_test16_v2.py`，手寫機器碼 + NE 資源段）：
LoadString 讀字串資源、GlobalAlloc/LocalAlloc 寫入讀回驗證、
_lcreat/_lwrite 寫出 `test16v2.txt`、LoadMenu 選單列（檔案/說明）、
按鈕/編輯框/靜態文字/清單方塊控制項、點按鈕或選單跳資源對話框
（WM_INITDIALOG 設定文字、確定/取消 EndDialog）、
WM_PAINT 用 pen/brush 畫矩形與橢圓並 TextOut 字串資源內容。

`test16v3.exe` + `TESTDLL.DLL` 是自己產生的 Win16 NE 程式與 guest DLL
（產生器 `tools/make_test16_v3.py`）：LoadLibrary 載入 DLL、
GetProcAddress 以名稱呼叫 AddNumbers(20,22)=42、以 ordinal 取
ShowDllMessage（點視窗左鍵呼叫，DLL 內 MessageBox）、剪貼簿
CF_TEXT 寫入讀回、atom、INI 讀寫、LoadIcon 圖示（類別圖示 +
DrawIcon）、LoadCursor/SetCursor、CreateFont 大字、DrawText。

`test16v4.exe` 是自己產生的 Win16 NE 程式（產生器
`tools/make_test16_v4.py`）：SetTimer 帶 TimerProc 回呼每秒計數重繪、
WM_CHAR 顯示最近按鍵、滑鼠點擊/拖曳畫圓、WM_PAINT 以
CreateCompatibleDC/Bitmap + StretchBlt 放大紅方塊、橢圓 region 裁切、
CreatePalette/SelectPalette/RealizePalette 調色盤色塊（Wine 下
PALETTEINDEX brush 呈黑色，色塊改用 palette entry RGB 繪製）、
Arc/Pie/Chord。

`test16v5.exe` + `test16v5.wav` 是自己產生的 Win16 NE 程式與合成 WAV
（產生器 `tools/make_test16_v5.py`）：386 指令計算驗證、MDICLIENT +
兩個 MDI 子視窗、frame 捲軸、WH_KEYBOARD hook 計數、DragAcceptFiles、
PlaySound 與 mciSendString 播 WAV、ShellExecute 不存在檔案的錯誤回傳。

`test16v6.exe` 是自己產生的 Win16 NE 程式（產生器
`tools/make_test16_v6.py`，資源含 RT_MENU 與 RT_ACCELERATOR）：
FPU 計算圓面積（fldpi/fild/fmul/fmulp/fistp，r=10 → 314）與
fsqrt(144)=12、LoadAccelerators + PeekMessage 迴圈 +
TranslateAccelerator（Ctrl+O → WM_COMMAND 201、F1 → 202）、
FillRect/FrameRect/DrawFocusRect/ExtTextOut 繪圖、caret 顯示。

`test16v7.exe` + `test16v7.lz_` 是自己產生的 Win16 NE 程式與自產
SZDD 壓縮檔（產生器 `tools/make_test16_v7.py`）：Catch/Throw 值 7、
DeferWindowPos 移動縮放、ScrollWindow、EnumFontFamilies guest 回呼
計數、GetFileVersionInfoSize 讀 kernel32.dll、LZOpenFile/LZRead 解壓
`test16v7.lz_` 顯示 LZ77-OK-LZ77-OK!、joyGetPos（無搖桿顯示 E）、
mmioOpen/Write/Seek/Read/Close 往返、FillRgn 藍橢圓、FrameRgn 紅框。

`test16v8.exe` 是自己產生的 Win16 NE 迷你記事本（產生器
`tools/make_test16_v8.py`，資源含 RT_MENU/RT_DIALOG/RT_ACCELERATOR）：
by ordinal 呼叫 USER.#13 GetTickCount 與 KERNEL.#47 GetModuleHandle、
OleInitialize、WSAStartup/socket/closesocket/WSACleanup、
TOOLHELP TimerCount 旗標顯示於 EDIT 內文（Ordinal/OLE/Sock/Timer
皆 1）、選單檔案開啟/儲存走 COMMDLG GetOpenFileName/GetSaveFileName
＋_lopen/_lread/_lcreat/_lwrite、Ctrl+O/Ctrl+S 快捷鍵、F1 關於
對話框（RT_DIALOG）、EDIT 多行控制項＋STATIC 狀態列、WM_SIZE 排版。

啟動時印出 NE 解析結果（segments、imports、exports、resources、thunk 對映）
與 API 呼叫記錄，方便下一輪擴充。

## 建置

- Visual Studio / CMake：`cmake -B build && cmake --build build`
- MinGW-w64：執行 `build_mingw.bat`

## 驗證紀錄

- MinGW-w64 交叉編譯 PE32+ x86-64，`-Wall -Wextra` 無警告，靜態連結
- `--selftest` exit 0：CPU 子集、GlobalAlloc/LocalAlloc 讀寫、
  資源表解析、選單範本解析、LISTBOX/EDIT 控制項訊息、GetDlgItem、
  atom、INI（Big5）往返、剪貼簿 CF_TEXT 往返、guest DLL 載入
  （LibEntry、匯出 by name/ordinal、AddNumbers=42）、圖示 DIB 建立
- Wine 下載入 test16v3.exe：主視窗含類別圖示、DrawIcon、大字型、
  DLL 呼叫結果、剪貼簿與 INI 讀回文字正確
- Wine 下載入 test16v2.exe：主視窗含選單列與控制項、GDI 形狀與
  字串資源文字正確；點按鈕跳出資源對話框；`test16v2.txt` 寫入正確
- Wine 下載入 test16v4.exe：計時器回呼計數、StretchBlt 紅方塊、
  橢圓裁切、調色盤色塊、Arc/Pie/Chord、滑鼠畫圓正確
- 第五輪 `--selftest` exit 0（新增 386 指令序列、SHLD/SHRD、alias
  selector 共用記憶體、捲軸、MDI 建立/啟用/z-order/cascade/銷毀、
  WH_KEYBOARD hook 回呼、DragQueryFile、ShellExecute 錯誤回傳、
  timeGetTime、GetWindowsDirectory、__AHINCR）
- Wine 下載入 test16v5.exe：386 驗證 OK（EAX=23456789）、MDI 雙子視窗
  （文件二啟用在上、藍色內容）、捲軸位置 30、PlaySound 與
  mciSendString 播 WAV 成功（Wine 無音效裝置、呼叫回傳成功）、
  ShellExecute 不存在檔案回傳 2；未實作 API 呼叫 0
- 第五輪順修既有參數表錯誤：CreateWindow 32→30 bytes、
  CreateDIBitmap 22→20、MapWindowPoints 12→10（stack 清理量錯誤會
  造成回呼 return 位址偏移）
- 第二至四輪迴歸（test16v2/v3/v4）Wine 實跑無退步
- 第六輪 `--selftest` 新增 FPU 運算（圓面積 314、fld/faddp/fstp、
  fabs/fchs/fsqrt/fld tbyte、fcompp/fnstsw/fucomi/fldcw、fxch/fsub）、
  快捷鍵解析/比對與 LoadAccelerators、中繼檔記錄/重播像素、
  CreateDIBSection 同步、PeekMessage、caret、矩形工具、選單補強
- 第六輪 `--selftest` 共 81 PASS / 0 FAIL（-O2 編譯、Wine 實跑）
- Wine 下載入 test16v6.exe：FPU 圓面積 314、fsqrt(144)=12、
  Ctrl+O 與 F1 快捷鍵各觸發 1 次（計數顯示 1/1）、
  FillRect/FrameRect/DrawFocusRect 繪圖、caret 顯示，
  未實作 API 0 支
- 第二至五輪迴歸（test16v2/v3/v4/v5）Wine 實跑未實作 API 皆 0 支、
  視窗正常開啟，無退步
- 第七輪 `--selftest` 共 107 PASS / 0 FAIL（新增 selector 組、
  GetCurrentPDB/SetHandleCount、Ansi Big5 步進、BuildCommDCB、
  Dos3Call AH=30/2A、INI section 往返、DeferWindowPos 組、
  SetWindowPos、GetSystemMenu/HiliteMenuItem、Prop/ClassWord/
  FindWindow、wvsprintf、clipboard viewer chain、VkKeyScan/
  MapVirtualKey、GetKBCodePage/GetDialogBaseUnits、FillRgn 像素、
  IntersectClipRect/PtVisible、EnumObjects/EnumFontFamilies 計數、
  GetCharABCWidths/TabbedTextOut、mmio 往返、mmioStringToFOURCC、
  GetFileVersionInfoSize kernel32.dll=1740、registry 建立/寫/讀/刪、
  LZ SZDD 解壓、WM_MDISETMENU 合併＋子視窗清單、DDE
  XTYP_POKE/ADVSTART ack＋REQUEST 資料；mm 裝置數與 joyGetPos
  回傳碼只列印不判定，Wine 無搖桿 joyGetPos 回 165）
- 第七輪編譯：MinGW-w64 `-O1 -Wall -Wextra` 靜態連結成功
  （`-O2` 一次因 VM 記憶體不足被系統終止 cc1plus，改 -O1；
  4 個 -Warray-bounds 警告在 libstdc++ vector inline 處，
  為 GCC 已知誤報位置，非本程式陣列存取）
- Wine 下載入 test16v7.exe：狀態行 Defer:1 Scroll:1 VER:1 LZ:1
  mmio:1 Catch:7 joy:E（無搖桿）、EnumFontFamilies 回呼次數 11、
  LZ 解壓內容 LZ77-OK-LZ77-OK!、FillRgn 藍橢圓、FrameRgn 紅框、
  Win3.1 框選單列正常，未實作 API 0 支
- 第二至六輪迴歸（test16v2/v3/v4/v5/v6）Wine 實跑未實作 API
  皆 0 支、視窗正常開啟，無退步
- 第八輪 `--selftest` 共 125 PASS / 0 FAIL（新增 ordinal 表
  Wine spec 值與 by ordinal 分派、OleInitialize/CoCreateGuid/
  StringFromGUID2/CLSIDFromString 往返、OleCreateFromFile 回
  E_NOTIMPL、OleRegister/RevokeServerDoc、WinSock loopback
  WSAStartup/socket/bind/listen/connect/accept/send/recv 傳
  PING8、TOOLHELP TimerCount/MemoryRead、Win32s CreateFile/
  WriteFile/SetFilePointer/ReadFile/GetFileSize/FindFirstFile、
  GetVersionEx 3.10、Heap/Virtual/Event/TLS/環境變數往返、
  Set/GetMenuDefaultItem、GetObjectType/SetWorldTransform/
  BeginPath/StrokePath）
- 第八輪編譯：MinGW-w64 `-O1 -Wall -Wextra` 靜態連結成功
  （19 個 -Warray-bounds 警告在 libstdc++ vector inline 處，
  為 GCC 已知誤報位置，非本程式陣列存取；VM 負載高時
  cc1plus 曾被 OOM 終止，改以 static array 取代 std::map
  初始化 ordinal/參數表後編譯通過）
- Wine 下載入 test16v8.exe：迷你記事本主視窗（Win3.1 框、
  選單列、EDIT 內文旗標 Ordinal:1 OLE:1 Sock:1 Timer:1、
  狀態列文字）、F1 關於對話框正確，未實作 API 0 支
- 第二至七輪迴歸（test16v2/v3/v4/v5/v6/v7）Wine 實跑
  未實作 API 皆 0 支、視窗正常開啟，無退步
- 實體 Windows 11 尚未測試（第八輪亦同；COMMDLG 開啟/儲存
  真對話框未自動化實跑，僅程式路徑與結構轉換驗證）

## 下一輪擴充路線

1. 以真實 Win3.1 小程式為覆蓋率測試樣本（使用者指示完整版後
   實測真實 exe 樣本：由使用者提供或用公開免費 Win16 程式，
   不打包微軟原版），用覆蓋矩陣逐支記錄能跑/不能跑與缺的 API
2. OLE 物件建立最小路徑（OleCreateFromFile 真嵌入）、
   DDEML advise 完整化、WSAAsync 完成訊息
3. 列印真印驗證（PrintDlg hook、AbortProc 回呼）
4. GDI/USER/KERNEL 長尾（Wine 匯出表未覆蓋部分）
5. DOS exe 支援（MZ 載入＋INT 21h/10h/16h/33h 攔截＋文字模式/
   mode 13h framebuffer；使用者拍板先搞定 3.1 再議）

## 真實樣本實測（第九輪，2026-12-30）

Internet Archive `softwarelibrary_win3` 免費/共享 Win16 樣本 19 支
（清單 `samples/CATALOG.md`，樣本不打包、不上傳），Wine 環境逐支
實跑、每支截圖逐張分開（`samples/shots/`），完整結果表與修復紀錄
見 `samples/REPORT.md`：通過 4（Hangman、Poker、Life Genesis、
Casino BlackJack）、部分 8、失敗 7。實體 Windows 11 未測。

實測期間修復：USER.#5 InitApp、INT21/10/16/1A/33 中斷子集
（啟動段用，不等於完整 DOS 支援）、InitTask 暫存器對映、entry
movable 0xFF 與 internal reloc entry ordinal、RegisterClass 類別
選單、CW_USEDEFAULT 座標、IN/OUT/XLAT/SAHF/LAHF、GDI.#79
GetDCOrg（推定）、USER.#153 ChangeMenu、對話框 item class 單
byte、控制項 parent=0 fallback（啟發式）、OpenFile OFSTRUCT 與
guest 目錄相對路徑、GetWinFlags WF_PMODE 等、frame 建立重試。

覆蓋更新：分派表 1280 支、ordinal 登錄 1116 筆（1116/2450≈46%，
口徑同第八輪）。未解：WINTRIS 回呼 stack 損壞、TEXTMAN 忙迴圈、
WIN87EM.#1、SOUND ordinal、缺 BWCC/VBRUN200 的樣本（不下載
微軟 runtime 打包）。

## 第九輪攻卡點（2026-12-30，解決開啟失敗）

使用者指示優先解決 7 支開啟失敗。結果：通過 4（REVERSI、
CHECKERS、Taipei、Life Genesis）、部分 11、失敗 4（TEXTMAN、
PC Mag Checkers、Chinese Solitaire、Solitaire Golf），完整表
與每支截圖見 `samples/REPORT.md`、`samples/shots/`。
WINTRIS、Big Clock、Windows Fractint 已開窗；TEXTMAN/PCMag
推進到建窗回呼 this/舊 proc=0 卡點；Chinese Solitaire 為
Shrinker self-loading NE 未實作；Solitaire Golf 缺 VBRUN200
（不下載微軟 runtime，VB2 runtime 無法攔截子集替代）。

主要修復：NE reloc chain 上限截斷（TEXTMAN 忙迴圈主因）、
回呼 stack SS=DS 與 GetSystemMetrics frame 對齊（WINTRIS
遞迴）、WIN87EM.#1 _fpMath、WM_CREATE CREATESTRUCT＋
WM_NCCREATE＋WM_SIZE 時序、BITMAPCOREHEADER、WM_CTLCOLOR/
WM_DRAWITEM 轉送、資源名大小寫不敏感（Castle）、OpenFile
nErrCode（Klotski）、wsprintf/MulDiv/SetMessageQueue/WinHelp/
hmemcpy/MoveToEx/FatalAppExit/SOUND stub/SetWindowsHookEx
ordinal、BWCC 類別對映子集（BorRadio 等→BUTTON/STATIC，
標準外觀明標）、INT21 DOS 檔案子集擴充（明標非完整 DOS）。
ordinal 登錄實測 1148 筆（1148/2450≈47%），分派表 by-name
實測約 1300 支。編譯 MinGW -O0（VM 負載高，-O1 未採用明標）。
迴歸：--selftest ALL PASS、test16v8 開窗＋對話框正常。
實體 Windows 11 未測。


## 第十輪攻失敗樣本＋部分缺陷（2026-12-31）

19 支重跑截圖（`samples/REPORT.md`、`samples/shots/` 逐張分開）：
通過 5（REVERSI、CHECKERS、Taipei、Life Genesis、BizWiz）、
部分 12、失敗 2（Chinese Solitaire、Solitaire Golf），
第九輪為 4/11/4。TEXTMAN（MFC hook 改 WM_NCCREATE 呼叫附著
this、MDI 子視窗宿主類別名修正）與 PC Mag Checkers（Delphi
子類化 proc 改送 override）由失敗轉部分開窗；BizWiz 子對話框
回框內升通過。Hangman group box 自繪灰底、Castle 字型 -11px
修裁切、Casino 尊重 WS_VISIBLE。Chinese Solitaire Shrinker
self-load protocol 已實作（BootApp/LoadAppSeg 全 segment 配置）
但 entry segment 內容全零仍失敗明標；Solitaire Golf 缺
VBRUN200（不下載微軟 runtime，VB2 攔截不可行，使用者自備
DLL 放 GOLF.EXE 同目錄說明見 REPORT）。滑鼠/鍵盤互動驗證：
Reversi 落子、Checkers 移棋、Hangman 點字母、Wintris 方向鍵
落底、Klotski 關錯誤對話框、Poker 點 DEAL 無反應
（截圖 `samples/shots/*_click.png`）。ordinal 登錄 1150 筆
（1150/2450≈47%）。迴歸 --selftest ALL PASS、test16v8 開窗
未實作 0。編譯 MinGW -O0（VM 負載/記憶體高，-O1 未採用明標）。
實體 Windows 11 未測。

## 第十一輪（2026-12-31）

失敗與瑕疵逐支處理：通過 7、部分 11、失敗 1（第十輪
5/12/2），詳見 `samples/REPORT.md`。重點：Shrinker
self-load 三根因修復（MyAlloc 參數/handle 登記、seg1
loaded bit、GlobalHandle DX:AX）使 Chinese Solitaire
解壓並啟動 VB3 runtime（卡 VBX SS:0x20 callback，明標）；
TEXTMAN（ES=PSP、對話框 hook/NCCREATE）與 HANGMAN
（template class proc、INT21 路徑）升通過；Poker named
bitmap 順序對映啟發式發牌；GDI.#480=SetViewportOrgEx
登錄實作（ordinal 1153/2450≈47%）；預設字型 -13px；
缺 VB runtime 跳繁中說明。編譯改 -O1 + strip，exe
1,318,912 B（第十輪 -O0 6,374,768 B）。迴歸 --selftest
ALL PASS（126 PASS）、test16v8 開窗未實作 0。實體
Windows 11 未測，未上傳 GitHub。

## 第十二輪（2026-12-31）

失敗繼續克服：通過 9、部分 10、失敗 0（第十一輪 7/11/1），
詳見 `samples/REPORT.md`。Solitaire Golf 缺 VBRUN200 改走
VB 表單渲染子集（解析 RCDATA 表單開窗見牌桌，p-code 不執行、
不可玩明標）；Chinese Solitaire export prolog patch＋local
heap 下限使 VBINITCC callback 通過（現卡 Out of memory）；
Fractint SetDIBitsToDevice 參數佈局修復後 Mandelbrot 渲染；
frame 真 Win3.1 metrics（4/18/18）修 Poker/VPoker 裁切；
虛擬螢幕 800x600＋LOGPIXELS 96 修 Wintris 過高、PC Mag 拉寬。
PBRUSH.EXE 靜態分析（未執行原版）補 __WINFLAGS 常數與
WINNLS stub，ordinal 1156/2450≈47%。編譯 -O1 + strip，
exe 1,333,248 B。迴歸 --selftest ALL PASS（129 PASS）、
test16v8 開窗未實作 0。實體 Windows 11 未測，未上傳 GitHub，
樣本不進 zip。

## 第十三輪（2026-12-31，相容性提升＋新樣本）

新收集 20 支 Win3.1 freeware/shareware 樣本（Internet Archive
`softwarelibrary_win3`，皆 NE 16-bit，盤點見
`samples/CATALOG.md`），與舊 19 支共 39 支逐支實測截圖
（`samples/REPORT.md`、`samples/shots/` 逐張分開，新舊分開
計數）：舊 19 通過 10、部分 9、失敗 0（第十二輪 9/10/0）；
新 20 通過 9、部分 10、失敗 1（初測 7/10/3）；合計通過 19、
部分 19、失敗 1（DUCKHUNT 缺 VBRUN300，不下載不打包微軟
runtime）。`win3_ExileII-` zip 含 KeyGen 已刪除不列入。

主要修復：import 模組名大小寫正規化（win87em/kernel 小寫
未命中分派表，WINTREKJ/BANGBANG 根因）、OS fixup（80x87）
relocation 正確處理（7 支新樣本 2,221 處）、Borland 資源
名稱表與舊式選單 template（BACKGAMM 選單、WSIMON/POKER
named bitmap）、per-segment local heap（Chinese Solitaire）、
Delphi 系統色 0x800000xx 解析（PC Mag 黑塊）、虛擬顯示
800x600＋iconic paint（WINEYES 升通過）、子視窗最大化填滿
父 client（Castle）、路徑雙重前綴、OLE 參數表佈局、
GetWindowLong 桌面回 DefWindowProc thunk（WNEKO 開窗）、
停機診斷呈現。ordinal 登錄 1165/2450≈48%。編譯 -O1 +
strip，exe 1,367,040 B。迴歸 --selftest ALL PASS
（130 PASS）、test16v8 開窗未實作 0。實體 Windows 11 未測，
未上傳 GitHub，樣本與 PBRUSH.EXE 不進 zip。

## 第十四輪（2026-12-31，有瑕疵/不完全/不能啟動繼續攻）

39 支重跑截圖逐張（`samples/REPORT.md` 第十四輪版）：
合計通過 21、部分 18、失敗 0（第十三輪 19/19/1）。
DUCKHUNT 失敗轉部分、LANDER/WSIMON 升通過。

主要修復：CreateBitmap cPlanes/cBitsPerPel 為 BYTE，guest
以 word 推入高位元組複製（SkiFree planes=bpp=257）取低
位元組，WINSKI can't load bitmaps 錯誤框消失；VB 表單解析
通用化（BackColor 任意值/caption 可缺/SS* 控制項 rect/
表單底色/選最大表單，舊版寫死 GOLF 深青綠），DUCKHUNT
缺 VBRUN300 走表單渲染子集開窗（p-code 未執行明標）；
CreateWindow 帶 WS_MAXIMIZE 套虛擬顯示 800x600（LANDER
地形/HUD 完整）；owner-draw 按鈕改離屏 DC 回貼父視窗與
按鈕（畫父 DC 被按鈕蓋掉）；local heap 成長同步
GlobalSize＋LMEM_ZEROINIT 清零（Chinese Solitaire 仍
Out of memory，未解）；WSIMON 灰鈕查證為原版 GrayUp
初始狀態，判定通過。互動驗證：WINTRIS 點 Ok 可玩、
Casino 點籌碼/Deal 跳提示對話框、Castle 點 OK 後主畫面
黑底散點（Startup 子視窗座標異常，未解）。

編譯 -O1 + strip，exe 1,370,112 B，SHA-256
`4e7118e42bcaa6c36bd398bbe3f9c286b0160a2e86cd798afbacb0517b4394d2`。
迴歸 --selftest ALL PASS、test16v8 未實作 0。實體
Windows 11 未測，未上傳 GitHub，樣本與 PBRUSH.EXE
不進 zip。VM 負載高與 Xvfb 顯示共用曾造成空白/污染
截圖，改專屬 DISPLAY :197 重跑，報告以成功重跑為準。

## 第十五輪（2026-12-31，部分通過再繼續克服）

39 支重跑截圖逐張（`samples/REPORT.md` 第十五輪版）：
合計通過 31、部分 8、失敗 0（第十四輪 21/18/0），
10 支部分升通過（WINTRIS/POKER/PC Mag/Castle/WINSKI/
MISSILE/HEXTRIS/SPIRO/WNEKO/WINTREKJ）。

主要修復：首次顯示補送 WM_SIZE+WM_ACTIVATE（SPIRO 幾何
為 0 全黑）、WM_ACTIVATE 轉送 guest（WINSKI fActive）、
null class brush + fErase 正確處理（WNEKO 拖影）、
frame border 依 style 分級（MISSILE 狀態列）、西文字型
保留原名（PC Mag 字寬）、Borland 自訂資源型別名稱表
（HEARTS CARD_DEF）、popup 最大化 800x600 + Logf 批次
flush（Castle 標題圖）、VB 子集內嵌背景圖（DUCKHUNT）、
DIB_PAL_COLORS 轉 RGB（microman 仍黑，未解）。多項缺陷
查證為原版初始狀態（WINTRIS 無格線、POKER 白框、
WINTREKJ 灰底），互動驗證後判定通過。

編譯 -O1 + strip，exe 1,379,840 B，SHA-256
`f4c2af1577093b49c0025e51a67775c14acad6c9fe869202a7823edee94fa1d7`。
迴歸 --selftest ALL PASS（130 PASS）、test16v8 未實作 0。
實體 Windows 11 未測，未上傳 GitHub，樣本與 PBRUSH.EXE
不進 zip。

## 第十六輪（2027-01-01，繼續克服剩下的8支）

39 支重跑截圖逐張（`samples/REPORT.md` 第十六輪版）：
合計通過 33、部分 6、失敗 0（第十五輪 31/8/0），
HEARTS、Casino 升通過。

主要修復：SS_BLACKFRAME 自繪＋對話框 z-order（HEARTS
玩家名可見、互動發牌 PASS LEFT）、WM_ERASEBKGND 以
guest class brush 填底（Casino 面板回 LTGRAY、HEARTS
牌桌回綠；Casino 下注/Deal 互動驗證發牌）、Global
handle/selector 奇偶分離＋cbWndExtra/GetClassWord
預設值（Chinese Solitaire OOM 已解，現卡 VB Format
lstrcmpi 迴圈）、GuestMem huge block selector 槽＋
_hread 跨段＋readDib memcpy（microman 片頭底半正確、
上半仍黑，RLE 解碼只寫 ~96KB 未解）、VB 啟動表單
改選第一張＋背景圖繪製順序（DUCKHUNT Startup 圖
正確；p-code 直譯器評估為一大輪到兩輪工程，本輪
未實作明標不可玩）。KLOTSKI/Big Clock 缺檔錯誤
處理確認正確，不偽造。

迴歸 --selftest ALL PASS（131 PASS）、test16v8 未實作 0。
實體 Windows 11 未測，未上傳 GitHub，樣本與 PBRUSH.EXE
不進 zip。

## 截圖

![迷你記事本](screenshots/screenshot_v8_gui_crop.png)
![關於對話框](screenshots/screenshot_v8_dialog_crop.png)
![Hearts](screenshots/hearts_click.png)
![Casino BlackJack](screenshots/casino_click.png)

## 相容性（第三十二輪）

86 支真實 Win3.1 樣本（Internet Archive 免費/共享軟體）實測：通過 73、部分 13、失敗 0。
部分通過含 VB p-code 未執行（表單渲染子集）、樣本缺檔等，詳見 Release 說明。
僅 Wine 驗證，實體 Windows 11 待使用者實測。

## 授權

MIT License。clean-room 自寫，不含微軟原版程式碼、素材或 runtime。
