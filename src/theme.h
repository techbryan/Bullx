// bullX design system — palette, type, layout grid, and the paint primitives
// every page is built from. GDI+ draws the shapes (rounded, gradient,
// anti-aliased); GDI draws the text (ClearType). Shapes always come first,
// text after — interleaving a live Graphics object with GDI calls on the same
// DC is what breaks, so every helper scopes its own.
#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif

#include <windows.h>
// WIN32_LEAN_AND_MEAN strips the COM headers, but gdiplusimaging.h wants
// PROPID from them — pull them back explicitly rather than drop LEAN_AND_MEAN
#include <ole2.h>
#include <gdiplus.h>

#include <cmath>
#include <string>

// ---------------------------------------------------------------- palette

inline constexpr COLORREF kBg      = RGB(10, 10, 12);
inline constexpr COLORREF kSideBg  = RGB(15, 15, 18);
inline constexpr COLORREF kPanel   = RGB(21, 21, 26);
inline constexpr COLORREF kPanelHi = RGB(27, 27, 34);
inline constexpr COLORREF kInput   = RGB(17, 17, 21);
inline constexpr COLORREF kInputOn = RGB(24, 22, 27);
inline constexpr COLORREF kLine    = RGB(38, 38, 47);
inline constexpr COLORREF kLineHi  = RGB(58, 58, 71);
inline constexpr COLORREF kRed     = RGB(255, 45, 63);
inline constexpr COLORREF kRedHot  = RGB(255, 92, 107);
inline constexpr COLORREF kRedDim  = RGB(176, 34, 48);
inline constexpr COLORREF kRedDeep = RGB(74, 12, 20);
inline constexpr COLORREF kText    = RGB(242, 242, 245);
inline constexpr COLORREF kDim     = RGB(138, 138, 153);
inline constexpr COLORREF kFaint   = RGB(88, 88, 104);
inline constexpr COLORREF kYellow  = RGB(255, 176, 32);
inline constexpr COLORREF kOk      = RGB(61, 220, 132);
inline constexpr COLORREF kBlack   = RGB(0, 0, 0);

// ---------------------------------------------------------------- layout
// one grid, used by both the controls and the labels that sit above them, so
// the two can never drift apart.

inline constexpr int kSide      = 216;
inline constexpr int kPadX      = 40;
inline constexpr int kContentX  = kSide + kPadX;          // 256
inline constexpr int kContentR  = 940;
inline constexpr int kContentW  = kContentR - kContentX;  // 684
inline constexpr int kTopY      = 44;                     // page header baseline
inline constexpr int kBodyY     = 132;                    // first field row
inline constexpr int kLabelH    = 18;
inline constexpr int kFieldH    = 36;
inline constexpr int kRowStep   = 62;                     // label + gap + field
inline constexpr int kColGap    = 24;
inline constexpr int kColW      = (kContentW - kColGap) / 2;  // 330

// ---------------------------------------------------------------- type

inline HFONT g_fontDisplay = nullptr;  // page titles, logo
inline HFONT g_fontNav     = nullptr;  // sidebar items
inline HFONT g_fontLabel   = nullptr;  // field labels, letterspaced
inline HFONT g_fontInput   = nullptr;  // data entry — monospace
inline HFONT g_fontBtn     = nullptr;
inline HFONT g_fontCheck   = nullptr;
inline HFONT g_fontBody    = nullptr;  // help text
inline HFONT g_fontLog     = nullptr;
inline HFONT g_fontAbout   = nullptr;

namespace ui_detail {

// Bahnschrift carries the whole look; if this build of Windows doesn't have
// it we fall back to Segoe UI rather than let CreateFont pick something random
struct FacePick {
    const wchar_t* want;
    wchar_t got[64];
    bool found;
};

int CALLBACK face_cb(const LOGFONTW*, const TEXTMETRICW*, DWORD, LPARAM data) {
    reinterpret_cast<FacePick*>(data)->found = true;
    return 0;  // first match wins — family names are unique enough here
}

bool have_face(const wchar_t* face) {
    HDC dc = GetDC(nullptr);
    FacePick p{face, {}, false};
    EnumFontFamiliesW(dc, face, face_cb, reinterpret_cast<LPARAM>(&p));
    ReleaseDC(nullptr, dc);
    return p.found;
}

}  // namespace ui_detail

inline HFONT mkfont(int height, int weight, const wchar_t* face) {
    return CreateFontW(-height, 0, 0, 0, weight, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
                       OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY,
                       DEFAULT_PITCH | FF_DONTCARE, face);
}

inline const wchar_t* ui_display_face() {
    static const wchar_t* face = ui_detail::have_face(L"Bahnschrift") ? L"Bahnschrift"
                                                                     : L"Segoe UI";
    return face;
}

inline void ui_make_fonts() {
    const wchar_t* d = ui_display_face();
    g_fontDisplay = mkfont(34, FW_BOLD, d);
    g_fontNav     = mkfont(15, FW_SEMIBOLD, d);
    g_fontLabel   = mkfont(11, FW_BOLD, d);
    g_fontInput   = mkfont(14, FW_NORMAL, L"Consolas");
    g_fontBtn     = mkfont(14, FW_SEMIBOLD, d);
    g_fontCheck   = mkfont(14, FW_NORMAL, d);
    g_fontBody    = mkfont(14, FW_NORMAL, L"Segoe UI");
    g_fontLog     = mkfont(13, FW_NORMAL, L"Consolas");
    g_fontAbout   = mkfont(16, FW_NORMAL, L"Segoe UI");
}

// ---------------------------------------------------------------- runtime state
// driven by a 16 ms tick that shuts itself off once everything has settled.

inline HWND   g_hover      = nullptr;  // child control under the cursor
inline int    g_hoverNav   = -1;       // sidebar item under the cursor
inline int    g_hoverBtn   = -1;       // 0 = minimize, 1 = close, -1 none
inline float  g_navAnim    = 0.f;      // sidebar pill position, lerps
inline float  g_navTarget  = 0.f;
inline float  g_fade       = 1.f;      // page content fade-in
inline float  g_hoverT     = 0.f;      // 0..1 hover blend
inline float  g_navHoverT  = 0.f;
inline float  g_btnHoverT  = 0.f;
inline HWND   g_focus      = nullptr;  // last focused edit, for the focus ring

inline UINT_PTR g_tickId = 0;

inline void ui_kick(HWND hwnd) {
    if (!g_tickId) g_tickId = SetTimer(hwnd, 1, 16, nullptr);
}

// returns true while anything is still moving
inline bool ui_tick(HWND hwnd) {
    bool moving = false;

    const float dn = g_navTarget - g_navAnim;
    if (std::fabs(dn) > 0.4f) {
        g_navAnim += dn * 0.28f;
        moving = true;
    } else if (g_navAnim != g_navTarget) {
        g_navAnim = g_navTarget;
        moving = true;
    }

    if (g_fade < 1.f) {
        g_fade = (std::min)(1.f, g_fade + 0.09f);
        moving = true;
    }

    auto ramp = [&](float& v, float target, float rate) {
        const float d = target - v;
        if (std::fabs(d) < 0.02f) {
            if (v != target) {
                v = target;
                return true;
            }
            return false;
        }
        v += d * rate;
        return true;
    };
    moving |= ramp(g_hoverT, g_hover ? 1.f : 0.f, 0.30f);
    moving |= ramp(g_navHoverT, g_hoverNav >= 0 ? 1.f : 0.f, 0.30f);
    moving |= ramp(g_btnHoverT, g_hoverBtn >= 0 ? 1.f : 0.f, 0.35f);

    // focus ring follows keyboard focus without subclassing every edit
    const HWND f = GetFocus();
    if (f != g_focus) {
        g_focus = f;
        moving = true;
    }

    if (moving) {
        InvalidateRect(hwnd, nullptr, FALSE);
        return true;
    }
    KillTimer(hwnd, 1);
    g_tickId = 0;
    return false;
}

// ---------------------------------------------------------------- colour

inline COLORREF ui_lerp(COLORREF a, COLORREF b, float t) {
    if (t <= 0.f) return a;
    if (t >= 1.f) return b;
    const int ar = GetRValue(a), ag = GetGValue(a), ab = GetBValue(a);
    const int br = GetRValue(b), bg = GetGValue(b), bb = GetBValue(b);
    return RGB(ar + (int)((br - ar) * t), ag + (int)((bg - ag) * t),
               ab + (int)((bb - ab) * t));
}

inline Gdiplus::Color gp_color(COLORREF c, float alpha = 1.f) {
    const float a = (alpha < 0.f) ? 0.f : (alpha > 1.f ? 1.f : alpha);
    return Gdiplus::Color((BYTE)(a * 255.f), GetRValue(c), GetGValue(c), GetBValue(c));
}

// ---------------------------------------------------------------- shapes

inline void ui_round_path(Gdiplus::GraphicsPath& p, const RECT& rc, float r) {
    const float x = (float)rc.left, y = (float)rc.top;
    const float w = (float)(rc.right - rc.left), h = (float)(rc.bottom - rc.top);
    float rad = r;
    const float lim = (std::min)(w, h) / 2.f;
    if (rad > lim) rad = lim;
    if (rad < 1.f) {
        p.AddRectangle(Gdiplus::RectF(x, y, w, h));
        return;
    }
    const float d = rad * 2.f;
    p.AddArc(x, y, d, d, 180, 90);
    p.AddArc(x + w - d, y, d, d, 270, 90);
    p.AddArc(x + w - d, y + h - d, d, d, 0, 90);
    p.AddArc(x, y + h - d, d, d, 90, 90);
    p.CloseFigure();
}

inline void fill(HDC dc, const RECT& rc, COLORREF color) {
    HBRUSH b = CreateSolidBrush(color);
    FillRect(dc, &rc, b);
    DeleteObject(b);
}

// rounded, anti-aliased fill — the workhorse for every panel and pill
inline void ui_round_fill(HDC dc, const RECT& rc, float r, COLORREF color,
                          float alpha = 1.f) {
    Gdiplus::Graphics g(dc);
    g.SetSmoothingMode(Gdiplus::SmoothingModeAntiAlias);
    g.SetPixelOffsetMode(Gdiplus::PixelOffsetModeHalf);
    Gdiplus::GraphicsPath p;
    ui_round_path(p, rc, r);
    Gdiplus::SolidBrush b(gp_color(color, alpha));
    g.FillPath(&b, &p);
}

inline void ui_round_frame(HDC dc, const RECT& rc, float r, COLORREF color, float width,
                           float alpha = 1.f) {
    Gdiplus::Graphics g(dc);
    g.SetSmoothingMode(Gdiplus::SmoothingModeAntiAlias);
    g.SetPixelOffsetMode(Gdiplus::PixelOffsetModeHalf);
    Gdiplus::GraphicsPath p;
    ui_round_path(p, rc, r);
    Gdiplus::Pen pen(gp_color(color, alpha), width);
    g.DrawPath(&pen, &p);
}

// legacy signature kept so existing call sites keep working
inline void frame(HDC dc, const RECT& rc, COLORREF color, int round) {
    if (round > 0)
        ui_round_frame(dc, rc, (float)round, color, 1.f);
    else {
        HPEN pen = CreatePen(PS_SOLID, 1, color);
        HGDIOBJ oldPen = SelectObject(dc, pen);
        HGDIOBJ oldBrush = SelectObject(dc, GetStockObject(NULL_BRUSH));
        Rectangle(dc, rc.left, rc.top, rc.right, rc.bottom);
        SelectObject(dc, oldBrush);
        SelectObject(dc, oldPen);
        DeleteObject(pen);
    }
}

inline void ui_grad(HDC dc, const RECT& rc, COLORREF top, COLORREF bottom, float r = 0.f) {
    Gdiplus::Graphics g(dc);
    g.SetSmoothingMode(Gdiplus::SmoothingModeAntiAlias);
    g.SetPixelOffsetMode(Gdiplus::PixelOffsetModeHalf);
    const float x = (float)rc.left, y = (float)rc.top;
    const float w = (float)(rc.right - rc.left), h = (float)(rc.bottom - rc.top);
    if (r > 0.f) {
        Gdiplus::LinearGradientBrush b(Gdiplus::RectF(x, y, w, h), gp_color(top),
                                       gp_color(bottom), Gdiplus::LinearGradientModeVertical);
        Gdiplus::GraphicsPath p;
        ui_round_path(p, rc, r);
        g.FillPath(&b, &p);
        return;
    }
    Gdiplus::LinearGradientBrush b(Gdiplus::RectF(x, y, w, h), gp_color(top),
                                   gp_color(bottom), Gdiplus::LinearGradientModeVertical);
    g.FillRectangle(&b, (INT)x, (INT)y, (INT)w, (INT)h);
}

// a panel with the two cues dark UIs actually read as depth: a lighter top
// edge and a hairline border
inline void ui_card(HDC dc, const RECT& rc, float r = 10.f, COLORREF base = kPanel) {
    ui_grad(dc, rc, base, kPanel, r);
    ui_round_frame(dc, rc, r, kLine, 1.f);
    RECT hi{rc.left + (int)r, rc.top, rc.right - (int)r, rc.top + 1};
    fill(dc, hi, kLineHi);
}

// ---------------------------------------------------------------- text

inline void ui_text(HDC dc, HFONT font, COLORREF color, int x, int y, const wchar_t* s,
                    int extra = 0) {
    HGDIOBJ old = SelectObject(dc, font);
    SetTextColor(dc, color);
    SetBkMode(dc, TRANSPARENT);
    const int prev = extra ? SetTextCharacterExtra(dc, extra) : 0;
    RECT r{x, y, x + 1400, y + 64};
    DrawTextW(dc, s, -1, &r, DT_LEFT | DT_TOP | DT_SINGLELINE | DT_NOPREFIX);
    if (extra) SetTextCharacterExtra(dc, prev);
    SelectObject(dc, old);
}

inline void ui_text_c(HDC dc, HFONT font, COLORREF color, const RECT& rc, const wchar_t* s,
                      int extra = 0) {
    HGDIOBJ old = SelectObject(dc, font);
    SetTextColor(dc, color);
    SetBkMode(dc, TRANSPARENT);
    const int prev = extra ? SetTextCharacterExtra(dc, extra) : 0;
    RECT r = rc;
    DrawTextW(dc, s, -1, &r, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
    if (extra) SetTextCharacterExtra(dc, prev);
    SelectObject(dc, old);
}

inline void ui_text_l(HDC dc, HFONT font, COLORREF color, const RECT& rc, const wchar_t* s,
                      UINT extra_flags = 0) {
    HGDIOBJ old = SelectObject(dc, font);
    SetTextColor(dc, color);
    SetBkMode(dc, TRANSPARENT);
    RECT r = rc;
    DrawTextW(dc, s, -1, &r, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS |
                                 DT_NOPREFIX | extra_flags);
    SelectObject(dc, old);
}

// kept for existing call sites
inline void text_at(HDC dc, HFONT font, COLORREF color, int x, int y, const wchar_t* s) {
    ui_text(dc, font, color, x, y, s);
}

// field label: letterspaced caps, a short red tick under the first word, and
// a hairline running the rest of the column
inline void label(HDC dc, int x, int y, const wchar_t* s) {
    ui_text(dc, g_fontLabel, kDim, x, y, s, 2);
    RECT tick{x, y + kLabelH + 5, x + 18, y + kLabelH + 7};
    fill(dc, tick, kRed);
    RECT hair{x + 26, y + kLabelH + 5, kContentR, y + kLabelH + 6};
    fill(dc, hair, kLine);
}

// page header — display title, one line of dim subtitle, accent rule that
// grows in on a page change (g_fade ramps 0 -> 1)
inline void ui_header(HDC dc, const wchar_t* title, const wchar_t* sub) {
    ui_text(dc, g_fontDisplay, ui_lerp(kDim, kText, g_fade), kContentX, kTopY, title);
    if (sub && *sub)
        ui_text(dc, g_fontBody, ui_lerp(kFaint, kDim, g_fade), kContentX, kTopY + 44, sub);
    RECT rule{kContentX, kTopY + 74, kContentR, kTopY + 75};
    fill(dc, rule, kLine);
    const int w = (int)(56.f * (0.3f + 0.7f * g_fade) + 0.5f);
    RECT acc{kContentX, kTopY + 73, kContentX + w, kTopY + 75};
    fill(dc, acc, kRed);
}

inline ULONG_PTR g_gdiplusToken = 0;

inline void ui_gdiplus_start() {
    Gdiplus::GdiplusStartupInput in;
    Gdiplus::GdiplusStartup(&g_gdiplusToken, &in, nullptr);
}

inline void ui_gdiplus_stop() {
    if (g_gdiplusToken) {
        Gdiplus::GdiplusShutdown(g_gdiplusToken);
        g_gdiplusToken = 0;
    }
}
