// Guardline Status 窗口拖动循环（原生代码）。
// Python 通过 ctypes 调用时会释放 GIL，后台线程再忙，拖动也不卡。
// 锚点拖动：按下时点中的位置（相对窗口左上角，物理像素 offX/offY）始终保持在光标正下方，
// 所以即使拖动循环晚几十毫秒才启动（后台忙），窗口也不会整体偏移。
#include <windows.h>

#ifndef CREATE_WAITABLE_TIMER_HIGH_RESOLUTION
#define CREATE_WAITABLE_TIMER_HIGH_RESOLUTION 0x00000002
#endif

static void tick(HANDLE t)
{
    if (t) {
        LARGE_INTEGER due;
        due.QuadPart = -40000LL;   // 4 毫秒（单位 100 纳秒，负数表示相对时间）
        if (SetWaitableTimer(t, &due, 0, NULL, NULL, FALSE)) { WaitForSingleObject(t, 50); return; }
    }
    Sleep(1);
}

// h：窗口；vk：鼠标键（左键 1，左右键互换时为 2）；offX/offY：按下点相对窗口左上角的物理像素
// thresh：光标离开按下点超过多少像素才开始挪（避免单击时抖动），0 表示立即跟随
// 返回：0 = 拖动过并已松手；1 = 没超过阈值就松手了（当作单击）
__declspec(dllexport) int rp_drag_loop(HWND h, int vk, int offX, int offY, int thresh)
{
    RECT rc;
    POINT pt;
    if (!GetWindowRect(h, &rc)) return 1;
    int ax = rc.left + offX, ay = rc.top + offY;   // 按下点的屏幕坐标（窗口还没动）
    HANDLE t = CreateWaitableTimerExW(NULL, NULL, CREATE_WAITABLE_TIMER_HIGH_RESOLUTION, TIMER_ALL_ACCESS);
    if (!t) t = CreateWaitableTimerW(NULL, TRUE, NULL);
    int moving = thresh <= 0, lx = ax, ly = ay;
    while (GetAsyncKeyState(vk) & 0x8000) {
        if (!GetCursorPos(&pt)) { tick(t); continue; }
        if (!moving) {
            if (abs(pt.x - ax) + abs(pt.y - ay) < thresh) { tick(t); continue; }
            moving = 1;
        }
        if (pt.x != lx || pt.y != ly) {
            lx = pt.x; ly = pt.y;
            SetWindowPos(h, NULL, pt.x - offX, pt.y - offY, 0, 0, SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE);
        }
        tick(t);
    }
    if (moving && GetCursorPos(&pt))   // 松手时再对齐一次，窗口停在鼠标放下的位置
        SetWindowPos(h, NULL, pt.x - offX, pt.y - offY, 0, 0, SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE);
    if (t) CloseHandle(t);
    return moving ? 0 : 1;
}
