// Headless WebUi stub for Guardline Status embedded host (no standalone WebView2 window needed)
namespace ClaudeSwitcher
{
    static class WebUi
    {
        public static bool Failed;
        public static bool Dark = true;
        public static bool Available { get { return true; } }
        public static void Init() { }
        public static void Show(string url) { }
        public static void SetTheme(bool dark) { Dark = dark; }
        public static void Close() { }
    }
}
