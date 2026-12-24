// Default preset embedded by Guardline (can be customized on export/install)
(() => {
  const preset = {
    enabled: false,
    mode: "auto",
    regionId: "",
    country: "",
    label: "自动跟随出口 IP",
    tz: "",
    locale: "",
    langs: [],
    acceptLang: "",
    correctionMs: 0
  };
  if (typeof document !== "undefined" && document) {
    Object.defineProperty(globalThis, "__gl_claude_preset__", {
      value: preset,
      writable: false,
      enumerable: false,
      configurable: true
    });
  } else {
    globalThis.CLAUDE_DEFAULT_PRESET = preset;
  }
})();
