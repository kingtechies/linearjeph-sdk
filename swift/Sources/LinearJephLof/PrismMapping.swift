/// The ONE place that maps device inputs to the `prism/1` wire format.
///
/// The `prism/1` view names come from CONTRACT-v2 section Q: `declared`, `runtime`, `rendering`, `environment`,
/// `network`, `behaviour`, `challenge`, plus the mobile-only `mobile` view. The field names inside each view are
/// PROVISIONAL until they are reconciled with `apps/api-core/lofbot/prism/README.md`: change them here only.
/// Every value is an integer, bool or string (no floats); omitted inputs are omitted from the wire, never zero-filled.
public enum PrismFieldMap {
    public static let schema = "prism/1"

    /// View names in wire order.
    public static let views = ["declared", "runtime", "rendering", "environment", "network", "behaviour", "challenge", "mobile"]

    /// `DeviceSignals` property -> (view, wire key).
    public static let fields: [String: (view: String, key: String)] = [
        // declared
        "platform": ("declared", "platform"),
        "osVersion": ("declared", "os_version"),
        "deviceModel": ("declared", "device_model"),
        "appVersion": ("declared", "app_version"),
        "locale": ("declared", "locale"),
        // runtime
        "rooted": ("runtime", "rooted"),
        "debuggerAttached": ("runtime", "debugger_attached"),
        "hookingDetected": ("runtime", "hooking_detected"),
        "appAttested": ("runtime", "app_attested"),
        "emulator": ("runtime", "emulator"),
        // rendering
        "gpuName": ("rendering", "gpu_name"),
        "gpuFamily": ("rendering", "gpu_family"),
        // environment
        "timezoneId": ("environment", "timezone"),
        "timezoneOffsetMinutes": ("environment", "tz_offset_min"),
        "regionCode": ("environment", "region"),
        "screenWidthPx": ("environment", "screen_w"),
        "screenHeightPx": ("environment", "screen_h"),
        "scalePercent": ("environment", "scale_pct"),
        "batteryPresent": ("environment", "battery_present"),
        "sensorCount": ("environment", "sensor_count"),
        // network (what the app knows about its own link; the server adds the IP view itself)
        "vpnActive": ("network", "vpn_active"),
        "proxyConfigured": ("network", "proxy_configured"),
        "connectionType": ("network", "connection_type"),
        "rttMs": ("network", "rtt_ms"),
        // behaviour
        "timeToFirstTouchMs": ("behaviour", "ttfi_ms"),
        "touchCount": ("behaviour", "touch_count"),
        "keystrokeCount": ("behaviour", "key_count"),
        "pasteOnCredentialField": ("behaviour", "paste_credential"),
        "touchEntropyMilliBits": ("behaviour", "touch_entropy_mb"),
        // challenge
        "powSolveMs": ("challenge", "pow_solve_ms"),
        "challengeAgeMs": ("challenge", "token_age_ms"),
        // mobile
        "simChangedHours": ("mobile", "sim_changed_hours"),
        "newDevice": ("mobile", "new_device"),
        "installAgeDays": ("mobile", "install_age_days"),
        "buildFingerprintHash": ("mobile", "build_fp_hash"),
    ]
}
