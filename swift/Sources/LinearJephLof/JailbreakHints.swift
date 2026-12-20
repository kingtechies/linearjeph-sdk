/// Jailbreak / debugger / hooking hint scoring. The APP performs the checks (file probes, URL scheme, sysctl,
/// dyld image list, Frida port) and passes the observations in; this type only turns them into a score.
/// These are hints: a determined attacker bypasses on-device checks, so send the result to LOF as a signal
/// (`device.rooted`, Prism `runtime`) and let the server decide. Never treat a clean result as proof of integrity.
public struct JailbreakObservations: Equatable, Sendable {
    public var suspiciousPathsFound: Int          // /Applications/Cydia.app, /bin/bash, /usr/sbin/sshd ...
    public var cydiaSchemeOpenable: Bool          // canOpenURL("cydia://")
    public var sandboxEscapeWrite: Bool           // could write outside the sandbox
    public var injectedDylibCount: Int            // unexpected dyld images (substrate, frida-gadget, libhooker)
    public var dyldInsertLibrariesSet: Bool       // DYLD_INSERT_LIBRARIES in the environment
    public var debuggerAttached: Bool             // sysctl P_TRACED
    public var fridaPortOpen: Bool                // 27042 answers on loopback
    public var symlinkedSystemDirs: Bool          // /Applications etc. are symlinks
    public var forkSucceeded: Bool                // fork() succeeding inside the sandbox
    public var runningOnSimulator: Bool

    public init(suspiciousPathsFound: Int = 0, cydiaSchemeOpenable: Bool = false, sandboxEscapeWrite: Bool = false,
                injectedDylibCount: Int = 0, dyldInsertLibrariesSet: Bool = false, debuggerAttached: Bool = false,
                fridaPortOpen: Bool = false, symlinkedSystemDirs: Bool = false, forkSucceeded: Bool = false,
                runningOnSimulator: Bool = false) {
        self.suspiciousPathsFound = suspiciousPathsFound; self.cydiaSchemeOpenable = cydiaSchemeOpenable
        self.sandboxEscapeWrite = sandboxEscapeWrite; self.injectedDylibCount = injectedDylibCount
        self.dyldInsertLibrariesSet = dyldInsertLibrariesSet; self.debuggerAttached = debuggerAttached
        self.fridaPortOpen = fridaPortOpen; self.symlinkedSystemDirs = symlinkedSystemDirs
        self.forkSucceeded = forkSucceeded; self.runningOnSimulator = runningOnSimulator
    }
}

public enum IntegrityLevel: String, Sendable { case clean, low, medium, high }

public struct IntegrityVerdict: Equatable, Sendable {
    public let score: Int                 // 0...100
    public let level: IntegrityLevel
    public let reasons: [String]
    public var jailbroken: Bool { level == .high }
    public var debugged: Bool { reasons.contains("debugger_attached") }
}

public enum JailbreakHints {
    /// Weights are additive and clamped to 100. Strong evidence (sandbox escape, injected libraries) outweighs weak.
    public static func assess(_ o: JailbreakObservations) -> IntegrityVerdict {
        var score = 0
        var reasons: [String] = []
        func add(_ w: Int, _ r: String) { score += w; reasons.append(r) }
        if o.suspiciousPathsFound > 0 { add(min(60, 30 + 10 * (o.suspiciousPathsFound - 1)), "jailbreak_paths") }
        if o.cydiaSchemeOpenable { add(40, "cydia_scheme") }
        if o.sandboxEscapeWrite { add(60, "sandbox_escape") }
        if o.injectedDylibCount > 0 { add(min(70, 50 + 10 * (o.injectedDylibCount - 1)), "injected_dylib") }
        if o.dyldInsertLibrariesSet { add(50, "dyld_insert") }
        if o.debuggerAttached { add(30, "debugger_attached") }
        if o.fridaPortOpen { add(60, "frida_port") }
        if o.symlinkedSystemDirs { add(25, "symlinked_dirs") }
        if o.forkSucceeded { add(50, "fork_allowed") }
        if o.runningOnSimulator { add(20, "simulator") }
        score = min(100, score)
        let level: IntegrityLevel = score == 0 ? .clean : score < 30 ? .low : score < 60 ? .medium : .high
        return IntegrityVerdict(score: score, level: level, reasons: reasons)
    }

    /// Folds a verdict into signals: rooted when the level is high, and a debugger flag for the Prism runtime view.
    public static func apply(_ v: IntegrityVerdict, to s: inout DeviceSignals) {
        if v.jailbroken { s.rooted = true }
        if v.debugged { s.debuggerAttached = true }
        if v.reasons.contains("frida_port") || v.reasons.contains("injected_dylib") || v.reasons.contains("dyld_insert") { s.hookingDetected = true }
        if v.reasons.contains("simulator") { s.emulator = true }
    }
}
