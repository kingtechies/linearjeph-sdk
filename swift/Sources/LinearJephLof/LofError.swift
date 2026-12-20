/// Errors thrown by the LOF client-side helpers.
public enum LofError: Error, Equatable, CustomStringConvertible {
    case invalid(String)
    case overflow
    case unknownKind(String)

    public var description: String {
        switch self {
        case .invalid(let what): return "invalid \(what)"
        case .overflow: return "arithmetic overflow"
        case .unknownKind(let k): return "unknown kind: \(k)"
        }
    }
}
