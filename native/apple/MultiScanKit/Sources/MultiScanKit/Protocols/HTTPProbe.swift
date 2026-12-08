import Foundation

/// Small HTTP(S) client for device dashboards: trusts any certificate, caps
/// redirects and only reads the beginning of the body.
final class HTTPProbe: NSObject, URLSessionTaskDelegate, @unchecked Sendable {
    struct Response: Sendable {
        let status: Int
        let headers: [String: String] // lower-cased keys
        let body: String
    }

    static let shared = HTTPProbe()

    private var session: URLSession!
    private let redirectLimits = Locked<[Int: Int]>([:])

    override private init() {
        super.init()
        let config = URLSessionConfiguration.ephemeral
        config.httpMaximumConnectionsPerHost = 2
        config.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        config.httpAdditionalHeaders = ["Accept-Encoding": "identity", "User-Agent": "MultiScan"]
        config.waitsForConnectivity = false
        session = URLSession(configuration: config, delegate: self, delegateQueue: nil)
    }

    func fetch(
        _ url: URL,
        method: String = "GET",
        body: Data? = nil,
        headers: [String: String] = [:],
        timeoutMs: Int,
        maxBytes: Int,
        maxRedirects: Int
    ) async -> Response? {
        var mutableRequest = URLRequest(url: url, timeoutInterval: Double(timeoutMs) / 1000)
        mutableRequest.httpMethod = method
        mutableRequest.httpBody = body
        for (key, value) in headers { mutableRequest.setValue(value, forHTTPHeaderField: key) }
        let request = mutableRequest
        let session = self.session!
        let limits = redirectLimits
        return await Async.withTimeout(ms: timeoutMs * (maxRedirects + 1), fallback: nil) {
            do {
                let (stream, response) = try await session.bytes(for: request, delegate: RedirectLimiter(limit: maxRedirects, limits: limits))
                guard let http = response as? HTTPURLResponse else { return nil }
                var buffer = Data()
                if method != "HEAD" {
                    for try await byte in stream {
                        buffer.append(byte)
                        if buffer.count >= maxBytes { break }
                    }
                }
                var headers: [String: String] = [:]
                for (key, value) in http.allHeaderFields {
                    if let key = key as? String, let value = value as? String { headers[key.lowercased()] = value }
                }
                return Response(status: http.statusCode, headers: headers, body: String(decoding: buffer, as: UTF8.self))
            } catch {
                return nil
            }
        }
    }

    // Accept self-signed certificates (`badCertificateCallback = true` in Dart).
    func urlSession(
        _ session: URLSession,
        task: URLSessionTask,
        didReceive challenge: URLAuthenticationChallenge
    ) async -> (URLSession.AuthChallengeDisposition, URLCredential?) {
        if challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust,
           let trust = challenge.protectionSpace.serverTrust {
            return (.useCredential, URLCredential(trust: trust))
        }
        return (.performDefaultHandling, nil)
    }
}

private final class RedirectLimiter: NSObject, URLSessionTaskDelegate, Sendable {
    let limit: Int
    let limits: Locked<[Int: Int]>

    init(limit: Int, limits: Locked<[Int: Int]>) {
        self.limit = limit
        self.limits = limits
    }

    func urlSession(
        _ session: URLSession,
        task: URLSessionTask,
        willPerformHTTPRedirection response: HTTPURLResponse,
        newRequest request: URLRequest
    ) async -> URLRequest? {
        let id = task.taskIdentifier
        let limit = self.limit
        let allowed = limits.withLock { table -> Bool in
            let used = table[id, default: 0]
            guard used < limit else { return false }
            table[id] = used + 1
            return true
        }
        return allowed ? request : nil
    }

    func urlSession(
        _ session: URLSession,
        task: URLSessionTask,
        didReceive challenge: URLAuthenticationChallenge
    ) async -> (URLSession.AuthChallengeDisposition, URLCredential?) {
        if challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust,
           let trust = challenge.protectionSpace.serverTrust {
            return (.useCredential, URLCredential(trust: trust))
        }
        return (.performDefaultHandling, nil)
    }
}

/// Name extraction from device web interfaces.
enum HTTPNames {
    private static let title = try! NSRegularExpression(pattern: #"<title[^>]*>([^<]{1,120})</title>"#, options: .caseInsensitive)
    private static let jsTitle = try! NSRegularExpression(pattern: #"document\.title\s*=\s*['"]([^'"]{1,120})['"]"#, options: .caseInsensitive)
    private static let metaNameFirst = try! NSRegularExpression(
        pattern: #"<meta[^>]+(?:name|property)=['"](?:application-name|apple-mobile-web-app-title|og:site_name)['"][^>]+content=['"]([^'"]{1,120})['"]"#,
        options: .caseInsensitive
    )
    private static let metaContentFirst = try! NSRegularExpression(
        pattern: #"<meta[^>]+content=['"]([^'"]{1,120})['"][^>]+(?:name|property)=['"](?:application-name|apple-mobile-web-app-title|og:site_name)['"]"#,
        options: .caseInsensitive
    )

    static func extractTitle(_ body: String) -> String? {
        for regex in [title, jsTitle] {
            if let value = firstGroup(regex, in: body)?.trimmingCharacters(in: .whitespacesAndNewlines), !value.isEmpty {
                return decodeEntities(value)
            }
        }
        return nil
    }

    static func htmlNames(_ body: String) -> OrderedSet<String> {
        var names = OrderedSet<String>()
        if let title = extractTitle(body) { names.insert(title) }
        for regex in [metaNameFirst, metaContentFirst] {
            let range = NSRange(body.startIndex..., in: body)
            for match in regex.matches(in: body, range: range) {
                guard let r = Range(match.range(at: 1), in: body) else { continue }
                let value = body[r].trimmingCharacters(in: .whitespaces)
                if !value.isEmpty { names.insert(decodeEntities(value)) }
            }
        }
        return names
    }

    static func headerNames(_ headers: [String: String]) -> OrderedSet<String> {
        var names = OrderedSet<String>()
        if let server = headers["server"], !server.isEmpty { names.insert(server) }
        if let auth = headers["www-authenticate"], let range = auth.range(of: "realm=\"") {
            let realm = auth[range.upperBound...].prefix { $0 != "\"" }
            if !realm.isEmpty { names.insert(String(realm)) }
        }
        for key in ["x-device-name", "x-hostname", "x-router-name", "x-model-name", "x-serial-number"] {
            if let value = headers[key], !value.isEmpty { names.insert(value) }
        }
        return names
    }

    static func firstGroup(_ regex: NSRegularExpression, in text: String) -> String? {
        guard let match = regex.firstMatch(in: text, range: NSRange(text.startIndex..., in: text)),
              let range = Range(match.range(at: 1), in: text) else { return nil }
        return String(text[range])
    }

    private static func decodeEntities(_ text: String) -> String {
        text.replacingOccurrences(of: "&amp;", with: "&")
            .replacingOccurrences(of: "&quot;", with: "\"")
            .replacingOccurrences(of: "&#39;", with: "'")
            .replacingOccurrences(of: "&lt;", with: "<")
            .replacingOccurrences(of: "&gt;", with: ">")
    }
}

extension HTTPProbe {
    /// `<title>` of the device web UI (http first, then https, then common paths).
    func title(_ ip: IPv4, includeFallbacks: Bool, timeoutMs: Int) async -> String? {
        let schemes = ["http", "https"]
        var paths = ["/"]
        if includeFallbacks { paths += ["/login", "/login.html", "/index.html", "/index.htm", "/main.html"] }
        for path in paths {
            for scheme in schemes {
                guard let url = URL(string: "\(scheme)://\(ip)\(path)") else { continue }
                if let response = await fetch(url, timeoutMs: timeoutMs, maxBytes: 12_000, maxRedirects: 2),
                   let title = HTTPNames.extractTitle(response.body) {
                    return title
                }
            }
        }
        return nil
    }

    /// Server header, auth realm, vendor headers, redirect host and page titles.
    func hints(_ ip: IPv4, timeoutMs: Int) async -> OrderedSet<String> {
        var names = OrderedSet<String>()
        for scheme in ["http", "https"] {
            guard let url = URL(string: "\(scheme)://\(ip)/") else { continue }
            var response = await fetch(url, method: "HEAD", timeoutMs: timeoutMs, maxBytes: 0, maxRedirects: 0)
            let usedGet = response == nil
            if usedGet { response = await fetch(url, timeoutMs: timeoutMs, maxBytes: 8000, maxRedirects: 0) }
            guard let response else { continue }
            names.formUnion(HTTPNames.headerNames(response.headers))
            if let location = response.headers["location"], let host = URL(string: location)?.host, !host.isEmpty {
                names.insert(host)
            }
            if usedGet { names.formUnion(HTTPNames.htmlNames(response.body)) }
        }
        return names
    }

    func hints(from url: URL, timeoutMs: Int) async -> OrderedSet<String> {
        guard let response = await fetch(url, timeoutMs: timeoutMs, maxBytes: 8000, maxRedirects: 2) else { return [] }
        return HTTPNames.headerNames(response.headers).union(HTTPNames.htmlNames(response.body))
    }
}
