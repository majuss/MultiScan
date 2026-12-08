/// Minimal insertion-ordered set. Keeps display order stable (Dart's `Set` is a
/// LinkedHashSet, Swift's `Set` is not ordered).
public struct OrderedSet<Element: Hashable & Sendable>: Sendable, Hashable, Sequence {
    public private(set) var elements: [Element] = []
    private var lookup: Set<Element> = []

    public init() {}

    public init<S: Sequence>(_ sequence: S) where S.Element == Element {
        for element in sequence { insert(element) }
    }

    public var isEmpty: Bool { elements.isEmpty }
    public var count: Int { elements.count }
    public var first: Element? { elements.first }

    public func contains(_ element: Element) -> Bool { lookup.contains(element) }

    @discardableResult
    public mutating func insert(_ element: Element) -> Bool {
        guard lookup.insert(element).inserted else { return false }
        elements.append(element)
        return true
    }

    public mutating func formUnion<S: Sequence>(_ other: S) where S.Element == Element {
        for element in other { insert(element) }
    }

    public func union<S: Sequence>(_ other: S) -> OrderedSet where S.Element == Element {
        var copy = self
        copy.formUnion(other)
        return copy
    }

    public mutating func remove(_ element: Element) {
        guard lookup.remove(element) != nil else { return }
        elements.removeAll { $0 == element }
    }

    public mutating func removeAll(where predicate: (Element) -> Bool) {
        elements.removeAll { element in
            guard predicate(element) else { return false }
            lookup.remove(element)
            return true
        }
    }

    public func makeIterator() -> IndexingIterator<[Element]> { elements.makeIterator() }

    public static func == (lhs: OrderedSet, rhs: OrderedSet) -> Bool { lhs.elements == rhs.elements }
    public func hash(into hasher: inout Hasher) { hasher.combine(elements) }
}

extension OrderedSet: ExpressibleByArrayLiteral {
    public init(arrayLiteral elements: Element...) { self.init(elements) }
}

extension OrderedSet: Codable where Element: Codable {
    public init(from decoder: Decoder) throws {
        self.init(try [Element](from: decoder))
    }

    public func encode(to encoder: Encoder) throws {
        try elements.encode(to: encoder)
    }
}
