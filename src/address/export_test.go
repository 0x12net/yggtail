package address

// yggtail: tests can select different process-wide network prefixes.
func resetPrefixForTest() { networkPrefix.Store(nil) }
